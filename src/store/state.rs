use super::acl::{self, AclLevel, AclRecordValue, AclStatus};
use super::kv::{QuotaStats, StoreKind};
use super::topics::TopicMetaValue;
use crate::config::WebStoreConfig;
use crate::error::WebApiError;
use crate::schema::{self, AclResourceKind, ParsedAclResource, TypedEntry};
use parking_lot::Mutex;
use pekv::{AclRule, CallerId, NameScope, PekvEngine, ScopeAction, ScopePattern, SecurityMode};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

const SYNTHETIC_CONFIG_LOCK_PRIORITY: i32 = -1;
const PUBLIC_TOPIC_PRIORITY: i32 = 100;

#[derive(Default)]
pub(super) struct KvQuotaState {
    pub(super) quotas: HashMap<(StoreKind, String), QuotaStats>,
    pub(super) entry_bytes: HashMap<NameScope, usize>,
}

/// Pure-`pekv` multi-tenant storage, typed KV, ACL workflow, and topic metadata store.
///
/// Persists all tenant data, ACL approval records (`sys:persist:acl_records:*`), and topic
/// metadata (`sys:persist:topic_meta:*`) inside [`PekvEngine`], enabling seamless operation on top of
/// either `MemoryKvBackend` or `RedbKvBackend`.
pub struct WebStateStore {
    pub(super) engine: Arc<PekvEngine>,
    pub(super) config: WebStoreConfig,
    pub(super) kv_quotas: Arc<Mutex<KvQuotaState>>,
    pub(super) meta_write_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for WebStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebStateStore")
            .field("scope_prefix", &self.config.scope_prefix)
            .field("topic_prefix", &self.config.topic_prefix)
            .field("security_mode", &self.engine.acl().security_mode())
            .field("revision", &self.engine.current_revision())
            .finish_non_exhaustive()
    }
}

impl WebStateStore {
    /// Wrap `engine` inside [`WebStateStore`] using `config`, configuring ACL owner prefixes,
    /// hydrating persisted ACL rules and public topics into `engine.acl()`, and computing initial
    /// quota counters from `engine.storage()`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if internal scope patterns fail to parse.
    pub fn new(engine: Arc<PekvEngine>, config: WebStoreConfig) -> Result<Self, WebApiError> {
        let mode = engine.acl().security_mode();
        engine
            .acl()
            .set_owner_prefixes([config.scope_prefix.as_str(), config.topic_prefix.as_str()]);

        // Hydrate ACL rules from `sys:persist:acl_records:*:*:*`.
        let acl_pat = ScopePattern::parse("sys:persist:acl_records:*:*:*")?;
        for rec in engine.storage().scan(&acl_pat) {
            let segs = rec.scope.segments();
            if segs.len() == 6
                && let (Some(owner), Some(requester), Some(resource)) = (
                    pekv::decode_segment(&segs[3]),
                    pekv::decode_segment(&segs[4]),
                    pekv::decode_segment(&segs[5]),
                )
                && let Ok(val) = serde_json::from_value::<AclRecordValue>(rec.value)
            {
                sync_acl_record_to_engine(
                    &engine, &config, &owner, &requester, &resource, &val, mode,
                );
            }
        }

        // Hydrate public topic rules from `sys:persist:topic_meta:*:*`.
        let topic_pat = ScopePattern::parse("sys:persist:topic_meta:*:*")?;
        for rec in engine.storage().scan(&topic_pat) {
            let segs = rec.scope.segments();
            if segs.len() == 5
                && let (Some(owner), Some(topic_name)) = (
                    pekv::decode_segment(&segs[3]),
                    pekv::decode_segment(&segs[4]),
                )
                && let Ok(meta) = serde_json::from_value::<TopicMetaValue>(rec.value)
            {
                sync_topic_meta_to_engine(
                    &engine,
                    &config.topic_prefix,
                    &owner,
                    &topic_name,
                    meta.public,
                );
            }
        }

        // Compute persisted quota counters directly from hot cache.
        let mut initial_quotas = KvQuotaState::default();
        let persist_pattern = ScopePattern::parse(&format!("{}:*:db:**", config.scope_prefix))?;
        for rec in engine.storage().scan(&persist_pattern) {
            let segs = rec.scope.segments();
            if segs.len() == 5
                && segs[0] == config.scope_prefix
                && segs[2] == "db"
                && let Some(owner) = pekv::decode_segment(&segs[1])
                && let Ok(entry) = serde_json::from_value::<TypedEntry>(rec.value)
                && let Ok(bytes) = serde_json::to_vec(&entry).map(|v| v.len())
            {
                initial_quotas.entry_bytes.insert(rec.scope, bytes);
                let stats = initial_quotas
                    .quotas
                    .entry((StoreKind::Persist, owner))
                    .or_default();
                stats.keys += 1;
                stats.bytes += bytes;
            }
        }

        Ok(Self {
            engine,
            config,
            kv_quotas: Arc::new(Mutex::new(initial_quotas)),
            meta_write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Expose the underlying [`PekvEngine`] instance.
    #[must_use]
    pub fn engine(&self) -> &Arc<PekvEngine> {
        &self.engine
    }

    /// Expose the [`WebStoreConfig`].
    #[must_use]
    pub fn config(&self) -> &WebStoreConfig {
        &self.config
    }

    /// Active [`SecurityMode`] governing cross-tenant Read/Subscribe behavior.
    #[must_use]
    pub fn security_mode(&self) -> SecurityMode {
        self.engine.acl().security_mode()
    }

    /// Expose current in-memory quota stats for diagnostics and testing.
    #[must_use]
    pub fn quota_stats(&self, owner_domain: &str, store: StoreKind) -> QuotaStats {
        self.kv_quotas
            .lock()
            .quotas
            .get(&(store, owner_domain.to_string()))
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn clone_handles(&self) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            config: self.config.clone(),
            kv_quotas: Arc::clone(&self.kv_quotas),
            meta_write_lock: Arc::clone(&self.meta_write_lock),
        }
    }

    pub(super) async fn run_maybe_blocking<F, T>(&self, f: F) -> Result<T, WebApiError>
    where
        F: FnOnce() -> Result<T, WebApiError> + Send + 'static,
        T: Send + 'static,
    {
        if self.engine.storage().backend().is_blocking() {
            tokio::task::spawn_blocking(f)
                .await
                .map_err(|e| WebApiError::internal(format!("Blocking task join error: {e}")))?
        } else {
            f()
        }
    }
}

/// Map a KV entry `(store, owner, ns, key)` using `scope_prefix` to a `pekv` [`NameScope`].
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` [`WebApiError`] if the encoded segments form an invalid `pekv` scope.
pub fn kv_scope_with_prefix(
    scope_prefix: &str,
    store: StoreKind,
    owner_domain: &str,
    ns: &str,
    key: &str,
) -> Result<NameScope, WebApiError> {
    let store_seg = match store {
        StoreKind::Persist => "db",
        StoreKind::Memory => "mem",
    };
    let enc_owner = pekv::encode_segment(owner_domain);
    let enc_ns = pekv::encode_segment(ns);
    let enc_key = pekv::encode_segment(key);
    NameScope::from_segments([scope_prefix, &enc_owner, store_seg, &enc_ns, &enc_key])
        .map_err(WebApiError::from)
}

/// Map a `(store, owner, ns)` namespace using `scope_prefix` to a `pekv` [`ScopePattern`].
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` [`WebApiError`] if the resulting wildcard pattern is invalid.
pub fn namespace_pattern_with_prefix(
    scope_prefix: &str,
    store: StoreKind,
    owner_domain: &str,
    ns: &str,
) -> Result<ScopePattern, WebApiError> {
    let store_seg = match store {
        StoreKind::Persist => "db",
        StoreKind::Memory => "mem",
    };
    let enc_owner = pekv::encode_segment(owner_domain);
    let pat = if ns == "*" {
        format!("{scope_prefix}:{enc_owner}:{store_seg}:**")
    } else {
        let enc_ns = pekv::encode_segment(ns);
        format!("{scope_prefix}:{enc_owner}:{store_seg}:{enc_ns}:*")
    };
    ScopePattern::parse(&pat).map_err(WebApiError::from)
}

/// Map a tenant-owned topic `(owner, topic)` using `topic_prefix` to a `pekv` [`NameScope`].
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` [`WebApiError`] if the encoded segments form an invalid `pekv` scope.
pub fn topic_scope_with_prefix(
    topic_prefix: &str,
    owner_domain: &str,
    topic_name: &str,
) -> Result<NameScope, WebApiError> {
    let enc_owner = pekv::encode_segment(owner_domain);
    let enc_topic = pekv::encode_segment(topic_name);
    NameScope::from_segments([topic_prefix, &enc_owner, &enc_topic]).map_err(WebApiError::from)
}

pub(super) fn acl_record_scope(
    owner_domain: &str,
    requester_domain: &str,
    canonical_resource: &str,
) -> Result<NameScope, WebApiError> {
    NameScope::from_segments([
        "sys",
        "persist",
        "acl_records",
        &pekv::encode_segment(owner_domain),
        &pekv::encode_segment(requester_domain),
        &pekv::encode_segment(canonical_resource),
    ])
    .map_err(WebApiError::from)
}

pub(super) fn topic_meta_scope(
    owner_domain: &str,
    topic_name: &str,
) -> Result<NameScope, WebApiError> {
    NameScope::from_segments([
        "sys",
        "persist",
        "topic_meta",
        &pekv::encode_segment(owner_domain),
        &pekv::encode_segment(topic_name),
    ])
    .map_err(WebApiError::from)
}

fn acl_resource_to_pattern(
    config: &WebStoreConfig,
    owner_domain: &str,
    parsed: &ParsedAclResource,
) -> Result<ScopePattern, WebApiError> {
    let enc_owner = pekv::encode_segment(owner_domain);
    let raw = match (&parsed.kind, parsed.is_wildcard()) {
        (AclResourceKind::Persist, true) => format!("{}:{enc_owner}:db:**", config.scope_prefix),
        (AclResourceKind::Persist, false) => format!(
            "{}:{enc_owner}:db:{}:*",
            config.scope_prefix,
            pekv::encode_segment(&parsed.scope)
        ),
        (AclResourceKind::Memory, true) => format!("{}:{enc_owner}:mem:**", config.scope_prefix),
        (AclResourceKind::Memory, false) => format!(
            "{}:{enc_owner}:mem:{}:*",
            config.scope_prefix,
            pekv::encode_segment(&parsed.scope)
        ),
        (AclResourceKind::Topic, true) => format!("{}:{enc_owner}:*", config.topic_prefix),
        (AclResourceKind::Topic, false) => format!(
            "{}:{enc_owner}:{}",
            config.topic_prefix,
            pekv::encode_segment(&parsed.scope)
        ),
    };
    ScopePattern::parse(&raw).map_err(WebApiError::from)
}

pub(super) fn sync_acl_record_to_engine(
    engine: &PekvEngine,
    config: &WebStoreConfig,
    owner: &str,
    requester: &str,
    resource: &str,
    rec: &AclRecordValue,
    mode: SecurityMode,
) {
    let Ok(parsed) = schema::parse_acl_resource(resource) else {
        return;
    };
    let Ok(pattern) = acl_resource_to_pattern(config, owner, &parsed) else {
        return;
    };
    let caller_id = CallerId::client(requester);
    let eff = acl::effective_record_level(rec, mode);

    if parsed.kind == AclResourceKind::Persist && parsed.is_wildcard() {
        let enc_owner = pekv::encode_segment(owner);
        let enc_cfg = pekv::encode_segment(&config.protected_config_namespace);
        if let Ok(cfg_pat) = ScopePattern::parse(&format!(
            "{}:{enc_owner}:db:{enc_cfg}:*",
            config.scope_prefix
        )) {
            if eff == AclLevel::Write {
                engine.acl().add_rule(
                    AclRule::deny(Some(caller_id.clone()), cfg_pat, vec![ScopeAction::Write])
                        .with_priority(SYNTHETIC_CONFIG_LOCK_PRIORITY),
                );
            } else {
                engine.acl().retain_rules(|r| {
                    !(r.caller.as_ref() == Some(&caller_id)
                        && r.pattern == cfg_pat
                        && r.priority == SYNTHETIC_CONFIG_LOCK_PRIORITY)
                });
            }
        }
    }

    match eff {
        AclLevel::Read | AclLevel::Subscribe => {
            engine.acl().upsert_rule(AclRule::allow(
                Some(caller_id),
                pattern,
                vec![ScopeAction::Read, ScopeAction::Watch],
            ));
        }
        AclLevel::Write => {
            let actions = if parsed.is_protected_persist(&config.protected_config_namespace) {
                vec![ScopeAction::Read, ScopeAction::Watch]
            } else {
                vec![ScopeAction::Read, ScopeAction::Write, ScopeAction::Watch]
            };
            engine
                .acl()
                .upsert_rule(AclRule::allow(Some(caller_id), pattern, actions));
        }
        AclLevel::None => {
            if rec.status == AclStatus::Denied || rec.prior_denied {
                let actions = match parsed.kind {
                    AclResourceKind::Persist | AclResourceKind::Memory => {
                        vec![ScopeAction::Read, ScopeAction::Write, ScopeAction::Watch]
                    }
                    AclResourceKind::Topic => vec![ScopeAction::Read, ScopeAction::Watch],
                };
                engine
                    .acl()
                    .upsert_rule(AclRule::deny(Some(caller_id), pattern, actions));
            } else {
                engine.acl().remove_rules(Some(&caller_id), &pattern);
            }
        }
    }
}

pub(super) fn remove_acl_record_from_engine(
    engine: &PekvEngine,
    config: &WebStoreConfig,
    owner: &str,
    requester: &str,
    resource: &str,
) {
    let Ok(parsed) = schema::parse_acl_resource(resource) else {
        return;
    };
    let Ok(pattern) = acl_resource_to_pattern(config, owner, &parsed) else {
        return;
    };
    let caller_id = CallerId::client(requester);
    engine.acl().remove_rules(Some(&caller_id), &pattern);

    if parsed.kind == AclResourceKind::Persist && parsed.is_wildcard() {
        let enc_owner = pekv::encode_segment(owner);
        let enc_cfg = pekv::encode_segment(&config.protected_config_namespace);
        if let Ok(cfg_pat) = ScopePattern::parse(&format!(
            "{}:{enc_owner}:db:{enc_cfg}:*",
            config.scope_prefix
        )) {
            engine.acl().retain_rules(|r| {
                !(r.caller.as_ref() == Some(&caller_id)
                    && r.pattern == cfg_pat
                    && r.priority == SYNTHETIC_CONFIG_LOCK_PRIORITY)
            });
        }
    }
}

pub(super) fn sync_topic_meta_to_engine(
    engine: &PekvEngine,
    topic_prefix: &str,
    owner: &str,
    topic_name: &str,
    public: bool,
) {
    let Ok(scope) = topic_scope_with_prefix(topic_prefix, owner, topic_name) else {
        return;
    };
    let pattern = scope.to_exact_pattern();
    if public {
        engine.acl().upsert_rule(
            AclRule::allow(None, pattern, vec![ScopeAction::Read, ScopeAction::Watch])
                .with_priority(PUBLIC_TOPIC_PRIORITY),
        );
    } else {
        engine.acl().remove_rules(None, &pattern);
    }
}
