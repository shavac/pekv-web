use super::acl::{self, AclLevel, AclRecord};
use super::state::{self, WebStateStore};
use crate::config::WebStoreConfig;
use crate::error::WebApiError;
use crate::schema::{self, DataMeta, DataType, TypedEntry, WriteEntryInput};
use pekv::{CallerId, KvRecord, NameScope};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

/// Storage class selector (`persist` persisted via `KvBackend`, `memory` volatile in-process).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// Persistent KV storage.
    Persist,
    /// Volatile in-memory KV storage.
    Memory,
}

impl StoreKind {
    /// Return the canonical lowercase store name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Persist => "persist",
            Self::Memory => "memory",
        }
    }

    /// Parse a store kind identifier (`"persist"` or `"memory"`).
    ///
    /// # Errors
    ///
    /// Returns `INVALID_ARGUMENT` [`WebApiError`] for unknown store identifiers.
    pub fn parse(raw: &str) -> Result<Self, WebApiError> {
        raw.parse()
    }
}

impl AsRef<str> for StoreKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for StoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StoreKind {
    type Err = WebApiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "persist" => Ok(Self::Persist),
            "memory" => Ok(Self::Memory),
            other => Err(WebApiError::invalid_argument(format!(
                "Invalid store '{other}': expected 'persist' or 'memory'"
            ))),
        }
    }
}

/// Target `(store, owner_domain, namespace)` passed to namespace-scoped KV operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceRef<'a> {
    /// Storage class (`persist` or `memory`).
    pub store: StoreKind,
    /// Resource owner tenant domain.
    pub owner_domain: &'a str,
    /// Target namespace identifier.
    pub namespace: &'a str,
}

impl<'a> NamespaceRef<'a> {
    /// Construct a [`NamespaceRef`].
    #[must_use]
    pub fn new(store: StoreKind, owner_domain: &'a str, namespace: &'a str) -> Self {
        Self {
            store,
            owner_domain,
            namespace,
        }
    }
}

/// Optional prefix, key-list, and count cap filters for [`WebStateStore::list_entries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListEntriesFilter<'a> {
    /// Only return keys starting with this prefix.
    pub prefix: Option<&'a str>,
    /// Explicitly select and order this slice of keys.
    pub keys: Option<&'a [String]>,
    /// Maximum number of entries to return.
    pub limit: Option<usize>,
}

impl<'a> ListEntriesFilter<'a> {
    /// Filter entries by key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: Option<&'a str>) -> Self {
        self.prefix = prefix;
        self
    }

    /// Filter and order entries by explicit key slice.
    #[must_use]
    pub fn with_keys(mut self, keys: Option<&'a [String]>) -> Self {
        self.keys = keys;
        self
    }

    /// Limit the maximum number of returned entries.
    #[must_use]
    pub fn with_limit(mut self, limit: Option<usize>) -> Self {
        self.limit = limit;
        self
    }
}

/// Indicates whether a tenant has declared host-provided default entries under `persist:config`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultConfigPresence {
    /// Owner tenant defines no non-empty defaults.
    Absent,
    /// Owner tenant defines defaults so the protected config namespace appears under `persist`.
    Present,
}

/// Merged config view paired with any newly `AutoGranted` ACL record in `Open` mode.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct ConfigWithAcl {
    /// Merged configuration view entries keyed by config key.
    pub entries: BTreeMap<String, ConfigEntryView>,
    /// Non-`None` when `Open` mode auto-granted a cross-tenant read ACL during this lookup.
    pub auto_granted: Option<AclRecord>,
}

/// Single entry paired with any newly `AutoGranted` ACL record in `Open` mode.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct EntryWithAcl {
    /// Resolved typed storage entry.
    pub entry: TypedEntry,
    /// Non-`None` when `Open` mode auto-granted a cross-tenant read ACL during this lookup.
    pub auto_granted: Option<AclRecord>,
}

/// Namespace entry map paired with any newly `AutoGranted` ACL record in `Open` mode.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct EntriesWithAcl {
    /// Filtered entries keyed by entry key.
    pub entries: BTreeMap<String, TypedEntry>,
    /// Non-`None` when `Open` mode auto-granted a cross-tenant read ACL during this lookup.
    pub auto_granted: Option<AclRecord>,
}

/// Outcome of a single-key KV write or schema definition.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct PutEntryResult {
    /// Persisted typed entry after validation.
    pub entry: TypedEntry,
    /// Mutation descriptor for SSE fanout.
    pub mutation: DataMutationResult,
}

/// Outcome of an atomic multi-key batch write (`mset`).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct MsetEntriesResult {
    /// Committed entries keyed by entry key.
    pub entries: BTreeMap<String, TypedEntry>,
    /// Non-`None` when at least one key was committed.
    pub mutation: Option<DataMutationResult>,
}

/// Outcome of a single-key deletion.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct DeleteEntryResult {
    /// Whether the target key existed prior to deletion.
    pub deleted: bool,
    /// Non-`None` when an existing key was removed.
    pub mutation: Option<DataMutationResult>,
}

/// Outcome of clearing an entire namespace.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct ClearNamespaceResult {
    /// Number of deleted entries.
    pub deleted_count: usize,
    /// Non-`None` when at least one entry was deleted.
    pub mutation: Option<DataMutationResult>,
}

/// Merged config entry returned for config views.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ConfigEntryView {
    /// Data type declared in defaults or inferred from value.
    #[serde(rename = "type")]
    pub data_type: DataType,
    /// Effective JSON value (persisted override or default).
    pub value: serde_json::Value,
    /// Optional UI/validation metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<DataMeta>,
    /// Whether the persisted store overrides the declared default.
    pub is_overridden: bool,
}

/// Quota counters maintained in memory via O(1) incremental updates.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuotaStats {
    /// Total number of stored keys.
    pub keys: usize,
    /// Total serialized byte size of stored entries.
    pub bytes: usize,
}

/// KV mutation operation recorded in [`DataMutationResult`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MutationOp {
    /// Single-key write.
    Set,
    /// Single-key deletion.
    Delete,
    /// Atomic multi-key write.
    Mset,
    /// Namespace wipe.
    Clear,
}

impl MutationOp {
    /// Return the canonical lowercase operation name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Delete => "delete",
            Self::Mset => "mset",
            Self::Clear => "clear",
        }
    }
}

impl AsRef<str> for MutationOp {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for MutationOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mutation summary produced by data write/delete/clear calls for SSE `data.changed` fanout.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct DataMutationResult {
    /// Target store kind.
    pub store: StoreKind,
    /// Owning tenant domain.
    pub owner_domain: String,
    /// Target namespace.
    pub namespace: String,
    /// Performed mutation operation.
    pub op: MutationOp,
    /// Keys affected by the mutation.
    pub keys: Vec<String>,
    /// Optional inline key-value snapshot when within inline broadcast budget.
    pub inline_values: Option<BTreeMap<String, serde_json::Value>>,
}

struct StagedMsetItem {
    scope: NameScope,
    key: String,
    entry: TypedEntry,
    bytes_len: usize,
    json_val: serde_json::Value,
}

fn decode_typed_entry(rec: &KvRecord) -> Result<TypedEntry, WebApiError> {
    serde_json::from_value::<TypedEntry>(rec.value.clone())
        .map_err(|e| WebApiError::internal(format!("Corrupt pekv entry '{}': {e}", rec.scope)))
}

fn entry_serialized_bytes(rec: &KvRecord) -> usize {
    serde_json::from_value::<TypedEntry>(rec.value.clone())
        .ok()
        .and_then(|e| serde_json::to_vec(&e).ok())
        .map_or(0, |v| v.len())
}

fn compute_inline_values(
    entries: &BTreeMap<String, TypedEntry>,
    inline_max_bytes: usize,
) -> Option<BTreeMap<String, serde_json::Value>> {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.clone(), v.value.clone());
    }
    match serde_json::to_vec(&map) {
        Ok(bytes) if bytes.len() <= inline_max_bytes => Some(map),
        _ => None,
    }
}

fn adjust_quota_check(
    config: &WebStoreConfig,
    current: QuotaStats,
    old_bytes: Option<usize>,
    new_bytes: usize,
    owner: &str,
    store: StoreKind,
) -> Result<QuotaStats, WebApiError> {
    let next_keys = match old_bytes {
        Some(_) => current.keys,
        None => current.keys + 1,
    };
    let prev = old_bytes.unwrap_or(0);
    let next_bytes = current.bytes.saturating_sub(prev) + new_bytes;

    if next_keys > config.max_keys_per_store {
        return Err(WebApiError::quota_exceeded(format!(
            "Tenant '{owner}' exceeded max key limit ({}) in '{}' store",
            config.max_keys_per_store,
            store.as_str()
        )));
    }
    if next_bytes > config.max_bytes_per_store {
        return Err(WebApiError::quota_exceeded(format!(
            "Tenant '{owner}' exceeded max byte limit ({} bytes) in '{}' store",
            config.max_bytes_per_store,
            store.as_str()
        )));
    }
    Ok(QuotaStats {
        keys: next_keys,
        bytes: next_bytes,
    })
}

fn apply_delete_quota(
    quotas: &mut HashMap<(StoreKind, String), QuotaStats>,
    store: StoreKind,
    owner: &str,
    removed_keys: usize,
    removed_bytes: usize,
) {
    let map_key = (store, owner.to_string());
    if let Some(q) = quotas.get_mut(&map_key) {
        q.keys = q.keys.saturating_sub(removed_keys);
        q.bytes = q.bytes.saturating_sub(removed_bytes);
        if q.keys == 0 {
            quotas.remove(&map_key);
        }
    }
}

fn build_updated_entry(
    max_value_bytes: usize,
    is_owner: bool,
    is_default_locked: bool,
    existing: Option<&TypedEntry>,
    input: WriteEntryInput,
    key: &str,
) -> Result<(TypedEntry, Vec<u8>), WebApiError> {
    if input.is_define_mode() {
        if !is_owner {
            return Err(WebApiError::schema_locked(format!(
                "External callers cannot modify schema for key '{key}'"
            )));
        }
        if is_default_locked {
            return Err(WebApiError::schema_locked(format!(
                "Schema of default config key '{key}' is locked by manifest defaults"
            )));
        }
        let target_type = match input.data_type {
            Some(dt) => dt,
            None => match existing {
                Some(ex) => ex.data_type,
                None => schema::infer_data_type(&input.value)?,
            },
        };
        let target_meta = input.meta;
        schema::validate_schema_definition(target_type, target_meta.as_ref(), 0)?;
        schema::validate_value_against(target_type, target_meta.as_ref(), &input.value, 0, key)?;
        let entry = TypedEntry {
            data_type: target_type,
            value: input.value,
            meta: target_meta,
        };
        let serialized =
            schema::serialize_and_check_entry_size_with_limit(&entry, max_value_bytes)?;
        Ok((entry, serialized))
    } else if let Some(ex) = existing {
        schema::validate_value_against(ex.data_type, ex.meta.as_ref(), &input.value, 0, key)?;
        let entry = TypedEntry {
            data_type: ex.data_type,
            value: input.value,
            meta: ex.meta.clone(),
        };
        let serialized =
            schema::serialize_and_check_entry_size_with_limit(&entry, max_value_bytes)?;
        Ok((entry, serialized))
    } else {
        let inferred = schema::infer_data_type(&input.value)?;
        schema::validate_value_against(inferred, None, &input.value, 0, key)?;
        let entry = TypedEntry {
            data_type: inferred,
            value: input.value,
            meta: None,
        };
        let serialized =
            schema::serialize_and_check_entry_size_with_limit(&entry, max_value_bytes)?;
        Ok((entry, serialized))
    }
}

fn resolve_config_override(
    key: &str,
    default_entry: &TypedEntry,
    stored_opt: Option<&TypedEntry>,
    owner_domain: &str,
) -> (TypedEntry, bool) {
    let Some(stored) = stored_opt else {
        return (default_entry.clone(), false);
    };
    if stored.data_type == default_entry.data_type
        && schema::validate_value_against(
            default_entry.data_type,
            default_entry.meta.as_ref(),
            &stored.value,
            0,
            key,
        )
        .is_ok()
    {
        (
            TypedEntry {
                data_type: default_entry.data_type,
                value: stored.value.clone(),
                meta: default_entry.meta.clone(),
            },
            true,
        )
    } else {
        log::warn!(
            "Stale config override for '{owner_domain}' key '{key}' violates manifest defaults schema; falling back to default"
        );
        (default_entry.clone(), false)
    }
}

fn filter_and_limit_entries(
    mut entries: BTreeMap<String, TypedEntry>,
    keys_filter: Option<&[String]>,
    limit: usize,
) -> BTreeMap<String, TypedEntry> {
    if let Some(keys) = keys_filter {
        let mut selected = BTreeMap::new();
        for k in keys {
            if selected.len() >= limit {
                break;
            }
            if let Some(v) = entries.remove(k) {
                selected.insert(k.clone(), v);
            }
        }
        return selected;
    }
    if entries.len() <= limit {
        return entries;
    }
    entries.into_iter().take(limit).collect()
}

fn validate_ns_str(ns: &str) -> Result<(), WebApiError> {
    if !schema::is_valid_namespace(ns) {
        return Err(WebApiError::invalid_argument(format!(
            "Invalid namespace '{ns}': must match [A-Za-z0-9_.-] (1..=128 bytes)"
        )));
    }
    Ok(())
}

impl WebStateStore {
    fn parsed_defaults_if_config(
        &self,
        store: StoreKind,
        ns: &str,
        owner_domain: &str,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Arc<BTreeMap<String, TypedEntry>> {
        if store == StoreKind::Persist && ns == self.config.protected_config_namespace {
            Arc::new(schema::parse_defaults_map(owner_defaults, owner_domain))
        } else {
            Arc::new(BTreeMap::new())
        }
    }

    /// List accessible non-empty namespaces (plus protected config namespace when defaults exist).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid scope patterns or corrupt stored ACL/config JSON.
    pub fn list_namespaces(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        store: StoreKind,
        default_config: DefaultConfigPresence,
    ) -> Result<Vec<String>, WebApiError> {
        let mut candidates = BTreeSet::new();
        if store == StoreKind::Persist && default_config == DefaultConfigPresence::Present {
            candidates.insert(self.config.protected_config_namespace.clone());
        }

        let pattern = state::namespace_pattern_with_prefix(
            &self.config.scope_prefix,
            store,
            owner_domain,
            "*",
        )?;
        for rec in self.engine.storage().scan(&pattern) {
            if let Some(enc_ns) = rec.scope.segments().get(3)
                && let Some(ns) = pekv::decode_segment(enc_ns)
            {
                candidates.insert(ns);
            }
        }

        if caller_domain == owner_domain {
            return Ok(candidates.into_iter().collect());
        }

        let mode = self.security_mode();
        let protected_ns = &self.config.protected_config_namespace;
        let mut visible = Vec::new();
        for ns in candidates {
            let parsed = schema::parse_acl_resource(&format!("{}:{ns}", store.as_str()))?;
            let allowed = if mode.is_open() {
                acl::is_namespace_visible_in_open_mode(
                    &self.engine,
                    caller_domain,
                    owner_domain,
                    &parsed,
                )?
            } else {
                let eff = acl::check_acl_in_engine(
                    &self.engine,
                    protected_ns,
                    caller_domain,
                    owner_domain,
                    &parsed,
                    mode,
                )?;
                eff.satisfies(AclLevel::Read, &parsed.kind)
            };
            if allowed {
                visible.push(ns);
            }
        }
        Ok(visible)
    }

    /// Read merged configuration view (`defaults` overlaid by validated `persist/config` values).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on ACL denial or corrupt stored JSON.
    pub async fn get_merged_config(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Result<BTreeMap<String, ConfigEntryView>, WebApiError> {
        let parsed = Arc::new(schema::parse_defaults_map(owner_defaults, owner_domain));
        self.get_merged_config_cached(caller_domain, owner_domain, &parsed)
            .await
    }

    /// Read merged configuration view using pre-parsed `defaults`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on ACL denial or corrupt stored JSON.
    pub async fn get_merged_config_cached(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<BTreeMap<String, ConfigEntryView>, WebApiError> {
        let res = self
            .get_merged_config_cached_with_acl(caller_domain, owner_domain, parsed_defaults)
            .await?;
        Ok(res.entries)
    }

    /// Read merged configuration view, also returning any `AutoGranted` ACL created in `Open` mode.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on ACL denial, persistence error, or corrupt stored JSON.
    pub async fn get_merged_config_cached_with_acl(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<ConfigWithAcl, WebApiError> {
        let cfg_ns = self.config.protected_config_namespace.clone();
        if caller_domain == owner_domain {
            let stored = self.read_namespace_from_engine(
                caller_domain,
                owner_domain,
                StoreKind::Persist,
                &cfg_ns,
                None,
            )?;
            return Ok(ConfigWithAcl {
                entries: build_merged_config_map(parsed_defaults, stored, owner_domain),
                auto_granted: None,
            });
        }

        let caller = caller_domain.to_string();
        let owner = owner_domain.to_string();
        let parsed_defaults = Arc::clone(parsed_defaults);
        let this = self.clone_handles();
        self.run_maybe_blocking(move || {
            let auto_rec = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                StoreKind::Persist,
                &cfg_ns,
                AclLevel::Read,
            )?;
            let stored = this.read_namespace_from_engine(
                &caller,
                &owner,
                StoreKind::Persist,
                &cfg_ns,
                None,
            )?;
            Ok(ConfigWithAcl {
                entries: build_merged_config_map(&parsed_defaults, stored, &owner),
                auto_granted: auto_rec,
            })
        })
        .await
    }

    /// Get a single entry envelope; applies `defaults` merge on `persist/config`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if key/namespace is invalid, access is denied, or key does not exist.
    pub async fn get_entry(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Result<TypedEntry, WebApiError> {
        let parsed = self.parsed_defaults_if_config(
            target.store,
            target.namespace,
            target.owner_domain,
            owner_defaults,
        );
        self.get_entry_cached(caller_domain, target, key, &parsed)
            .await
    }

    /// Get a single entry envelope using pre-parsed `defaults`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if key/namespace is invalid, access is denied, or key does not exist.
    pub async fn get_entry_cached(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<TypedEntry, WebApiError> {
        let res = self
            .get_entry_cached_with_acl(caller_domain, target, key, parsed_defaults)
            .await?;
        Ok(res.entry)
    }

    /// Get a single entry envelope, also returning any `AutoGranted` ACL created in `Open` mode.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if key/namespace is invalid, access is denied, or key does not exist.
    pub async fn get_entry_cached_with_acl(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<EntryWithAcl, WebApiError> {
        if !schema::is_valid_key(key) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid key '{key}'"
            )));
        }
        validate_ns_str(target.namespace)?;

        let is_config = target.store == StoreKind::Persist
            && target.namespace == self.config.protected_config_namespace;
        let defs_arc = is_config.then(|| Arc::clone(parsed_defaults));

        if caller_domain == target.owner_domain {
            let entry =
                self.get_entry_resolved_sync(caller_domain, target, key, defs_arc.as_deref())?;
            return Ok(EntryWithAcl {
                entry,
                auto_granted: None,
            });
        }

        let this = self.clone_handles();
        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let key_str = key.to_string();
        self.run_maybe_blocking(move || {
            let auto_rec = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Read,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            let entry =
                this.get_entry_resolved_sync(&caller, owned_target, &key_str, defs_arc.as_deref())?;
            Ok(EntryWithAcl {
                entry,
                auto_granted: auto_rec,
            })
        })
        .await
    }

    /// List entries in a namespace filtered by [`ListEntriesFilter`].
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace filters, ACL denial, or corrupt JSON.
    pub async fn list_entries(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        filter: ListEntriesFilter<'_>,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Result<BTreeMap<String, TypedEntry>, WebApiError> {
        let parsed = self.parsed_defaults_if_config(
            target.store,
            target.namespace,
            target.owner_domain,
            owner_defaults,
        );
        self.list_entries_cached(caller_domain, target, filter, &parsed)
            .await
    }

    /// List entries in a namespace using pre-parsed `defaults`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace filters, ACL denial, or corrupt JSON.
    pub async fn list_entries_cached(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        filter: ListEntriesFilter<'_>,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<BTreeMap<String, TypedEntry>, WebApiError> {
        let res = self
            .list_entries_cached_with_acl(caller_domain, target, filter, parsed_defaults)
            .await?;
        Ok(res.entries)
    }

    /// List entries in a namespace, also returning any `AutoGranted` ACL created in `Open` mode.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace filters, ACL denial, or corrupt JSON.
    pub async fn list_entries_cached_with_acl(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        filter: ListEntriesFilter<'_>,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<EntriesWithAcl, WebApiError> {
        if let Some(keys) = filter.keys {
            for k in keys {
                if !schema::is_valid_key(k) {
                    return Err(WebApiError::invalid_argument(format!(
                        "Invalid key '{k}' in filter"
                    )));
                }
            }
        }
        validate_ns_str(target.namespace)?;

        let is_config = target.store == StoreKind::Persist
            && target.namespace == self.config.protected_config_namespace;
        let defs_arc = is_config.then(|| Arc::clone(parsed_defaults));

        if caller_domain == target.owner_domain {
            let entries = self.list_entries_resolved_sync(
                caller_domain,
                target,
                filter,
                defs_arc.as_deref(),
            )?;
            return Ok(EntriesWithAcl {
                entries,
                auto_granted: None,
            });
        }

        let this = self.clone_handles();
        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let prefix_owned = filter.prefix.map(ToString::to_string);
        let keys_owned = filter.keys.map(<[String]>::to_vec);
        let limit = filter.limit;

        self.run_maybe_blocking(move || {
            let auto_rec = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Read,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            let owned_filter = ListEntriesFilter {
                prefix: prefix_owned.as_deref(),
                keys: keys_owned.as_deref(),
                limit,
            };
            let entries = this.list_entries_resolved_sync(
                &caller,
                owned_target,
                owned_filter,
                defs_arc.as_deref(),
            )?;
            Ok(EntriesWithAcl {
                entries,
                auto_granted: auto_rec,
            })
        })
        .await
    }

    /// Write or schema-define a single KV entry.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace, ACL denial, schema/quota violation, or
    /// storage failure.
    pub async fn put_entry(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
        input: WriteEntryInput,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Result<PutEntryResult, WebApiError> {
        let parsed = self.parsed_defaults_if_config(
            target.store,
            target.namespace,
            target.owner_domain,
            owner_defaults,
        );
        self.put_entry_cached(caller_domain, target, key, input, &parsed)
            .await
    }

    /// Write or schema-define a single KV entry using pre-parsed `defaults`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace, ACL denial, schema/quota violation, or
    /// storage failure.
    pub async fn put_entry_cached(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
        input: WriteEntryInput,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<PutEntryResult, WebApiError> {
        if !schema::is_valid_key(key) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid key '{key}'"
            )));
        }
        validate_ns_str(target.namespace)?;

        let is_owner = caller_domain == target.owner_domain;
        let is_config = target.store == StoreKind::Persist
            && target.namespace == self.config.protected_config_namespace;
        let defs_arc = is_config.then(|| Arc::clone(parsed_defaults));

        if target.store == StoreKind::Memory && is_owner {
            return self.put_entry_sync(caller_domain, target, key, input, defs_arc.as_deref());
        }

        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let key_str = key.to_string();
        let this = self.clone_handles();

        self.run_maybe_blocking(move || {
            let _ = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Write,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            this.put_entry_sync(&caller, owned_target, &key_str, input, defs_arc.as_deref())
        })
        .await
    }

    /// Atomically validate and batch-write entries via [`pekv::PekvEngine::put_batch`].
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace, ACL denial, schema/quota violation (leaving
    /// all entries unchanged), or storage failure.
    pub async fn mset_entries(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        entries: BTreeMap<String, WriteEntryInput>,
        owner_defaults: &BTreeMap<String, serde_json::Value>,
    ) -> Result<MsetEntriesResult, WebApiError> {
        let parsed = self.parsed_defaults_if_config(
            target.store,
            target.namespace,
            target.owner_domain,
            owner_defaults,
        );
        self.mset_entries_cached(caller_domain, target, entries, &parsed)
            .await
    }

    /// Atomically validate and batch-write entries using pre-parsed `defaults`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace, ACL denial, schema/quota violation (leaving
    /// all entries unchanged), or storage failure.
    pub async fn mset_entries_cached(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        entries: BTreeMap<String, WriteEntryInput>,
        parsed_defaults: &Arc<BTreeMap<String, TypedEntry>>,
    ) -> Result<MsetEntriesResult, WebApiError> {
        for key in entries.keys() {
            if !schema::is_valid_key(key) {
                return Err(WebApiError::invalid_argument(format!(
                    "Invalid key '{key}'"
                )));
            }
        }
        validate_ns_str(target.namespace)?;
        if entries.is_empty() {
            return Ok(MsetEntriesResult {
                entries: BTreeMap::new(),
                mutation: None,
            });
        }

        let is_owner = caller_domain == target.owner_domain;
        let is_config = target.store == StoreKind::Persist
            && target.namespace == self.config.protected_config_namespace;
        let defs_arc = is_config.then(|| Arc::clone(parsed_defaults));

        if target.store == StoreKind::Memory && is_owner {
            return self.mset_entries_sync(caller_domain, target, entries, defs_arc.as_deref());
        }

        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let this = self.clone_handles();

        self.run_maybe_blocking(move || {
            let _ = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Write,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            this.mset_entries_sync(&caller, owned_target, entries, defs_arc.as_deref())
        })
        .await
    }

    /// Delete a single key.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid key/namespace, ACL denial, or storage failure.
    pub async fn delete_entry(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
        key: &str,
    ) -> Result<DeleteEntryResult, WebApiError> {
        if !schema::is_valid_key(key) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid key '{key}'"
            )));
        }
        validate_ns_str(target.namespace)?;

        if target.store == StoreKind::Memory && caller_domain == target.owner_domain {
            return self.delete_entry_sync(caller_domain, target, key);
        }

        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let key_str = key.to_string();
        let this = self.clone_handles();

        self.run_maybe_blocking(move || {
            let _ = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Write,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            this.delete_entry_sync(&caller, owned_target, &key_str)
        })
        .await
    }

    /// Clear every entry in a namespace (on `persist/config`, restores all defaults by removing overrides).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid namespace, ACL denial, or storage failure.
    pub async fn clear_namespace(
        &self,
        caller_domain: &str,
        target: NamespaceRef<'_>,
    ) -> Result<ClearNamespaceResult, WebApiError> {
        validate_ns_str(target.namespace)?;

        if target.store == StoreKind::Memory && caller_domain == target.owner_domain {
            return self.clear_namespace_sync(caller_domain, target);
        }

        let caller = caller_domain.to_string();
        let owner = target.owner_domain.to_string();
        let store = target.store;
        let ns_str = target.namespace.to_string();
        let this = self.clone_handles();

        self.run_maybe_blocking(move || {
            let _ = this.require_data_access_or_auto_grant_sync(
                &caller,
                &owner,
                store,
                &ns_str,
                AclLevel::Write,
            )?;
            let owned_target = NamespaceRef::new(store, &owner, &ns_str);
            this.clear_namespace_sync(&caller, owned_target)
        })
        .await
    }

    fn read_single_from_engine(
        &self,
        caller: &str,
        owner: &str,
        store: StoreKind,
        ns: &str,
        key: &str,
    ) -> Result<Option<TypedEntry>, WebApiError> {
        let scope = state::kv_scope_with_prefix(&self.config.scope_prefix, store, owner, ns, key)?;
        let rec = self
            .engine
            .get(&CallerId::client(caller), &scope)
            .map_err(WebApiError::from)?;
        rec.as_ref().map(decode_typed_entry).transpose()
    }

    fn read_namespace_from_engine(
        &self,
        caller: &str,
        owner: &str,
        store: StoreKind,
        ns: &str,
        prefix: Option<&str>,
    ) -> Result<BTreeMap<String, TypedEntry>, WebApiError> {
        let pattern =
            state::namespace_pattern_with_prefix(&self.config.scope_prefix, store, owner, ns)?;
        let recs = self
            .engine
            .scan(&CallerId::client(caller), &pattern)
            .map_err(WebApiError::from)?;
        let mut out = BTreeMap::new();
        for rec in recs {
            let segs = rec.scope.segments();
            if segs.len() != 5 {
                continue;
            }
            let Some(k) = pekv::decode_segment(&segs[4]) else {
                continue;
            };
            if let Some(pfx) = prefix
                && !k.starts_with(pfx)
            {
                continue;
            }
            out.insert(k, decode_typed_entry(&rec)?);
        }
        Ok(out)
    }

    fn get_entry_resolved_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
        key: &str,
        parsed_defaults: Option<&BTreeMap<String, TypedEntry>>,
    ) -> Result<TypedEntry, WebApiError> {
        let stored = self.read_single_from_engine(
            caller,
            target.owner_domain,
            target.store,
            target.namespace,
            key,
        )?;
        if let Some(parsed_defs) = parsed_defaults
            && let Some(def_entry) = parsed_defs.get(key)
        {
            let (resolved, _) =
                resolve_config_override(key, def_entry, stored.as_ref(), target.owner_domain);
            return Ok(resolved);
        }
        stored.ok_or_else(|| {
            WebApiError::key_not_found(format!(
                "Key '{}/{}' not found in {} store for '{}'",
                target.namespace,
                key,
                target.store.as_str(),
                target.owner_domain
            ))
        })
    }

    fn list_entries_resolved_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
        filter: ListEntriesFilter<'_>,
        parsed_defaults: Option<&BTreeMap<String, TypedEntry>>,
    ) -> Result<BTreeMap<String, TypedEntry>, WebApiError> {
        let mut stored = self.read_namespace_from_engine(
            caller,
            target.owner_domain,
            target.store,
            target.namespace,
            if parsed_defaults.is_some() {
                None
            } else {
                filter.prefix
            },
        )?;

        if let Some(parsed_defs) = parsed_defaults {
            let mut merged = BTreeMap::new();
            for (k, def_entry) in parsed_defs {
                if let Some(pfx) = filter.prefix
                    && !k.starts_with(pfx)
                {
                    continue;
                }
                let (resolved, _) =
                    resolve_config_override(k, def_entry, stored.get(k), target.owner_domain);
                merged.insert(k.clone(), resolved);
            }
            for (k, st_entry) in stored {
                if !parsed_defs.contains_key(&k) {
                    if let Some(pfx) = filter.prefix
                        && !k.starts_with(pfx)
                    {
                        continue;
                    }
                    merged.insert(k, st_entry);
                }
            }
            stored = merged;
        }

        let max_items = filter.limit.unwrap_or(usize::MAX);
        Ok(filter_and_limit_entries(stored, filter.keys, max_items))
    }

    fn put_entry_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
        key: &str,
        input: WriteEntryInput,
        parsed_defaults: Option<&BTreeMap<String, TypedEntry>>,
    ) -> Result<PutEntryResult, WebApiError> {
        let owner = target.owner_domain;
        let store = target.store;
        let ns = target.namespace;
        let is_owner = caller == owner;
        let scope = state::kv_scope_with_prefix(&self.config.scope_prefix, store, owner, ns, key)?;
        let default_entry = parsed_defaults.and_then(|d| d.get(key));
        let is_default_locked = default_entry.is_some();

        let mut qstate = self.kv_quotas.lock();
        let existing_rec = self.engine.storage().get(&scope);
        let existing_stored = existing_rec.as_ref().map(decode_typed_entry).transpose()?;
        let old_bytes = qstate
            .entry_bytes
            .get(&scope)
            .copied()
            .or_else(|| existing_rec.as_ref().map(entry_serialized_bytes));
        let schema_basis = default_entry.or(existing_stored.as_ref());

        let (final_entry, serialized) = build_updated_entry(
            self.config.max_value_bytes,
            is_owner,
            is_default_locked,
            schema_basis,
            input,
            key,
        )?;
        let new_bytes = serialized.len();
        let current_quota = qstate
            .quotas
            .get(&(store, owner.to_string()))
            .copied()
            .unwrap_or_default();
        let next_quota = adjust_quota_check(
            &self.config,
            current_quota,
            old_bytes,
            new_bytes,
            owner,
            store,
        )?;

        let json_val = serde_json::to_value(&final_entry)
            .map_err(|e| WebApiError::internal(format!("Failed to encode entry for pekv: {e}")))?;
        let _ = self
            .engine
            .put(&CallerId::client(caller), scope.clone(), json_val)
            .map_err(WebApiError::from)?;

        qstate.quotas.insert((store, owner.to_string()), next_quota);
        qstate.entry_bytes.insert(scope, new_bytes);
        drop(qstate);

        let mut val_map = BTreeMap::new();
        val_map.insert(key.to_string(), final_entry.clone());
        let inline_values = compute_inline_values(&val_map, self.config.inline_values_max_bytes);
        Ok(PutEntryResult {
            entry: final_entry,
            mutation: DataMutationResult {
                store,
                owner_domain: owner.to_string(),
                namespace: ns.to_string(),
                op: MutationOp::Set,
                keys: vec![key.to_string()],
                inline_values,
            },
        })
    }

    fn mset_entries_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
        entries: BTreeMap<String, WriteEntryInput>,
        parsed_defaults: Option<&BTreeMap<String, TypedEntry>>,
    ) -> Result<MsetEntriesResult, WebApiError> {
        let owner = target.owner_domain;
        let store = target.store;
        let ns = target.namespace;
        let is_owner = caller == owner;
        let mut qstate = self.kv_quotas.lock();
        let mut running_quota = qstate
            .quotas
            .get(&(store, owner.to_string()))
            .copied()
            .unwrap_or_default();

        let mut staged = Vec::with_capacity(entries.len());
        for (k, input) in entries {
            let scope =
                state::kv_scope_with_prefix(&self.config.scope_prefix, store, owner, ns, &k)?;
            let existing_rec = self.engine.storage().get(&scope);
            let existing_stored = existing_rec.as_ref().map(decode_typed_entry).transpose()?;
            let old_bytes = qstate
                .entry_bytes
                .get(&scope)
                .copied()
                .or_else(|| existing_rec.as_ref().map(entry_serialized_bytes));
            let default_entry = parsed_defaults.and_then(|d| d.get(&k));
            let is_default_locked = default_entry.is_some();
            let schema_basis = default_entry.or(existing_stored.as_ref());

            let (entry, serialized) = build_updated_entry(
                self.config.max_value_bytes,
                is_owner,
                is_default_locked,
                schema_basis,
                input,
                &k,
            )?;
            let bytes_len = serialized.len();
            running_quota = adjust_quota_check(
                &self.config,
                running_quota,
                old_bytes,
                bytes_len,
                owner,
                store,
            )?;

            let json_val = serde_json::to_value(&entry).map_err(|e| {
                WebApiError::internal(format!("Failed to encode entry for pekv: {e}"))
            })?;
            staged.push(StagedMsetItem {
                scope,
                key: k,
                entry,
                bytes_len,
                json_val,
            });
        }

        let batch: Vec<(NameScope, serde_json::Value)> = staged
            .iter()
            .map(|item| (item.scope.clone(), item.json_val.clone()))
            .collect();
        let _ = self
            .engine
            .put_batch(&CallerId::client(caller), batch)
            .map_err(WebApiError::from)?;

        qstate
            .quotas
            .insert((store, owner.to_string()), running_quota);
        let mut committed = BTreeMap::new();
        for item in staged {
            qstate.entry_bytes.insert(item.scope, item.bytes_len);
            committed.insert(item.key, item.entry);
        }
        drop(qstate);

        let keys: Vec<String> = committed.keys().cloned().collect();
        let inline_values = compute_inline_values(&committed, self.config.inline_values_max_bytes);
        Ok(MsetEntriesResult {
            entries: committed,
            mutation: Some(DataMutationResult {
                store,
                owner_domain: owner.to_string(),
                namespace: ns.to_string(),
                op: MutationOp::Mset,
                keys,
                inline_values,
            }),
        })
    }

    fn delete_entry_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
        key: &str,
    ) -> Result<DeleteEntryResult, WebApiError> {
        let owner = target.owner_domain;
        let store = target.store;
        let ns = target.namespace;
        let scope = state::kv_scope_with_prefix(&self.config.scope_prefix, store, owner, ns, key)?;
        let mut qstate = self.kv_quotas.lock();
        let removed = self
            .engine
            .delete(&CallerId::client(caller), &scope)
            .map_err(WebApiError::from)?;

        if let Some(prev_rec) = removed {
            let len = qstate
                .entry_bytes
                .remove(&scope)
                .unwrap_or_else(|| entry_serialized_bytes(&prev_rec));
            apply_delete_quota(&mut qstate.quotas, store, owner, 1, len);
            Ok(DeleteEntryResult {
                deleted: true,
                mutation: Some(DataMutationResult {
                    store,
                    owner_domain: owner.to_string(),
                    namespace: ns.to_string(),
                    op: MutationOp::Delete,
                    keys: vec![key.to_string()],
                    inline_values: None,
                }),
            })
        } else {
            Ok(DeleteEntryResult {
                deleted: false,
                mutation: None,
            })
        }
    }

    fn clear_namespace_sync(
        &self,
        caller: &str,
        target: NamespaceRef<'_>,
    ) -> Result<ClearNamespaceResult, WebApiError> {
        let owner = target.owner_domain;
        let store = target.store;
        let ns = target.namespace;
        let pattern =
            state::namespace_pattern_with_prefix(&self.config.scope_prefix, store, owner, ns)?;
        let mut qstate = self.kv_quotas.lock();
        let removed_recs = self
            .engine
            .delete_matching(&CallerId::client(caller), &pattern)
            .map_err(WebApiError::from)?;
        let count = removed_recs.len();

        if count > 0 {
            let mut removed_keys = Vec::with_capacity(count);
            let mut removed_bytes = 0usize;
            for rec in &removed_recs {
                removed_bytes += qstate
                    .entry_bytes
                    .remove(&rec.scope)
                    .unwrap_or_else(|| entry_serialized_bytes(rec));
                if let Some(k) = rec
                    .scope
                    .segments()
                    .get(4)
                    .and_then(|s| pekv::decode_segment(s))
                {
                    removed_keys.push(k);
                }
            }
            removed_keys.sort();
            apply_delete_quota(&mut qstate.quotas, store, owner, count, removed_bytes);
            Ok(ClearNamespaceResult {
                deleted_count: count,
                mutation: Some(DataMutationResult {
                    store,
                    owner_domain: owner.to_string(),
                    namespace: ns.to_string(),
                    op: MutationOp::Clear,
                    keys: removed_keys,
                    inline_values: None,
                }),
            })
        } else {
            Ok(ClearNamespaceResult {
                deleted_count: 0,
                mutation: None,
            })
        }
    }
}

fn build_merged_config_map(
    parsed_defaults: &BTreeMap<String, TypedEntry>,
    stored: BTreeMap<String, TypedEntry>,
    owner_domain: &str,
) -> BTreeMap<String, ConfigEntryView> {
    let mut result = BTreeMap::new();
    for (k, def_entry) in parsed_defaults {
        let (merged, is_overridden) =
            resolve_config_override(k, def_entry, stored.get(k), owner_domain);
        result.insert(
            k.clone(),
            ConfigEntryView {
                data_type: merged.data_type,
                value: merged.value,
                meta: merged.meta,
                is_overridden,
            },
        );
    }
    for (k, st_entry) in stored {
        result.entry(k).or_insert_with(|| ConfigEntryView {
            data_type: st_entry.data_type,
            value: st_entry.value,
            meta: st_entry.meta,
            is_overridden: true,
        });
    }
    result
}
