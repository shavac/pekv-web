use super::kv::StoreKind;
use super::state::{self, WebStateStore};
use super::topics::TopicMetaValue;
use crate::config;
use crate::error::WebApiError;
use crate::schema::{self, AclResourceKind, ParsedAclResource};
use pekv::{CallerId, PekvEngine, ScopePattern, SecurityMode};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

/// Effective permission level stored in ACL records and returned by `check_effective_acl`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AclLevel {
    /// No access permitted.
    None,
    /// Read and watch access permitted.
    Read,
    /// Read, watch, and write access permitted.
    Write,
    /// Topic subscription access permitted.
    Subscribe,
}

impl AclLevel {
    /// Return the lowercase string name of this ACL level.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::Write => "write",
            Self::Subscribe => "subscribe",
        }
    }

    /// Parse a level string, falling back to [`AclLevel::None`] on unrecognized input.
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        raw.parse().unwrap_or(Self::None)
    }

    /// Return `true` when this level is a valid explicit permission request on `kind`.
    #[must_use]
    pub fn valid_for_request(self, kind: &AclResourceKind) -> bool {
        match kind {
            AclResourceKind::Persist | AclResourceKind::Memory => {
                matches!(self, Self::Read | Self::Write)
            }
            AclResourceKind::Topic => self == Self::Subscribe,
        }
    }

    /// Return `true` when this level may be granted or denied (`None`) on `kind`.
    #[must_use]
    pub fn valid_for_grant(self, kind: &AclResourceKind) -> bool {
        self == Self::None || self.valid_for_request(kind)
    }

    /// Return `true` when `self` satisfies `required` permission for `kind`.
    #[must_use]
    pub fn satisfies(self, required: Self, kind: &AclResourceKind) -> bool {
        match required {
            Self::None => true,
            Self::Read => match kind {
                AclResourceKind::Persist | AclResourceKind::Memory => {
                    matches!(self, Self::Read | Self::Write)
                }
                AclResourceKind::Topic => self == Self::Subscribe,
            },
            Self::Write => {
                matches!(kind, AclResourceKind::Persist | AclResourceKind::Memory)
                    && self == Self::Write
            }
            Self::Subscribe => *kind == AclResourceKind::Topic && self == Self::Subscribe,
        }
    }
}

impl AsRef<str> for AclLevel {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for AclLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AclLevel {
    type Err = WebApiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "none" => Ok(Self::None),
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "subscribe" => Ok(Self::Subscribe),
            other => Err(WebApiError::invalid_argument(format!(
                "Invalid ACL level '{other}': expected 'none', 'read', 'write', or 'subscribe'"
            ))),
        }
    }
}

/// Request lifecycle status in persisted ACL records.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AclStatus {
    /// Awaiting approval from the resource owner.
    Pending,
    /// Explicitly granted by the resource owner or administrator.
    Granted,
    /// Automatically granted for cross-tenant read/subscribe in `Open` mode.
    #[serde(alias = "autogranted", alias = "AutoGranted")]
    AutoGranted,
    /// Explicitly denied or revoked.
    Denied,
}

impl AclStatus {
    /// Return the `snake_case` string name of this status.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Granted => "granted",
            Self::AutoGranted => "auto_granted",
            Self::Denied => "denied",
        }
    }
}

impl AsRef<str> for AclStatus {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for AclStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct AclRecordValue {
    pub(super) level: AclLevel,
    pub(super) status: AclStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) requested_level: Option<AclLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) note: Option<String>,
    #[serde(default, skip_serializing_if = "schema::is_false")]
    pub(super) prior_denied: bool,
    #[serde(default, skip_serializing_if = "schema::is_false")]
    pub(super) auto_granted: bool,
    pub(super) updated_at: i64,
}

/// Full ACL record returned by listing and mutation endpoints.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclRecord {
    /// Owner tenant domain.
    pub owner: String,
    /// Requesting tenant domain.
    pub requester: String,
    /// Canonical resource specifier (`persist:<ns|*>`, `memory:<ns|*>`, `topic:<name|*>`).
    pub resource: String,
    /// Currently granted permission level.
    pub level: AclLevel,
    /// Lifecycle state of the record.
    pub status: AclStatus,
    /// Pending requested upgrade level, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_level: Option<AclLevel>,
    /// Reason message supplied by the requester.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional owner/admin approval note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Whether this record was previously denied (preserving downgrade/upgrade context).
    #[serde(default, skip_serializing_if = "schema::is_false")]
    pub prior_denied: bool,
    /// Whether this record was automatically created under `Open` mode.
    #[serde(default, skip_serializing_if = "schema::is_false")]
    pub auto_granted: bool,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at: i64,
}

impl AclRecord {
    pub(super) fn from_parts(
        owner: &str,
        requester: &str,
        resource: &str,
        v: AclRecordValue,
    ) -> Self {
        Self {
            owner: owner.to_string(),
            requester: requester.to_string(),
            resource: resource.to_string(),
            level: v.level,
            status: v.status,
            requested_level: v.requested_level,
            reason: v.reason,
            note: v.note,
            prior_denied: v.prior_denied,
            auto_granted: v.auto_granted,
            updated_at: v.updated_at,
        }
    }
}

/// Outcome of an effective ACL check query (`GET /acl?target=...&resource=...`).
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclCheckResult {
    /// Whether caller and owner resolve to the same domain.
    pub is_self: bool,
    /// Effective level string (`"self"`, `"none"`, `"read"`, `"write"`, or `"subscribe"`).
    pub effective_level: String,
}

/// Single ACL lookup descriptor used in batch evaluation methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclCheckQuery {
    /// Requesting tenant domain.
    pub caller_domain: String,
    /// Resource owner tenant domain.
    pub owner_domain: String,
    /// Parsed resource specifier.
    pub resource: ParsedAclResource,
}

impl AclCheckQuery {
    /// Construct an [`AclCheckQuery`].
    #[must_use]
    pub fn new(
        caller_domain: impl Into<String>,
        owner_domain: impl Into<String>,
        resource: ParsedAclResource,
    ) -> Self {
        Self {
            caller_domain: caller_domain.into(),
            owner_domain: owner_domain.into(),
            resource,
        }
    }
}

/// Incoming and outgoing ACL records returned for a tenant domain.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclListing {
    /// ACL requests and grants targeting resources owned by the caller.
    pub incoming: Vec<AclRecord>,
    /// ACL requests and grants initiated by the caller against other tenants.
    pub outgoing: Vec<AclRecord>,
}

/// Result of batch-evaluating SSE watch/topic subscription ACLs.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionAclEvaluation {
    /// Effective ACL level resolved for each input query, in order.
    pub levels: Vec<AclLevel>,
    /// Newly created `AutoGranted` records produced when operating in `Open` mode.
    pub auto_granted: Vec<AclRecord>,
}

pub(super) fn effective_record_level(rec: &AclRecordValue, mode: SecurityMode) -> AclLevel {
    if !mode.is_open() && (rec.status == AclStatus::AutoGranted || rec.auto_granted) {
        AclLevel::None
    } else {
        rec.level
    }
}

pub(super) fn read_acl_record_from_engine(
    engine: &PekvEngine,
    owner: &str,
    caller: &str,
    resource: &str,
) -> Result<Option<AclRecordValue>, WebApiError> {
    let scope = state::acl_record_scope(owner, caller, resource)?;
    let Some(kv) = engine.storage().get(&scope) else {
        return Ok(None);
    };
    let rec: AclRecordValue = serde_json::from_value(kv.value)
        .map_err(|e| WebApiError::internal(format!("Corrupt acl_records JSON in pekv: {e}")))?;
    Ok(Some(rec))
}

fn is_topic_public_in_engine(
    engine: &PekvEngine,
    owner_domain: &str,
    topic_name: &str,
) -> Result<bool, WebApiError> {
    let scope = state::topic_meta_scope(owner_domain, topic_name)?;
    let Some(kv) = engine.storage().get(&scope) else {
        return Ok(false);
    };
    let meta: TopicMetaValue = serde_json::from_value(kv.value)
        .map_err(|e| WebApiError::internal(format!("Corrupt topic_meta JSON in pekv: {e}")))?;
    Ok(meta.public)
}

pub(super) fn check_acl_in_engine(
    engine: &PekvEngine,
    protected_config_ns: &str,
    caller_domain: &str,
    owner_domain: &str,
    parsed: &ParsedAclResource,
    security_mode: SecurityMode,
) -> Result<AclLevel, WebApiError> {
    if caller_domain == owner_domain {
        return Ok(match parsed.kind {
            AclResourceKind::Persist | AclResourceKind::Memory => AclLevel::Write,
            AclResourceKind::Topic => AclLevel::Subscribe,
        });
    }

    if parsed.kind == AclResourceKind::Topic
        && !parsed.is_wildcard()
        && is_topic_public_in_engine(engine, owner_domain, parsed.scope.as_str())?
    {
        return Ok(AclLevel::Subscribe);
    }

    let exact_key = parsed.canonical();
    let wild_key = parsed.wildcard();

    let mut blocked_by_exact_deny = false;
    if let Some(rec) = read_acl_record_from_engine(engine, owner_domain, caller_domain, &exact_key)?
    {
        let eff = effective_record_level(&rec, security_mode);
        if eff != AclLevel::None {
            return Ok(if parsed.is_protected_persist(protected_config_ns) {
                AclLevel::Read
            } else {
                eff
            });
        }
        if rec.status == AclStatus::Denied || rec.prior_denied {
            blocked_by_exact_deny = true;
        }
    }

    if !blocked_by_exact_deny
        && !parsed.is_wildcard()
        && let Some(rec) =
            read_acl_record_from_engine(engine, owner_domain, caller_domain, &wild_key)?
    {
        let eff = effective_record_level(&rec, security_mode);
        if eff != AclLevel::None {
            return Ok(if parsed.is_protected_persist(protected_config_ns) {
                AclLevel::Read
            } else {
                eff
            });
        }
    }

    Ok(AclLevel::None)
}

pub(super) fn is_namespace_visible_in_open_mode(
    engine: &PekvEngine,
    caller_domain: &str,
    owner_domain: &str,
    parsed: &ParsedAclResource,
) -> Result<bool, WebApiError> {
    if caller_domain == owner_domain {
        return Ok(true);
    }
    let exact_key = parsed.canonical();
    if let Some(rec) = read_acl_record_from_engine(engine, owner_domain, caller_domain, &exact_key)?
    {
        if rec.level != AclLevel::None {
            return Ok(true);
        }
        if rec.status == AclStatus::Denied || rec.prior_denied {
            return Ok(false);
        }
        return Ok(true);
    }

    let wild_key = parsed.wildcard();
    if let Some(wild) = read_acl_record_from_engine(engine, owner_domain, caller_domain, &wild_key)?
        && wild.level == AclLevel::None
        && (wild.status == AclStatus::Denied || wild.prior_denied)
    {
        return Ok(false);
    }

    Ok(true)
}

fn acl_denied_err(owner: &str, resource: &str, required: AclLevel) -> WebApiError {
    WebApiError::acl_denied(format!(
        "Permission '{}' required on '{resource}' for target '{owner}'",
        required.as_str(),
    ))
    .with_details(serde_json::json!({
        "target_domain": owner,
        "owner": owner,
        "resource": resource,
        "required_level": required.as_str()
    }))
}

fn build_auto_granted_value(level: AclLevel, now_ms: i64) -> AclRecordValue {
    AclRecordValue {
        level,
        status: AclStatus::AutoGranted,
        requested_level: None,
        reason: None,
        note: Some("Auto-granted in open mode".to_string()),
        prior_denied: false,
        auto_granted: true,
        updated_at: now_ms,
    }
}

fn write_acl_record_to_engine(
    engine: &PekvEngine,
    owner: &str,
    requester: &str,
    resource: &str,
    val: &AclRecordValue,
) -> Result<(), WebApiError> {
    let scope = state::acl_record_scope(owner, requester, resource)?;
    let json_val = serde_json::to_value(val)
        .map_err(|e| WebApiError::internal(format!("Failed to serialize acl record: {e}")))?;
    engine
        .put_persistent(&CallerId::System, scope, json_val)
        .map_err(WebApiError::from)?;
    Ok(())
}

impl WebStateStore {
    /// Enforce ACL access for `store:ns`, returning `Some(AclRecord)` when `Open` mode
    /// auto-grants a previously unrecorded cross-tenant `Read` request.
    ///
    /// Cross-tenant `Write` is NEVER auto-granted in either mode.
    pub(super) fn require_data_access_or_auto_grant_sync(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        store: StoreKind,
        ns: &str,
        required: AclLevel,
    ) -> Result<Option<AclRecord>, WebApiError> {
        if !schema::is_valid_namespace(ns) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid namespace '{ns}': must match [A-Za-z0-9_.-] (1..=128 bytes)"
            )));
        }
        if caller_domain == owner_domain {
            return Ok(None);
        }
        let protected_ns = &self.config.protected_config_namespace;
        if store == StoreKind::Persist && ns == protected_ns && required == AclLevel::Write {
            let res_str = format!("persist:{protected_ns}");
            return Err(WebApiError::acl_denied(format!(
                "Reserved namespace '{res_str}' of '{owner_domain}' can only be modified by owner"
            ))
            .with_details(serde_json::json!({
                "target_domain": owner_domain,
                "owner": owner_domain,
                "resource": res_str,
                "required_level": "write"
            })));
        }

        let resource_str = format!("{}:{ns}", store.as_str());
        let parsed = schema::parse_acl_resource(&resource_str)?;
        let mode = self.security_mode();

        let effective = check_acl_in_engine(
            &self.engine,
            protected_ns,
            caller_domain,
            owner_domain,
            &parsed,
            mode,
        )?;
        if effective.satisfies(required, &parsed.kind) {
            return Ok(None);
        }

        if !mode.is_open() || required != AclLevel::Read {
            return Err(acl_denied_err(owner_domain, &resource_str, required));
        }

        let _lock = self.meta_write_lock.lock();
        let exact_key = parsed.canonical();
        let wild_key = parsed.wildcard();
        let now_ms = config::now_unix_ms();

        if let Some(existing) =
            read_acl_record_from_engine(&self.engine, owner_domain, caller_domain, &exact_key)?
        {
            if effective_record_level(&existing, mode).satisfies(AclLevel::Read, &parsed.kind) {
                return Ok(None);
            }
            return Err(acl_denied_err(owner_domain, &resource_str, required));
        }

        if let Some(wild) =
            read_acl_record_from_engine(&self.engine, owner_domain, caller_domain, &wild_key)?
        {
            if wild.level == AclLevel::None
                && (wild.status == AclStatus::Denied || wild.prior_denied)
            {
                return Err(acl_denied_err(owner_domain, &resource_str, required));
            }
            if effective_record_level(&wild, mode).satisfies(AclLevel::Read, &parsed.kind) {
                return Ok(None);
            }
        }

        let val = build_auto_granted_value(AclLevel::Read, now_ms);
        write_acl_record_to_engine(&self.engine, owner_domain, caller_domain, &exact_key, &val)?;
        state::sync_acl_record_to_engine(
            &self.engine,
            &self.config,
            owner_domain,
            caller_domain,
            &exact_key,
            &val,
            mode,
        );
        Ok(Some(AclRecord::from_parts(
            owner_domain,
            caller_domain,
            &exact_key,
            val,
        )))
    }

    /// Check effective ACL permission for `caller_domain` on `(owner_domain, resource)` (read-only).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid `resource` syntax or corrupt stored ACL/topic JSON.
    pub fn check_effective_acl(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        resource: &str,
    ) -> Result<AclCheckResult, WebApiError> {
        let parsed = schema::parse_acl_resource(resource)?;
        if caller_domain == owner_domain {
            return Ok(AclCheckResult {
                is_self: true,
                effective_level: "self".to_string(),
            });
        }
        let eff = check_acl_in_engine(
            &self.engine,
            &self.config.protected_config_namespace,
            caller_domain,
            owner_domain,
            &parsed,
            self.security_mode(),
        )?;
        Ok(AclCheckResult {
            is_self: false,
            effective_level: eff.as_str().to_string(),
        })
    }

    /// Evaluate a batch of [`AclCheckQuery`] items in order (read-only).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if stored ACL or topic metadata JSON is corrupt.
    pub fn check_effective_acl_batch(
        &self,
        queries: &[AclCheckQuery],
    ) -> Result<Vec<AclLevel>, WebApiError> {
        let mode = self.security_mode();
        let protected_ns = &self.config.protected_config_namespace;
        let mut results = Vec::with_capacity(queries.len());
        for query in queries {
            let eff = check_acl_in_engine(
                &self.engine,
                protected_ns,
                &query.caller_domain,
                &query.owner_domain,
                &query.resource,
                mode,
            )?;
            results.push(eff);
        }
        Ok(results)
    }

    /// Evaluate SSE subscription ACLs (`Read` for watches, `Subscribe` for topics), auto-granting
    /// unrecorded cross-tenant `Read`/`Subscribe` requests in `Open` mode.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if ACL/topic metadata is corrupt or storage persistence fails.
    pub async fn check_effective_acl_batch_for_subscriptions(
        &self,
        queries: Vec<AclCheckQuery>,
    ) -> Result<SubscriptionAclEvaluation, WebApiError> {
        if queries.is_empty() {
            return Ok(SubscriptionAclEvaluation {
                levels: Vec::new(),
                auto_granted: Vec::new(),
            });
        }
        if queries.iter().all(|q| q.caller_domain == q.owner_domain) {
            let levels = queries
                .into_iter()
                .map(|q| match q.resource.kind {
                    AclResourceKind::Persist | AclResourceKind::Memory => AclLevel::Write,
                    AclResourceKind::Topic => AclLevel::Subscribe,
                })
                .collect();
            return Ok(SubscriptionAclEvaluation {
                levels,
                auto_granted: Vec::new(),
            });
        }

        let mode = self.security_mode();
        let (mut levels, pending_auto_indices) = collect_pending_subscription_auto_grants(
            &self.engine,
            &self.config.protected_config_namespace,
            mode,
            &queries,
        )?;
        if pending_auto_indices.is_empty() {
            return Ok(SubscriptionAclEvaluation {
                levels,
                auto_granted: Vec::new(),
            });
        }

        let this = self.clone_handles();
        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let auto_granted = apply_pending_subscription_auto_grants(
                &this.engine,
                &this.config,
                mode,
                &queries,
                &pending_auto_indices,
                &mut levels,
            )?;
            Ok(SubscriptionAclEvaluation {
                levels,
                auto_granted,
            })
        })
        .await
    }

    /// Submit a new or upgrade permission request. Preserves lower existing level while pending.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on self-requests, invalid resource/level, protected namespace writes,
    /// active deny cooldown (`429 TOO_MANY_REQUESTS`), or engine failure.
    pub async fn request_acl(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        resource: &str,
        requested_level: AclLevel,
        reason: Option<String>,
    ) -> Result<AclRecord, WebApiError> {
        self.request_acl_at(
            caller_domain,
            owner_domain,
            resource,
            requested_level,
            reason,
            config::now_unix_ms(),
        )
        .await
    }

    /// Timestamp-injectable implementation of `request_acl` for deterministic cooldown testing.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on self-requests, invalid resource/level, protected namespace writes,
    /// active deny cooldown (`429 TOO_MANY_REQUESTS`), or engine failure.
    pub async fn request_acl_at(
        &self,
        caller_domain: &str,
        owner_domain: &str,
        resource: &str,
        requested_level: AclLevel,
        reason: Option<String>,
        now_ms: i64,
    ) -> Result<AclRecord, WebApiError> {
        if caller_domain == owner_domain {
            return Err(WebApiError::invalid_argument(
                "Callers already possess full access to their own resources",
            ));
        }
        let parsed = schema::parse_acl_resource(resource)?;
        if !requested_level.valid_for_request(&parsed.kind) {
            return Err(WebApiError::invalid_argument(format!(
                "Requested level '{}' is not valid for resource '{}'",
                requested_level.as_str(),
                parsed.canonical()
            )));
        }
        if parsed.is_protected_persist(&self.config.protected_config_namespace)
            && requested_level == AclLevel::Write
        {
            return Err(WebApiError::acl_denied(format!(
                "Cannot request 'write' on reserved namespace '{}'",
                parsed.canonical()
            )));
        }

        let canonical_res = parsed.canonical();
        let this = self.clone_handles();
        let mode = self.security_mode();
        let caller = caller_domain.to_string();
        let owner = owner_domain.to_string();
        let clean_reason = reason.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });

        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let cooldown_ms = this.config.acl_deny_cooldown_ms;
            let existing =
                read_acl_record_from_engine(&this.engine, &owner, &caller, &canonical_res)?;

            let (preserved_level, note, prior_denied, auto_granted) = if let Some(prev) = existing {
                if prev.status == AclStatus::Denied
                    && now_ms.saturating_sub(prev.updated_at) < cooldown_ms
                {
                    let retry_ms = cooldown_ms - now_ms.saturating_sub(prev.updated_at);
                    return Err(WebApiError::too_many_requests(format!(
                        "Request for '{canonical_res}' was recently denied; retry in {retry_ms} ms"
                    ))
                    .with_details(serde_json::json!({ "retry_after_ms": retry_ms })));
                }
                (
                    prev.level,
                    prev.note,
                    prev.status == AclStatus::Denied || prev.prior_denied,
                    prev.status == AclStatus::AutoGranted || prev.auto_granted,
                )
            } else {
                (AclLevel::None, None, false, false)
            };

            let next_val = AclRecordValue {
                level: preserved_level,
                status: AclStatus::Pending,
                requested_level: Some(requested_level),
                reason: clean_reason,
                note,
                prior_denied,
                auto_granted,
                updated_at: now_ms,
            };
            write_acl_record_to_engine(&this.engine, &owner, &caller, &canonical_res, &next_val)?;
            state::sync_acl_record_to_engine(
                &this.engine,
                &this.config,
                &owner,
                &caller,
                &canonical_res,
                &next_val,
                mode,
            );
            Ok(AclRecord::from_parts(
                &owner,
                &caller,
                &canonical_res,
                next_val,
            ))
        })
        .await
    }

    /// Approve, modify, or deny/revoke an ACL entry (`level == None` sets `status = Denied`).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid resource/level, attempts to grant `write` on the
    /// protected config namespace, or storage failure.
    pub async fn set_acl_grant(
        &self,
        owner_domain: &str,
        requester_domain: &str,
        resource: &str,
        level: AclLevel,
        note: Option<String>,
    ) -> Result<AclRecord, WebApiError> {
        let parsed = schema::parse_acl_resource(resource)?;
        if !level.valid_for_grant(&parsed.kind) {
            return Err(WebApiError::invalid_argument(format!(
                "Grant level '{}' is not valid for resource '{}'",
                level.as_str(),
                parsed.canonical()
            )));
        }
        if parsed.is_protected_persist(&self.config.protected_config_namespace)
            && level == AclLevel::Write
        {
            return Err(WebApiError::acl_denied(format!(
                "Cannot grant 'write' on reserved namespace '{}'",
                parsed.canonical()
            )));
        }

        let canonical_res = parsed.canonical();
        let now_ms = config::now_unix_ms();
        let this = self.clone_handles();
        let mode = self.security_mode();
        let owner = owner_domain.to_string();
        let requester = requester_domain.to_string();
        let clean_note = note.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });

        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let existing =
                read_acl_record_from_engine(&this.engine, &owner, &requester, &canonical_res)?;
            let status = if level == AclLevel::None {
                AclStatus::Denied
            } else {
                AclStatus::Granted
            };
            let next_val = AclRecordValue {
                level,
                status,
                requested_level: None,
                reason: existing.as_ref().and_then(|e| e.reason.clone()),
                note: clean_note,
                prior_denied: level == AclLevel::None,
                auto_granted: false,
                updated_at: now_ms,
            };
            write_acl_record_to_engine(
                &this.engine,
                &owner,
                &requester,
                &canonical_res,
                &next_val,
            )?;
            state::sync_acl_record_to_engine(
                &this.engine,
                &this.config,
                &owner,
                &requester,
                &canonical_res,
                &next_val,
                mode,
            );
            Ok(AclRecord::from_parts(
                &owner,
                &requester,
                &canonical_res,
                next_val,
            ))
        })
        .await
    }

    /// Permanently remove a persisted ACL record.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid resource, corrupt stored JSON, or storage failure.
    pub async fn delete_acl_record(
        &self,
        owner_domain: &str,
        requester_domain: &str,
        resource: &str,
    ) -> Result<Option<AclRecord>, WebApiError> {
        let parsed = schema::parse_acl_resource(resource)?;
        let canonical_res = parsed.canonical();
        let this = self.clone_handles();
        let owner = owner_domain.to_string();
        let requester = requester_domain.to_string();

        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let scope = state::acl_record_scope(&owner, &requester, &canonical_res)?;
            let prev = this
                .engine
                .delete(&CallerId::System, &scope)
                .map_err(WebApiError::from)?;
            let Some(rec) = prev else {
                return Ok(None);
            };
            let v: AclRecordValue = serde_json::from_value(rec.value)
                .map_err(|e| WebApiError::internal(format!("Corrupt acl record: {e}")))?;
            state::remove_acl_record_from_engine(
                &this.engine,
                &this.config,
                &owner,
                &requester,
                &canonical_res,
            );
            Ok(Some(AclRecord::from_parts(
                &owner,
                &requester,
                &canonical_res,
                v,
            )))
        })
        .await
    }

    /// Fetch incoming and outgoing ACL records for `caller_domain`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid scope patterns or corrupt stored ACL record JSON.
    pub fn list_acl(&self, caller_domain: &str) -> Result<AclListing, WebApiError> {
        let pat =
            ScopePattern::parse("sys:persist:acl_records:*:*:*").map_err(WebApiError::from)?;
        let mut incoming = Vec::new();
        let mut outgoing = Vec::new();
        for kv in self.engine.storage().scan(&pat) {
            let segs = kv.scope.segments();
            if segs.len() != 6 {
                continue;
            }
            let (Some(owner), Some(requester), Some(resource)) = (
                pekv::decode_segment(&segs[3]),
                pekv::decode_segment(&segs[4]),
                pekv::decode_segment(&segs[5]),
            ) else {
                continue;
            };
            if owner != caller_domain && requester != caller_domain {
                continue;
            }
            let val: AclRecordValue = serde_json::from_value(kv.value)
                .map_err(|e| WebApiError::internal(format!("Corrupt acl record: {e}")))?;
            let rec = AclRecord::from_parts(&owner, &requester, &resource, val);
            if owner == caller_domain && requester == caller_domain {
                incoming.push(rec.clone());
                outgoing.push(rec);
            } else if owner == caller_domain {
                incoming.push(rec);
            } else {
                outgoing.push(rec);
            }
        }
        Ok(AclListing { incoming, outgoing })
    }

    /// Fetch every persisted ACL record across all domains, sorted newest first.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid scope patterns or corrupt stored ACL record JSON.
    pub fn list_all_acl(&self) -> Result<Vec<AclRecord>, WebApiError> {
        let pat =
            ScopePattern::parse("sys:persist:acl_records:*:*:*").map_err(WebApiError::from)?;
        let mut records = Vec::new();
        for kv in self.engine.storage().scan(&pat) {
            let segs = kv.scope.segments();
            if segs.len() != 6 {
                continue;
            }
            let (Some(owner), Some(requester), Some(resource)) = (
                pekv::decode_segment(&segs[3]),
                pekv::decode_segment(&segs[4]),
                pekv::decode_segment(&segs[5]),
            ) else {
                continue;
            };
            let val: AclRecordValue = serde_json::from_value(kv.value)
                .map_err(|e| WebApiError::internal(format!("Corrupt acl record: {e}")))?;
            records.push(AclRecord::from_parts(&owner, &requester, &resource, val));
        }
        records.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(records)
    }
}

fn collect_pending_subscription_auto_grants(
    engine: &PekvEngine,
    protected_ns: &str,
    mode: SecurityMode,
    queries: &[AclCheckQuery],
) -> Result<(Vec<AclLevel>, Vec<usize>), WebApiError> {
    let mut levels = Vec::with_capacity(queries.len());
    let mut pending_auto_indices = Vec::new();
    for (idx, q) in queries.iter().enumerate() {
        let eff = check_acl_in_engine(
            engine,
            protected_ns,
            &q.caller_domain,
            &q.owner_domain,
            &q.resource,
            mode,
        )?;
        let required = match q.resource.kind {
            AclResourceKind::Persist | AclResourceKind::Memory => AclLevel::Read,
            AclResourceKind::Topic => AclLevel::Subscribe,
        };
        if mode.is_open()
            && q.caller_domain != q.owner_domain
            && !eff.satisfies(required, &q.resource.kind)
        {
            pending_auto_indices.push(idx);
        }
        levels.push(eff);
    }
    Ok((levels, pending_auto_indices))
}

fn apply_pending_subscription_auto_grants(
    engine: &PekvEngine,
    store_config: &crate::config::WebStoreConfig,
    mode: SecurityMode,
    queries: &[AclCheckQuery],
    pending_auto_indices: &[usize],
    levels: &mut [AclLevel],
) -> Result<Vec<AclRecord>, WebApiError> {
    let now_ms = config::now_unix_ms();
    let mut auto_granted = Vec::new();
    let mut inserted_keys: HashSet<(String, String, String)> = HashSet::new();

    for &idx in pending_auto_indices {
        let q = &queries[idx];
        let caller = q.caller_domain.as_str();
        let owner = q.owner_domain.as_str();
        let parsed = &q.resource;
        let required = match parsed.kind {
            AclResourceKind::Persist | AclResourceKind::Memory => AclLevel::Read,
            AclResourceKind::Topic => AclLevel::Subscribe,
        };

        let current = check_acl_in_engine(
            engine,
            &store_config.protected_config_namespace,
            caller,
            owner,
            parsed,
            mode,
        )?;
        if current.satisfies(required, &parsed.kind) {
            levels[idx] = current;
            continue;
        }

        let exact_key = parsed.canonical();
        let wild_key = parsed.wildcard();

        if read_acl_record_from_engine(engine, owner, caller, &exact_key)?.is_some() {
            continue;
        }
        if let Some(wild) = read_acl_record_from_engine(engine, owner, caller, &wild_key)?
            && wild.level == AclLevel::None
            && (wild.status == AclStatus::Denied || wild.prior_denied)
        {
            continue;
        }

        let val = build_auto_granted_value(required, now_ms);
        let dedup_key = (
            q.owner_domain.clone(),
            q.caller_domain.clone(),
            exact_key.clone(),
        );
        if inserted_keys.insert(dedup_key) {
            write_acl_record_to_engine(engine, owner, caller, &exact_key, &val)?;
            state::sync_acl_record_to_engine(
                engine,
                store_config,
                owner,
                caller,
                &exact_key,
                &val,
                mode,
            );
            auto_granted.push(AclRecord::from_parts(owner, caller, &exact_key, val));
        }
        levels[idx] = required;
    }

    Ok(auto_granted)
}
