//! Optional raw `pekv` HTTP/SSE gateway exposing low-level KV, CAS, batch, scan, pub/sub,
//! lease, ACL rule management, and revision-based `/watch` SSE endpoints.
//!
//! # ACL Persistence
//! When [`RawRouterState::persist_acl_rules`] is enabled (the default), `PUT /acl/rules` and
//! `DELETE /acl/rules` automatically persist an ACL snapshot to `sys:persist:acl` via
//! [`pekv::PekvEngine::save_acl_snapshot`], ensuring rules survive restarts cleanly when backed by
//! a persistent `RedbKvBackend`. Host applications mounting [`raw_router()`] on startup should
//! call [`pekv::PekvEngine::load_acl_snapshot`] before serving requests.
//!
//! # Shared-Engine Prefix Isolation
//! When sharing a single [`pekv::PekvEngine`] between [`crate::platform_router`] (`WebStateStore`)
//! and [`mod@crate::raw_router`], configure `pekv` ACL rules so untrusted raw callers cannot read
//! or overwrite the platform store's reserved prefixes (`ns:*`, `shared:*`, and `sys:*` by default).

use crate::config::WebConfig;
use crate::error::{self, ApiError, WebApiError};
use crate::resolver::{SimpleTenantResolver, TenantResolver};
use crate::security::{self, AdminSessionStore, AuthManageBody, CorsRequestKind, OptionalPeerIp};
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, FromRef, Path as AxumPath, Query, State};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing;
use futures_util::stream::{self, Stream};
use http::{HeaderMap, Method, Request, StatusCode, header};
use pekv::{
    AclRule, BatchWriteOp, CallerId, LeaseId, NameScope, PekvEngine, PersistenceMode, ScopeAction,
    ScopePattern,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Shared state required by raw `pekv` HTTP/SSE handlers and [`raw_router`].
#[non_exhaustive]
#[derive(Clone)]
pub struct RawRouterState {
    /// Underlying [`PekvEngine`] instance.
    pub engine: Arc<PekvEngine>,
    /// HTTP security and header configuration.
    pub config: Arc<WebConfig>,
    /// Shared admin session store used to authorize `"system"` callers and `/acl/rules` mutations.
    pub sessions: AdminSessionStore,
    /// Optional host resolver used solely for admin `Referer` validation (defaults to [`SimpleTenantResolver`]).
    pub resolver: Arc<dyn TenantResolver>,
    /// Cancellation token shutting down active `/watch` SSE streams on server shutdown.
    pub cancel: CancellationToken,
    /// Whether `PUT/DELETE /acl/rules` persist an engine snapshot at `sys:persist:acl` (default `true`).
    pub persist_acl_rules: bool,
}

impl fmt::Debug for RawRouterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawRouterState")
            .field("revision", &self.engine.current_revision())
            .field("security_mode", &self.engine.acl().security_mode())
            .field("caller_header", &self.config.caller_header)
            .field("persist_acl_rules", &self.persist_acl_rules)
            .finish_non_exhaustive()
    }
}

impl RawRouterState {
    /// Construct a new [`RawRouterState`] using [`SimpleTenantResolver`] and a fresh [`AdminSessionStore`].
    #[must_use]
    pub fn new(engine: Arc<PekvEngine>, config: Arc<WebConfig>) -> Self {
        Self {
            engine,
            config,
            sessions: AdminSessionStore::new(),
            resolver: Arc::new(SimpleTenantResolver::new()),
            cancel: CancellationToken::new(),
            persist_acl_rules: true,
        }
    }

    /// Attach an existing [`AdminSessionStore`].
    #[must_use]
    pub fn with_sessions(mut self, sessions: AdminSessionStore) -> Self {
        self.sessions = sessions;
        self
    }

    /// Attach a custom [`TenantResolver`] (for admin `Referer` validation).
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn TenantResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Attach a [`CancellationToken`] to coordinate clean SSE stream shutdown.
    #[must_use]
    pub fn with_cancellation(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Configure whether `PUT/DELETE /acl/rules` persist ACL snapshots via
    /// [`pekv::PekvEngine::save_acl_snapshot`] (default `true`).
    #[must_use]
    pub fn with_persist_acl_rules(mut self, persist: bool) -> Self {
        self.persist_acl_rules = persist;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallerRequirement {
    Optional,
    Required,
}

fn resolve_raw_caller(
    headers: &HeaderMap,
    query_caller: Option<&str>,
    peer_ip: Option<IpAddr>,
    state: &RawRouterState,
    requirement: CallerRequirement,
) -> Result<CallerId, ApiError> {
    let hdr_key = state.config.caller_header.to_ascii_lowercase();
    let from_header = match headers.get(hdr_key.as_str()) {
        Some(v) => Some(
            v.to_str()
                .map_err(|_| {
                    ApiError(WebApiError::invalid_argument(format!(
                        "Invalid '{}' header",
                        state.config.caller_header
                    )))
                })?
                .trim(),
        )
        .filter(|s| !s.is_empty()),
        None => None,
    };

    let raw = from_header.or_else(|| query_caller.map(str::trim).filter(|s| !s.is_empty()));
    let Some(caller_str) = raw else {
        if requirement == CallerRequirement::Required
            || state.engine.acl().security_mode().is_strict()
        {
            return Err(ApiError(WebApiError::invalid_argument(format!(
                "Missing required '{}' header",
                state.config.caller_header
            ))));
        }
        return Ok(CallerId::client("anonymous"));
    };

    if caller_str == "system" {
        security::require_admin_session(
            headers,
            peer_ip,
            &state.config.security,
            &state.sessions,
            &state.config.admin_cookie_name,
            state.resolver.as_ref(),
        )?;
        return Ok(CallerId::System);
    }

    Ok(CallerId::client(caller_str))
}

#[derive(Deserialize)]
struct RawPutBody {
    value: serde_json::Value,
    #[serde(default)]
    expected_mod_revision: Option<u64>,
    #[serde(default)]
    lease: Option<u64>,
    #[serde(default)]
    persistence: Option<PersistenceMode>,
}

#[derive(Deserialize)]
struct RawScanQuery {
    pattern: String,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    keys_only: Option<bool>,
}

#[derive(Deserialize)]
struct RawDeleteScanQuery {
    pattern: String,
}

#[derive(Deserialize)]
struct RawBatchOpInput {
    scope: String,
    value: serde_json::Value,
    #[serde(default)]
    expected_mod_revision: Option<u64>,
    #[serde(default)]
    persistence: Option<PersistenceMode>,
}

#[derive(Deserialize)]
struct RawBatchBody {
    ops: Vec<RawBatchOpInput>,
}

#[derive(Deserialize)]
struct RawPublishBody {
    payload: serde_json::Value,
}

#[derive(Deserialize)]
struct RawGrantLeaseBody {
    ttl_ms: u64,
}

#[derive(Deserialize)]
struct RawUpsertAclRuleBody {
    #[serde(default)]
    caller: Option<String>,
    pattern: String,
    actions: Vec<ScopeAction>,
    #[serde(default)]
    deny: bool,
    #[serde(default)]
    priority: Option<i32>,
}

#[derive(Deserialize)]
struct RawDeleteAclRuleQuery {
    #[serde(default)]
    caller: Option<String>,
    pattern: String,
}

#[derive(Serialize)]
struct RawWatchConnected {
    pattern: String,
    current_revision: u64,
}

fn parse_scope(raw: &str) -> Result<NameScope, ApiError> {
    NameScope::parse(raw).map_err(|e| ApiError(error::map_pekv_error(e)))
}

fn parse_pattern(raw: &str) -> Result<ScopePattern, ApiError> {
    ScopePattern::parse(raw).map_err(|e| ApiError(error::map_pekv_error(e)))
}

async fn raw_health(State(state): State<Arc<RawRouterState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "revision": state.engine.current_revision(),
        "security_mode": state.engine.acl().security_mode()
    }))
}

async fn raw_get_key(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(scope_raw): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Optional)?;
    let scope = parse_scope(&scope_raw)?;
    let rec = state
        .engine
        .get(&caller, &scope)
        .map_err(|e| ApiError(error::map_pekv_error(e)))?
        .ok_or_else(|| {
            ApiError(WebApiError::key_not_found(format!(
                "Key '{scope}' not found"
            )))
        })?;
    Ok(Json(rec))
}

async fn raw_put_key(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(scope_raw): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<RawPutBody>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let scope = parse_scope(&scope_raw)?;

    if body.lease.is_some() && body.expected_mod_revision.is_some() {
        return Err(ApiError(WebApiError::invalid_argument(
            "Cannot combine 'lease' with 'expected_mod_revision' in a single write",
        )));
    }

    let rec = if let Some(lease_id) = body.lease {
        if let Some(mode) = body.persistence
            && mode != PersistenceMode::Volatile
        {
            return Err(ApiError(WebApiError::lease_conflict(
                "Leased keys must use volatile persistence",
            )));
        }
        let engine = Arc::clone(&state.engine);
        let value = body.value;
        let lid = LeaseId(lease_id);
        if engine.storage().backend().is_blocking() {
            tokio::task::spawn_blocking(move || engine.put_with_lease(&caller, scope, value, lid))
                .await
                .map_err(|e| {
                    ApiError(WebApiError::internal(format!(
                        "Blocking lease write task failed: {e}"
                    )))
                })?
                .map_err(|e| ApiError(error::map_pekv_error(e)))?
        } else {
            engine
                .put_with_lease(&caller, scope, value, lid)
                .map_err(|e| ApiError(error::map_pekv_error(e)))?
        }
    } else if let Some(expected_rev) = body.expected_mod_revision {
        let persistence = body.persistence.unwrap_or(PersistenceMode::Auto);
        let op =
            BatchWriteOp::cas(scope, Some(expected_rev), body.value).with_persistence(persistence);
        let mut committed = state
            .engine
            .compare_and_swap_batch_async(&caller, vec![op])
            .await
            .map_err(|e| ApiError(error::map_pekv_error(e)))?;
        committed
            .pop()
            .ok_or_else(|| ApiError(WebApiError::internal("CAS batch returned empty record set")))?
    } else {
        match body.persistence.unwrap_or(PersistenceMode::Auto) {
            PersistenceMode::Persistent => state
                .engine
                .put_persistent_async(&caller, scope, body.value)
                .await
                .map_err(|e| ApiError(error::map_pekv_error(e)))?,
            PersistenceMode::Volatile => state
                .engine
                .put_volatile_async(&caller, scope, body.value)
                .await
                .map_err(|e| ApiError(error::map_pekv_error(e)))?,
            _ => state
                .engine
                .put_async(&caller, scope, body.value)
                .await
                .map_err(|e| ApiError(error::map_pekv_error(e)))?,
        }
    };

    Ok(Json(rec))
}

async fn raw_delete_key(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(scope_raw): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let scope = parse_scope(&scope_raw)?;
    let prev = state
        .engine
        .delete_async(&caller, &scope)
        .await
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(serde_json::json!({
        "deleted": prev.is_some(),
        "record": prev
    })))
}

async fn raw_scan(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Query(query): Query<RawScanQuery>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Optional)?;
    let pattern = parse_pattern(&query.pattern)?;

    if query.after.is_some() || query.limit.is_some() {
        let after = query.after.as_deref().map(parse_scope).transpose()?;
        let limit = query.limit.unwrap_or(100).clamp(1, 10_000);
        let page = state
            .engine
            .scan_page(&caller, &pattern, after.as_ref(), limit)
            .map_err(|e| ApiError(error::map_pekv_error(e)))?;
        return Ok(Json(serde_json::json!({
            "records": page.records,
            "revision": page.revision,
            "has_more": page.has_more,
            "next_cursor": page.next_cursor
        })));
    }

    if query.keys_only.unwrap_or(false) {
        let rev = state.engine.current_revision();
        let keys = state
            .engine
            .scan_keys(&caller, &pattern)
            .map_err(|e| ApiError(error::map_pekv_error(e)))?;
        return Ok(Json(serde_json::json!({
            "keys": keys,
            "revision": rev
        })));
    }

    let (records, revision) = state
        .engine
        .scan_with_revision(&caller, &pattern)
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(serde_json::json!({
        "records": records,
        "revision": revision,
        "has_more": false
    })))
}

async fn raw_delete_scan(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Query(query): Query<RawDeleteScanQuery>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let pattern = parse_pattern(&query.pattern)?;
    let removed = state
        .engine
        .delete_matching_async(&caller, &pattern)
        .await
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(serde_json::json!({
        "deleted": removed.len(),
        "records": removed
    })))
}

async fn raw_batch(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<RawBatchBody>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    if body.ops.len() > state.config.max_mset_entries {
        return Err(ApiError(WebApiError::invalid_argument(format!(
            "Batch exceeds maximum {} operations per request (got {})",
            state.config.max_mset_entries,
            body.ops.len()
        ))));
    }

    let mut ops = Vec::with_capacity(body.ops.len());
    for item in body.ops {
        let scope = parse_scope(&item.scope)?;
        let op = match item.expected_mod_revision {
            Some(rev) => BatchWriteOp::cas(scope, Some(rev), item.value),
            None => BatchWriteOp::put(scope, item.value),
        }
        .with_persistence(item.persistence.unwrap_or(PersistenceMode::Auto));
        ops.push(op);
    }

    let records = state
        .engine
        .compare_and_swap_batch_async(&caller, ops)
        .await
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(serde_json::json!({ "records": records })))
}

async fn raw_publish(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(scope_raw): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<RawPublishBody>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let scope = parse_scope(&scope_raw)?;
    let revision = state
        .engine
        .publish(&caller, scope, body.payload)
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(serde_json::json!({ "revision": revision })))
}

async fn raw_grant_lease(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<RawGrantLeaseBody>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    if body.ttl_ms == 0 {
        return Err(ApiError(WebApiError::invalid_argument(
            "Lease 'ttl_ms' must be greater than 0",
        )));
    }
    let grant = state
        .engine
        .grant_lease(&caller, Duration::from_millis(body.ttl_ms));
    Ok(Json(grant))
}

async fn raw_keep_alive_lease(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(lease_id): AxumPath<u64>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let grant = state
        .engine
        .keep_alive_lease(&caller, LeaseId(lease_id))
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(Json(grant))
}

async fn raw_revoke_lease(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    AxumPath(lease_id): AxumPath<u64>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    let caller = resolve_raw_caller(&headers, None, peer_ip, &state, CallerRequirement::Required)?;
    let engine = Arc::clone(&state.engine);
    let lid = LeaseId(lease_id);
    let deleted_scopes = if engine.storage().backend().is_blocking() {
        tokio::task::spawn_blocking(move || engine.revoke_lease(&caller, lid))
            .await
            .map_err(|e| {
                ApiError(WebApiError::internal(format!(
                    "Blocking lease revoke task failed: {e}"
                )))
            })?
            .map_err(|e| ApiError(error::map_pekv_error(e)))?
    } else {
        engine
            .revoke_lease(&caller, lid)
            .map_err(|e| ApiError(error::map_pekv_error(e)))?
    };
    Ok(Json(serde_json::json!({
        "revoked": true,
        "deleted_scopes": deleted_scopes
    })))
}

async fn raw_list_acl_rules(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    security::require_admin_session(
        &headers,
        peer_ip,
        &state.config.security,
        &state.sessions,
        &state.config.admin_cookie_name,
        state.resolver.as_ref(),
    )?;
    let snap = state.engine.acl().export_snapshot();
    Ok(Json(serde_json::json!({
        "security_mode": snap.security_mode,
        "owner_prefixes": snap.owner_prefixes,
        "public_read_prefixes": snap.public_read_prefixes,
        "rules": snap.rules
    })))
}

async fn raw_upsert_acl_rule(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<RawUpsertAclRuleBody>,
) -> Result<impl IntoResponse, ApiError> {
    security::require_admin_session(
        &headers,
        peer_ip,
        &state.config.security,
        &state.sessions,
        &state.config.admin_cookie_name,
        state.resolver.as_ref(),
    )?;
    let pattern = parse_pattern(&body.pattern)?;
    let caller = body
        .caller
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(CallerId::client);
    let mut rule = if body.deny {
        AclRule::deny(caller, pattern, body.actions)
    } else {
        AclRule::allow(caller, pattern, body.actions)
    };
    if let Some(p) = body.priority {
        rule = rule.with_priority(p);
    }
    state.engine.acl().upsert_rule(rule.clone());
    persist_raw_acl_snapshot(&state).await?;
    Ok(Json(rule))
}

async fn persist_raw_acl_snapshot(state: &RawRouterState) -> Result<(), ApiError> {
    if !state.persist_acl_rules {
        return Ok(());
    }
    let engine = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || engine.save_acl_snapshot())
        .await
        .map_err(|e| {
            ApiError(WebApiError::internal(format!(
                "ACL snapshot task failed: {e}"
            )))
        })?
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;
    Ok(())
}

async fn raw_auth_manage(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
    Json(body): Json<AuthManageBody>,
) -> Result<Response, ApiError> {
    security::handle_auth_manage_parts(peer_ip, &headers, &state.config, &state.sessions, &body)
}

async fn raw_delete_acl_rule(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Query(query): Query<RawDeleteAclRuleQuery>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<impl IntoResponse, ApiError> {
    security::require_admin_session(
        &headers,
        peer_ip,
        &state.config.security,
        &state.sessions,
        &state.config.admin_cookie_name,
        state.resolver.as_ref(),
    )?;
    let pattern = parse_pattern(&query.pattern)?;
    let caller = query
        .caller
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(CallerId::client);
    state.engine.acl().remove_rules(caller.as_ref(), &pattern);
    persist_raw_acl_snapshot(&state).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

struct WatchStreamState {
    sub: pekv::WatchSubscription,
    initial: Option<String>,
    cancel: CancellationToken,
    finished: bool,
}

async fn raw_watch(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    State(state): State<Arc<RawRouterState>>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let query_caller = query
        .get(&state.config.sse_caller_param)
        .or_else(|| query.get("caller"))
        .map(String::as_str);
    let caller = resolve_raw_caller(
        &headers,
        query_caller,
        peer_ip,
        &state,
        CallerRequirement::Optional,
    )?;
    let raw_pattern = query
        .get("pattern")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(WebApiError::invalid_argument(
                "Missing required 'pattern' query parameter",
            ))
        })?;
    let pattern = parse_pattern(raw_pattern)?;

    let mut start_revision = match query.get("start_revision").map(|s| s.trim()) {
        Some(raw) if !raw.is_empty() => Some(raw.parse::<u64>().map_err(|_| {
            ApiError(WebApiError::invalid_argument(format!(
                "Invalid 'start_revision' integer '{raw}'"
            )))
        })?),
        _ => None,
    };
    if start_revision.is_none()
        && let Some(last_id) = headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    {
        start_revision = Some(last_id.saturating_add(1));
    }

    let current_revision = state.engine.current_revision();
    let sub = state
        .engine
        .watch(&caller, pattern.clone(), start_revision)
        .map_err(|e| ApiError(error::map_pekv_error(e)))?;

    let initial_data = serde_json::to_string(&RawWatchConnected {
        pattern: pattern.to_string(),
        current_revision,
    })
    .unwrap_or_else(|_| "{}".to_string());

    let st = WatchStreamState {
        sub,
        initial: Some(initial_data),
        cancel: state.cancel.child_token(),
        finished: false,
    };

    let event_stream = stream::unfold(st, |mut s| async move {
        if let Some(first) = s.initial.take() {
            let ev = Event::default().event("connected").data(first);
            return Some((Ok::<Event, Infallible>(ev), s));
        }
        if s.finished {
            return None;
        }

        tokio::select! {
            () = s.cancel.cancelled() => None,
            next_ev = s.sub.next() => match next_ev? {
                Ok(watch_ev) => {
                    let rev_id = watch_ev.revision.to_string();
                    let payload = serde_json::to_string(&watch_ev).unwrap_or_else(|_| "{}".to_string());
                    let ev = Event::default().id(rev_id).event("watch").data(payload);
                    Some((Ok::<Event, Infallible>(ev), s))
                }
                Err(err) => {
                    let api_err = error::map_pekv_error(err);
                    let payload = api_err.to_json_envelope().to_string();
                    s.finished = true;
                    let ev = Event::default().event("watch.error").data(payload);
                    Some((Ok::<Event, Infallible>(ev), s))
                }
            }
        }
    });

    Ok(Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

async fn raw_security_middleware(
    State(state): State<Arc<RawRouterState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mode = state.config.security.security_mode;
    let req_origin = req.headers().get(header::ORIGIN).cloned();

    if mode.is_open() && *req.method() == Method::OPTIONS {
        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        security::attach_permissive_cors(
            res.headers_mut(),
            &state.config.caller_header,
            req_origin.as_ref(),
            CorsRequestKind::Preflight,
        );
        return res;
    }

    if mode.is_strict()
        && let Err(err) = security::validate_host_header(req.headers(), &state.config.security)
    {
        return ApiError(err).into_response();
    }

    let finalize = |mut res: Response| -> Response {
        if mode.is_open() {
            security::attach_permissive_cors(
                res.headers_mut(),
                &state.config.caller_header,
                req_origin.as_ref(),
                CorsRequestKind::Standard,
            );
        }
        res
    };

    let is_write = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    if is_write
        && mode.is_strict()
        && let Err(err) = security::validate_same_origin_write(req.headers())
    {
        return finalize(ApiError(err).into_response());
    }

    finalize(next.run(req).await)
}

/// Composable raw `pekv` HTTP/SSE routes (KV, CAS, atomic batch, scan/pagination,
/// pub/sub, lease lifecycle, admin auth session, ACL rule management, and revision-based `/watch` SSE).
pub fn raw_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    Arc<RawRouterState>: FromRef<S>,
{
    Router::new()
        .route("/health", routing::get(raw_health))
        .route("/auth/manage", routing::post(raw_auth_manage))
        .route(
            "/kv/{scope}",
            routing::get(raw_get_key)
                .put(raw_put_key)
                .delete(raw_delete_key),
        )
        .route("/scan", routing::get(raw_scan).delete(raw_delete_scan))
        .route("/batch", routing::post(raw_batch))
        .route("/publish/{scope}", routing::post(raw_publish))
        .route("/leases", routing::post(raw_grant_lease))
        .route(
            "/leases/{id}/keepalive",
            routing::post(raw_keep_alive_lease),
        )
        .route("/leases/{id}", routing::delete(raw_revoke_lease))
        .route(
            "/acl/rules",
            routing::get(raw_list_acl_rules)
                .put(raw_upsert_acl_rule)
                .delete(raw_delete_acl_rule),
        )
        .route("/watch", routing::get(raw_watch))
}

/// Build the complete raw `pekv` HTTP/SSE router secured by host/origin/CORS middleware and body limits.
pub fn raw_router(state: Arc<RawRouterState>) -> Router {
    let max_body = state.config.max_body_bytes;
    raw_routes::<Arc<RawRouterState>>()
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            raw_security_middleware,
        ))
        .with_state(state)
}
