//! Composable Axum HTTP/SSE platform router (`/data/*`, `/topics/*`, `/acl*`, `/events*`, `/admin/*`).

use crate::config::{self, WebConfig};
use crate::error::{ApiError, WebApiError};
use crate::hub::{
    self, AcceptedTopic, AcceptedWatch, RegisteredClient, RejectedSub, SseOutbound, TopicSubInput,
    WatchSubInput, WebEventHub,
};
use crate::resolver::{SimpleTenantResolver, TenantIdentity, TenantResolver};
use crate::schema::{self, TypedEntry, WriteEntryInput};
use crate::security::{self, AdminSessionStore, OptionalPeerIp};
use crate::store::{
    AclLevel, AclListing, AclRecord, AclStatus, ClearNamespaceResult, DefaultConfigPresence,
    DeleteEntryResult, EntriesWithAcl, EntryWithAcl, ListEntriesFilter, MsetEntriesResult,
    NamespaceRef, PutEntryResult, StoreKind, TopicUpdateResult, TopicVisibility, WebStateStore,
};
use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRef, Path as AxumPath, Query, State};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing;
use futures_util::stream::{self, Stream};
use http::{HeaderMap, header};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Shared state driving [`platform_routes`] and [`platform_router`].
#[non_exhaustive]
#[derive(Clone)]
pub struct WebRouterState {
    /// Multi-tenant typed KV, ACL workflow, and topic store backed by [`pekv::PekvEngine`].
    pub store: Arc<WebStateStore>,
    /// Multiplexed SSE dispatcher and ACL subscriber registry.
    pub hub: Arc<WebEventHub>,
    /// Host tenant identity and optional default-config resolver.
    pub resolver: Arc<dyn TenantResolver>,
    /// Process-scoped admin session cookie store and brute-force rate limiter.
    pub sessions: AdminSessionStore,
    /// HTTP headers, body limits, security mode, and cookie settings.
    pub config: Arc<WebConfig>,
    /// Cancellation token used to close active SSE connections on graceful shutdown.
    pub cancel: CancellationToken,
}

impl fmt::Debug for WebRouterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebRouterState")
            .field("store", &self.store)
            .field("hub", &self.hub)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WebRouterState {
    /// Construct a [`WebRouterState`] from explicit components.
    #[must_use]
    pub fn new(
        store: Arc<WebStateStore>,
        hub: Arc<WebEventHub>,
        resolver: Arc<dyn TenantResolver>,
        sessions: AdminSessionStore,
        config: Arc<WebConfig>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            store,
            hub,
            resolver,
            sessions,
            config,
            cancel,
        }
    }

    /// Convenience constructor using [`SimpleTenantResolver`], fresh [`WebEventHub`],
    /// fresh [`AdminSessionStore`], and a new [`CancellationToken`].
    #[must_use]
    pub fn with_simple_resolver(store: Arc<WebStateStore>, config: Arc<WebConfig>) -> Self {
        Self {
            store,
            hub: Arc::new(WebEventHub::new()),
            resolver: Arc::new(SimpleTenantResolver::new()),
            sessions: AdminSessionStore::new(),
            config,
            cancel: CancellationToken::new(),
        }
    }
}

/// Extractor enforcing a valid tenant management session for `PUT/DELETE /acl/grants/{requester}`.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct ManageSession {
    /// Resolved calling tenant identity.
    pub caller: TenantIdentity,
}

impl<S> axum::extract::FromRequestParts<S> for ManageSession
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let web = Arc::<WebRouterState>::from_ref(state);
        let caller = security::require_caller_identity(
            &parts.headers,
            &web.config.caller_header,
            web.resolver.as_ref(),
        )?;
        let OptionalPeerIp(peer_ip) = OptionalPeerIp::from_request_parts(parts, state)
            .await
            .unwrap_or(OptionalPeerIp(None));
        security::require_manage_session(
            &parts.headers,
            peer_ip,
            &web.config.security,
            &web.sessions,
            &web.config.admin_cookie_name,
            web.resolver.as_ref(),
            &caller.caller_key,
        )?;
        Ok(Self { caller })
    }
}

/// Extractor enforcing global admin authentication on `/admin/*` endpoints.
#[derive(Clone, Copy, Debug)]
pub struct AdminGuard;

impl<S> axum::extract::FromRequestParts<S> for AdminGuard
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let web = Arc::<WebRouterState>::from_ref(state);
        let OptionalPeerIp(peer_ip) = OptionalPeerIp::from_request_parts(parts, state)
            .await
            .unwrap_or(OptionalPeerIp(None));
        security::require_admin_session(
            &parts.headers,
            peer_ip,
            &web.config.security,
            &web.sessions,
            &web.config.admin_cookie_name,
            web.resolver.as_ref(),
        )?;
        Ok(Self)
    }
}

pub use crate::security::AuthManageBody;

/// Optional SSE connection/auth helper verifying admin session against [`WebRouterState`].
///
/// # Errors
///
/// Returns [`ApiError`] (`UNAUTHORIZED`) when the peer is not auto-unlocked and lacks a valid
/// admin session cookie.
pub fn enforce_admin_session(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    state: &WebRouterState,
) -> Result<(), ApiError> {
    security::require_admin_session(
        headers,
        peer_ip,
        &state.config.security,
        &state.sessions,
        &state.config.admin_cookie_name,
        state.resolver.as_ref(),
    )
    .map_err(ApiError)
}

#[derive(Deserialize)]
struct ListEntriesQuery {
    prefix: Option<String>,
    keys: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct SingleKeyResponse {
    key: String,
    #[serde(flatten)]
    entry: TypedEntry,
}

#[derive(Deserialize)]
struct MsetBody {
    entries: BTreeMap<String, WriteEntryInput>,
}

#[derive(Deserialize)]
struct TopicConfigureBody {
    #[serde(default)]
    public: bool,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
struct TopicPublishBody {
    payload: serde_json::Value,
    #[serde(default)]
    public: Option<bool>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
struct AclQuery {
    target: Option<String>,
    resource: Option<String>,
}

#[derive(Deserialize)]
struct AclRequestBody {
    target: String,
    resource: String,
    level: AclLevel,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct AclGrantBody {
    resource: String,
    level: AclLevel,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
struct AclDeleteQuery {
    resource: String,
}

#[derive(Serialize)]
struct IncomingAclItem {
    #[serde(flatten)]
    record: AclRecord,
    requester_display: serde_json::Value,
}

#[derive(Serialize)]
struct AdminAclItem {
    #[serde(flatten)]
    record: AclRecord,
    owner_display: serde_json::Value,
    requester_display: serde_json::Value,
}

#[derive(Deserialize)]
struct AdminAclGrantBody {
    owner: String,
    requester: String,
    resource: String,
    level: AclLevel,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
struct AdminAclDeleteQuery {
    owner: String,
    requester: String,
    resource: String,
}

#[derive(Deserialize)]
struct UpdateSubscriptionsBody {
    #[serde(default)]
    watches: Vec<WatchSubInput>,
    #[serde(default)]
    topics: Vec<TopicSubInput>,
}

fn parse_csv_keys(raw: Option<&str>) -> Option<Vec<String>> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    })
}

fn resolve_data_target(
    headers: &HeaderMap,
    state: &WebRouterState,
    store_raw: &str,
    owner: &str,
) -> Result<(TenantIdentity, StoreKind, TenantIdentity), ApiError> {
    let caller = security::require_caller_identity(
        headers,
        &state.config.caller_header,
        state.resolver.as_ref(),
    )?;
    let store = store_raw.parse::<StoreKind>()?;
    let target = state.resolver.resolve_target(Some(&caller), owner)?;
    Ok((caller, store, target))
}

fn resolve_admin_owner_and_store(
    state: &WebRouterState,
    store_raw: &str,
    owner: &str,
) -> Result<(StoreKind, TenantIdentity), ApiError> {
    let store = store_raw.parse::<StoreKind>()?;
    let target = state.resolver.resolve_target(None, owner)?;
    Ok((store, target))
}

fn default_entries_for(
    state: &WebRouterState,
    owner_domain: &str,
    store: StoreKind,
    ns: &str,
) -> Arc<BTreeMap<String, TypedEntry>> {
    if store == StoreKind::Persist && ns == state.store.config().protected_config_namespace {
        state
            .resolver
            .default_entries(owner_domain, ns)
            .unwrap_or_default()
    } else {
        Arc::new(BTreeMap::new())
    }
}

fn emit_auto_granted_acl(state: &WebRouterState, rec: Option<AclRecord>) {
    if let Some(record) = rec {
        let display = state.resolver.describe_domain_json(&record.requester);
        state
            .hub
            .publish_acl_changed("auto_granted", &record, Some(&display));
    }
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn data_list_namespaces<S>(
    AxumPath((store_raw, owner)): AxumPath<(String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let default_config = if web.resolver.has_default_config(&target.domain) {
        DefaultConfigPresence::Present
    } else {
        DefaultConfigPresence::Absent
    };
    let namespaces =
        web.store
            .list_namespaces(&caller.domain, &target.domain, store, default_config)?;
    Ok(Json(serde_json::json!({ "namespaces": namespaces })))
}

async fn data_list_entries<S>(
    AxumPath((store_raw, owner, ns)): AxumPath<(String, String, String)>,
    Query(query): Query<ListEntriesQuery>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let keys_vec = parse_csv_keys(query.keys.as_deref());
    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let filter = ListEntriesFilter {
        prefix: query.prefix.as_deref(),
        keys: keys_vec.as_deref(),
        limit: query.limit,
    };
    let EntriesWithAcl {
        entries,
        auto_granted,
    } = web
        .store
        .list_entries_cached_with_acl(&caller.domain, target_ref, filter, &defaults)
        .await?;
    emit_auto_granted_acl(&web, auto_granted);
    Ok(Json(serde_json::json!({ "entries": entries })))
}

async fn data_clear_namespace<S>(
    AxumPath((store_raw, owner, ns)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let ClearNamespaceResult {
        deleted_count,
        mutation,
    } = web
        .store
        .clear_namespace(&caller.domain, target_ref)
        .await?;
    if let Some(m) = mutation {
        web.hub.publish_data_changed(&m, &caller.domain);
    }
    Ok(Json(serde_json::json!({ "deleted": deleted_count })))
}

async fn data_get_key<S>(
    AxumPath((store_raw, owner, ns, key)): AxumPath<(String, String, String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let EntryWithAcl {
        entry,
        auto_granted,
    } = web
        .store
        .get_entry_cached_with_acl(&caller.domain, target_ref, &key, &defaults)
        .await?;
    emit_auto_granted_acl(&web, auto_granted);
    Ok(Json(SingleKeyResponse { key, entry }))
}

async fn data_put_key<S>(
    AxumPath((store_raw, owner, ns, key)): AxumPath<(String, String, String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
    Json(input): Json<WriteEntryInput>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let PutEntryResult { entry, mutation } = web
        .store
        .put_entry_cached(&caller.domain, target_ref, &key, input, &defaults)
        .await?;
    web.hub.publish_data_changed(&mutation, &caller.domain);
    Ok(Json(SingleKeyResponse { key, entry }))
}

async fn data_delete_key<S>(
    AxumPath((store_raw, owner, ns, key)): AxumPath<(String, String, String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let DeleteEntryResult { deleted, mutation } = web
        .store
        .delete_entry(&caller.domain, target_ref, &key)
        .await?;
    if let Some(m) = mutation {
        web.hub.publish_data_changed(&m, &caller.domain);
    }
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn data_mset<S>(
    AxumPath((store_raw, owner, ns)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<MsetBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (caller, store, target) = resolve_data_target(&headers, &web, &store_raw, &owner)?;

    if body.entries.len() > web.config.max_mset_entries {
        return Err(ApiError(WebApiError::invalid_argument(format!(
            "mset batch exceeds maximum {} entries per request (got {})",
            web.config.max_mset_entries,
            body.entries.len()
        ))));
    }

    for k in body.entries.keys() {
        if !schema::is_valid_key(k) {
            return Err(ApiError(WebApiError::invalid_argument(format!(
                "Invalid key '{k}'"
            ))));
        }
    }

    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let MsetEntriesResult { entries, mutation } = web
        .store
        .mset_entries_cached(&caller.domain, target_ref, body.entries, &defaults)
        .await?;
    if let Some(m) = mutation {
        web.hub.publish_data_changed(&m, &caller.domain);
    }
    Ok(Json(serde_json::json!({ "entries": entries })))
}

async fn configure_topic<S>(
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<TopicConfigureBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let caller = security::require_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?;
    let visibility = if body.public {
        TopicVisibility::Public
    } else {
        TopicVisibility::Private
    };
    let TopicUpdateResult {
        meta,
        demoted_to_private,
    } = web
        .store
        .configure_topic(&caller.domain, &name, visibility, body.description)
        .await?;
    if demoted_to_private {
        web.hub
            .prune_unauthorized_for_owner(&web.store, &caller.domain);
    }
    Ok(Json(meta))
}

async fn delete_topic<S>(
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let caller = security::require_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?;
    let existed = web.store.delete_topic(&caller.domain, &name).await?;
    web.hub.remove_topic_subscriptions(&caller.domain, &name);
    Ok(Json(serde_json::json!({ "deleted": existed })))
}

fn validate_topic_payload(
    web: &WebRouterState,
    payload: &serde_json::Value,
) -> Result<(), ApiError> {
    let payload_bytes = serde_json::to_vec(payload).map_err(|e| {
        ApiError(WebApiError::invalid_argument(format!(
            "Invalid topic payload JSON: {e}"
        )))
    })?;
    let max_bytes = web.store.config().max_value_bytes;
    if payload_bytes.len() > max_bytes {
        return Err(ApiError(WebApiError::quota_exceeded(format!(
            "Topic payload size {} bytes exceeds maximum {max_bytes} bytes",
            payload_bytes.len()
        ))));
    }
    Ok(())
}

async fn publish_topic_for_owner(
    web: &WebRouterState,
    owner_domain: &str,
    name: &str,
    body: TopicPublishBody,
) -> Result<Json<serde_json::Value>, ApiError> {
    validate_topic_payload(web, &body.payload)?;

    let visibility = body.public.map(|is_public| {
        if is_public {
            TopicVisibility::Public
        } else {
            TopicVisibility::Private
        }
    });
    let TopicUpdateResult {
        meta,
        demoted_to_private,
    } = web
        .store
        .ensure_topic_for_publish(owner_domain, name, visibility, body.description)
        .await?;
    if demoted_to_private {
        web.hub
            .prune_unauthorized_for_owner(&web.store, owner_domain);
    }
    web.store.publish_topic(owner_domain, name, &body.payload)?;
    let delivered = web
        .hub
        .publish_topic_message(owner_domain, name, &body.payload);
    Ok(Json(serde_json::json!({
        "delivered": delivered,
        "topic": meta
    })))
}

async fn publish_topic<S>(
    AxumPath(name): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<TopicPublishBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let caller = security::require_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?;
    publish_topic_for_owner(&web, &caller.domain, &name, body).await
}

async fn get_acl<S>(
    Query(query): Query<AclQuery>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let Some(caller) = security::optional_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?
    else {
        enforce_admin_session(&headers, peer_ip, &web)?;
        let records_raw = web.store.list_all_acl()?;
        let records: Vec<AdminAclItem> = records_raw
            .into_iter()
            .map(|record| {
                let owner_display = web.resolver.describe_domain_json(&record.owner);
                let requester_display = web.resolver.describe_domain_json(&record.requester);
                AdminAclItem {
                    record,
                    owner_display,
                    requester_display,
                }
            })
            .collect();
        return Ok(Json(serde_json::json!({
            "records": records,
            "security_mode": web.config.security.security_mode
        })));
    };

    if let (Some(target), Some(resource)) = (query.target.as_deref(), query.resource.as_deref()) {
        let parsed = schema::parse_acl_resource(resource)?;
        let target_info = web.resolver.resolve_target(Some(&caller), target)?;
        let chk = web.store.check_effective_acl(
            &caller.domain,
            &target_info.domain,
            &parsed.canonical(),
        )?;
        return Ok(Json(serde_json::json!({
            "is_self": chk.is_self,
            "owner": target_info.domain,
            "resource": parsed.canonical(),
            "effective_level": chk.effective_level
        })));
    }

    let auto_unlocked = security::is_auto_unlocked_peer(&web.config.security, peer_ip);
    if !auto_unlocked && web.config.security.trimmed_admin_token().is_some() {
        let from_manage_referer = headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .and_then(security::parse_url_authority_and_path)
            .is_some_and(|(_, p)| web.resolver.is_manage_referer(&caller.caller_key, p));
        if from_manage_referer {
            let valid_cookie = security::extract_cookie(&headers, &web.config.admin_cookie_name)
                .is_some_and(|tok| web.sessions.is_valid(&tok));
            if !valid_cookie {
                return Err(ApiError(WebApiError::unauthorized(
                    "Remote management requires admin_token authentication",
                )));
            }
        }
    }

    let AclListing {
        incoming: incoming_raw,
        outgoing,
    } = web.store.list_acl(&caller.domain)?;
    let incoming: Vec<IncomingAclItem> = incoming_raw
        .into_iter()
        .map(|record| {
            let requester_display = web.resolver.describe_domain_json(&record.requester);
            IncomingAclItem {
                record,
                requester_display,
            }
        })
        .collect();

    Ok(Json(serde_json::json!({
        "incoming": incoming,
        "outgoing": outgoing
    })))
}

async fn request_acl<S>(
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<AclRequestBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let caller = security::require_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?;
    let target = web.resolver.resolve_target(Some(&caller), &body.target)?;
    let record = web
        .store
        .request_acl(
            &caller.domain,
            &target.domain,
            &body.resource,
            body.level,
            body.reason,
        )
        .await?;

    let display = web.resolver.describe_domain_json(&caller.domain);
    web.hub
        .publish_acl_changed("requested", &record, Some(&display));
    Ok(Json(record))
}

async fn apply_acl_grant_and_broadcast(
    web: &WebRouterState,
    owner_domain: &str,
    requester_domain: &str,
    resource: &str,
    level: AclLevel,
    note: Option<String>,
) -> Result<AclRecord, ApiError> {
    let record = web
        .store
        .set_acl_grant(owner_domain, requester_domain, resource, level, note)
        .await?;

    web.hub
        .prune_unauthorized_for_owner(&web.store, owner_domain);

    let action = if record.level == AclLevel::None {
        "denied"
    } else {
        "granted"
    };
    let display = web.resolver.describe_domain_json(&record.requester);
    web.hub.publish_acl_changed(action, &record, Some(&display));
    Ok(record)
}

async fn remove_acl_grant_and_broadcast(
    web: &WebRouterState,
    owner_domain: &str,
    requester_domain: &str,
    resource: &str,
) -> Result<bool, ApiError> {
    let removed = web
        .store
        .delete_acl_record(owner_domain, requester_domain, resource)
        .await?;

    web.hub
        .prune_unauthorized_for_owner(&web.store, owner_domain);

    if let Some(mut rec) = removed {
        rec.level = AclLevel::None;
        rec.status = AclStatus::Denied;
        rec.requested_level = None;
        rec.updated_at = config::now_unix_ms();
        let display = web.resolver.describe_domain_json(&rec.requester);
        web.hub.publish_acl_changed("revoked", &rec, Some(&display));
        Ok(true)
    } else {
        Ok(false)
    }
}

async fn put_acl_grant<S>(
    AxumPath(requester): AxumPath<String>,
    ManageSession { caller }: ManageSession,
    State(state): State<S>,
    Json(body): Json<AclGrantBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let requester_domain = web.resolver.resolve_requester_domain(&requester)?;
    let record = apply_acl_grant_and_broadcast(
        &web,
        &caller.domain,
        &requester_domain,
        &body.resource,
        body.level,
        body.note,
    )
    .await?;
    Ok(Json(record))
}

async fn delete_acl_grant<S>(
    AxumPath(requester): AxumPath<String>,
    Query(query): Query<AclDeleteQuery>,
    ManageSession { caller }: ManageSession,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let requester_domain = web.resolver.resolve_requester_domain(&requester)?;
    let deleted =
        remove_acl_grant_and_broadcast(&web, &caller.domain, &requester_domain, &query.resource)
            .await?;
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn put_admin_acl<S>(
    _: AdminGuard,
    State(state): State<S>,
    Json(body): Json<AdminAclGrantBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let owner_domain = web.resolver.resolve_requester_domain(&body.owner)?;
    let requester_domain = web.resolver.resolve_requester_domain(&body.requester)?;
    let record = apply_acl_grant_and_broadcast(
        &web,
        &owner_domain,
        &requester_domain,
        &body.resource,
        body.level,
        body.note,
    )
    .await?;
    Ok(Json(record))
}

async fn delete_admin_acl<S>(
    _: AdminGuard,
    Query(query): Query<AdminAclDeleteQuery>,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let owner_domain = web.resolver.resolve_requester_domain(&query.owner)?;
    let requester_domain = web.resolver.resolve_requester_domain(&query.requester)?;
    let deleted =
        remove_acl_grant_and_broadcast(&web, &owner_domain, &requester_domain, &query.resource)
            .await?;
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn admin_list_namespaces<S>(
    _: AdminGuard,
    AxumPath((store_raw, owner)): AxumPath<(String, String)>,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (store, target) = resolve_admin_owner_and_store(&web, &store_raw, &owner)?;
    let default_config = if web.resolver.has_default_config(&target.domain) {
        DefaultConfigPresence::Present
    } else {
        DefaultConfigPresence::Absent
    };
    let namespaces =
        web.store
            .list_namespaces(&target.domain, &target.domain, store, default_config)?;
    Ok(Json(serde_json::json!({
        "owner": target.domain,
        "namespaces": namespaces
    })))
}

async fn admin_list_entries<S>(
    _: AdminGuard,
    AxumPath((store_raw, owner, ns)): AxumPath<(String, String, String)>,
    Query(query): Query<ListEntriesQuery>,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (store, target) = resolve_admin_owner_and_store(&web, &store_raw, &owner)?;
    let keys_vec = parse_csv_keys(query.keys.as_deref());
    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let filter = ListEntriesFilter {
        prefix: query.prefix.as_deref(),
        keys: keys_vec.as_deref(),
        limit: query.limit,
    };
    let EntriesWithAcl { entries, .. } = web
        .store
        .list_entries_cached_with_acl(&target.domain, target_ref, filter, &defaults)
        .await?;
    Ok(Json(serde_json::json!({ "entries": entries })))
}

async fn admin_clear_namespace<S>(
    _: AdminGuard,
    AxumPath((store_raw, owner, ns)): AxumPath<(String, String, String)>,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (store, target) = resolve_admin_owner_and_store(&web, &store_raw, &owner)?;
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let ClearNamespaceResult {
        deleted_count,
        mutation,
    } = web
        .store
        .clear_namespace(&target.domain, target_ref)
        .await?;
    if let Some(m) = mutation {
        web.hub.publish_data_changed(&m, &web.config.admin_domain);
    }
    Ok(Json(serde_json::json!({ "deleted": deleted_count })))
}

async fn admin_put_key<S>(
    _: AdminGuard,
    AxumPath((store_raw, owner, ns, key)): AxumPath<(String, String, String, String)>,
    State(state): State<S>,
    Json(input): Json<WriteEntryInput>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (store, target) = resolve_admin_owner_and_store(&web, &store_raw, &owner)?;
    let defaults = default_entries_for(&web, &target.domain, store, &ns);
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let PutEntryResult { entry, mutation } = web
        .store
        .put_entry_cached(&target.domain, target_ref, &key, input, &defaults)
        .await?;
    web.hub
        .publish_data_changed(&mutation, &web.config.admin_domain);
    Ok(Json(SingleKeyResponse { key, entry }))
}

async fn admin_delete_key<S>(
    _: AdminGuard,
    AxumPath((store_raw, owner, ns, key)): AxumPath<(String, String, String, String)>,
    State(state): State<S>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let (store, target) = resolve_admin_owner_and_store(&web, &store_raw, &owner)?;
    let target_ref = NamespaceRef::new(store, &target.domain, &ns);
    let DeleteEntryResult { deleted, mutation } = web
        .store
        .delete_entry(&target.domain, target_ref, &key)
        .await?;
    if let Some(m) = mutation {
        web.hub.publish_data_changed(&m, &web.config.admin_domain);
    }
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

async fn admin_publish_topic<S>(
    _: AdminGuard,
    AxumPath((owner, name)): AxumPath<(String, String)>,
    State(state): State<S>,
    Json(body): Json<TopicPublishBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let owner_info = web.resolver.resolve_target(None, &owner)?;
    publish_topic_for_owner(&web, &owner_info.domain, &name, body).await
}

/// Core `POST /auth/manage` handler validating optional remote `admin_token` with brute-force
/// throttling and issuing an `HttpOnly` session cookie.
///
/// # Errors
///
/// Returns [`ApiError`] when remote management is disabled, the caller exceeds brute-force
/// rate limits, or `admin_token` is invalid.
pub fn handle_auth_manage(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    web: &WebRouterState,
    body: &AuthManageBody,
) -> Result<Response, ApiError> {
    security::handle_auth_manage_parts(peer_ip, headers, &web.config, &web.sessions, body)
}

async fn auth_manage<S>(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<AuthManageBody>,
) -> Result<Response, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    handle_auth_manage(peer_ip, &headers, &web, &body)
}

struct SseClientGuard {
    hub: Arc<WebEventHub>,
    client_id: String,
}

impl Drop for SseClientGuard {
    fn drop(&mut self) {
        self.hub.unregister_client(&self.client_id);
    }
}

struct StreamState {
    rx: mpsc::Receiver<SseOutbound>,
    initial: Option<SseOutbound>,
    _guard: SseClientGuard,
    cancel: CancellationToken,
}

fn build_sse_response(
    web: &WebRouterState,
    client_id: String,
    rx: mpsc::Receiver<SseOutbound>,
    initial_data: String,
) -> Sse<impl Stream<Item = Result<Event, Infallible>> + use<>> {
    let initial_event = SseOutbound {
        event: "connected",
        data: initial_data,
    };
    let guard = SseClientGuard {
        hub: Arc::clone(&web.hub),
        client_id,
    };
    let cancel = web.cancel.child_token();

    let st = StreamState {
        rx,
        initial: Some(initial_event),
        _guard: guard,
        cancel,
    };

    let event_stream = stream::unfold(st, |mut s| async move {
        if let Some(first) = s.initial.take() {
            let ev = Event::default().event(first.event).data(first.data);
            return Some((Ok::<Event, Infallible>(ev), s));
        }

        tokio::select! {
            () = s.cancel.cancelled() => None,
            item = s.rx.recv() => {
                item.map(|msg| {
                    let ev = Event::default().event(msg.event).data(msg.data);
                    (Ok::<Event, Infallible>(ev), s)
                })
            }
        }
    });

    Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

fn parse_json_query_list<T: serde::de::DeserializeOwned>(
    raw: Option<&str>,
    param_name: &str,
) -> Result<Vec<T>, ApiError> {
    match raw.map(str::trim) {
        Some(trimmed) if !trimmed.is_empty() => serde_json::from_str(trimmed).map_err(|e| {
            ApiError(WebApiError::invalid_argument(format!(
                "Invalid '{param_name}' JSON query parameter: {e}"
            )))
        }),
        _ => Ok(Vec::new()),
    }
}

fn build_connected_event_json(
    client_id: &str,
    caller: &TenantIdentity,
    accepted_watches: &[AcceptedWatch],
    accepted_topics: &[AcceptedTopic],
    rejected: &[RejectedSub],
) -> Result<String, ApiError> {
    let mut obj = serde_json::Map::new();
    obj.insert("client_id".to_string(), serde_json::json!(client_id));
    obj.insert("caller".to_string(), serde_json::json!(caller.caller_key));
    obj.insert("domain".to_string(), serde_json::json!(caller.domain));
    for (k, v) in &caller.extra_connected_fields {
        obj.insert(k.clone(), v.clone());
    }
    obj.insert(
        "accepted".to_string(),
        serde_json::json!({
            "watches": accepted_watches,
            "topics": accepted_topics
        }),
    );
    obj.insert("rejected".to_string(), serde_json::json!(rejected));
    serde_json::to_string(&serde_json::Value::Object(obj))
        .map_err(|e| ApiError(WebApiError::internal(format!("JSON encode failed: {e}"))))
}

async fn sse_events<S>(
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    State(state): State<S>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let mode = query
        .get("mode")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("view");

    if mode == "admin" {
        enforce_admin_session(&headers, peer_ip, &web)?;
        let RegisteredClient { client_id, rx } = web
            .hub
            .try_register_admin_client(&web.config.admin_domain)
            .map_err(ApiError)?;
        let initial_data = serde_json::json!({
            "client_id": client_id,
            "mode": "admin",
            "security_mode": web.config.security.security_mode
        })
        .to_string();
        return Ok(build_sse_response(&web, client_id, rx, initial_data));
    }

    if mode != "view" && mode != "manage" {
        return Err(ApiError(WebApiError::invalid_argument(format!(
            "Invalid mode '{mode}': expected 'view', 'manage', or 'admin'"
        ))));
    }

    let caller_raw = query
        .get(&web.config.sse_caller_param)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(WebApiError::invalid_argument(format!(
                "Missing required '{}' query parameter",
                web.config.sse_caller_param
            )))
        })?;

    let caller = web.resolver.resolve_caller(caller_raw)?;

    let raw_watches: Vec<WatchSubInput> =
        parse_json_query_list(query.get("watches").map(String::as_str), "watches")?;
    let raw_topics: Vec<TopicSubInput> =
        parse_json_query_list(query.get("topics").map(String::as_str), "topics")?;

    let sync_res = hub::evaluate_subscriptions_with_hub(
        web.resolver.as_ref(),
        &web.store,
        Some(&web.hub),
        &caller,
        raw_watches,
        raw_topics,
    )
    .await;

    let RegisteredClient { client_id, rx } = web
        .hub
        .try_register_client(
            caller.caller_key.clone(),
            caller.domain.clone(),
            sync_res.accepted_watches.clone(),
            sync_res.accepted_topics.clone(),
        )
        .map_err(ApiError)?;

    let initial_data = build_connected_event_json(
        &client_id,
        &caller,
        &sync_res.accepted_watches,
        &sync_res.accepted_topics,
        &sync_res.rejected,
    )?;

    Ok(build_sse_response(&web, client_id, rx, initial_data))
}

async fn update_sse_subscriptions<S>(
    AxumPath(client_id): AxumPath<String>,
    headers: HeaderMap,
    State(state): State<S>,
    Json(body): Json<UpdateSubscriptionsBody>,
) -> Result<impl IntoResponse, ApiError>
where
    S: Send + Sync,
    Arc<WebRouterState>: FromRef<S>,
{
    let web = Arc::<WebRouterState>::from_ref(&state);
    let caller = security::require_caller_identity(
        &headers,
        &web.config.caller_header,
        web.resolver.as_ref(),
    )?;
    let sync_res = hub::evaluate_subscriptions_with_hub(
        web.resolver.as_ref(),
        &web.store,
        Some(&web.hub),
        &caller,
        body.watches,
        body.topics,
    )
    .await;

    web.hub.replace_subscriptions(
        &client_id,
        &caller.caller_key,
        sync_res.accepted_watches.clone(),
        sync_res.accepted_topics.clone(),
    )?;

    Ok(Json(serde_json::json!({
        "client_id": client_id,
        "accepted": {
            "watches": sync_res.accepted_watches,
            "topics": sync_res.accepted_topics
        },
        "rejected": sync_res.rejected
    })))
}

/// Composable HTTP/SSE multi-tenant platform routes (health, `/data/*`, `/topics/*`,
/// `/acl*`, `/auth/manage`, `/events*`, and `/admin/*`) without security middleware layers.
///
/// Hosts with custom routes (such as application-specific endpoints) can merge this router and
/// apply [`security::api_security_middleware`] and [`DefaultBodyLimit`] once across the full router.
pub fn platform_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    Arc<WebRouterState>: FromRef<S>,
{
    Router::new()
        .route("/health", routing::get(health))
        .route(
            "/admin/acl",
            routing::put(put_admin_acl::<S>).delete(delete_admin_acl::<S>),
        )
        .route(
            "/admin/data/{store}/{owner}/namespaces",
            routing::get(admin_list_namespaces::<S>),
        )
        .route(
            "/admin/data/{store}/{owner}/ns/{ns}",
            routing::get(admin_list_entries::<S>).delete(admin_clear_namespace::<S>),
        )
        .route(
            "/admin/data/{store}/{owner}/ns/{ns}/keys/{key}",
            routing::put(admin_put_key::<S>).delete(admin_delete_key::<S>),
        )
        .route(
            "/admin/topics/{owner}/{name}",
            routing::post(admin_publish_topic::<S>),
        )
        .route(
            "/data/{store}/{owner}/namespaces",
            routing::get(data_list_namespaces::<S>),
        )
        .route(
            "/data/{store}/{owner}/ns/{ns}",
            routing::get(data_list_entries::<S>).delete(data_clear_namespace::<S>),
        )
        .route(
            "/data/{store}/{owner}/ns/{ns}/keys/{key}",
            routing::get(data_get_key::<S>)
                .put(data_put_key::<S>)
                .delete(data_delete_key::<S>),
        )
        .route(
            "/data/{store}/{owner}/ns/{ns}/mset",
            routing::post(data_mset::<S>),
        )
        .route(
            "/topics/{name}",
            routing::put(configure_topic::<S>)
                .delete(delete_topic::<S>)
                .post(publish_topic::<S>),
        )
        .route("/acl", routing::get(get_acl::<S>))
        .route("/acl/requests", routing::post(request_acl::<S>))
        .route(
            "/acl/grants/{requester}",
            routing::put(put_acl_grant::<S>).delete(delete_acl_grant::<S>),
        )
        .route("/auth/manage", routing::post(auth_manage::<S>))
        .route("/events", routing::get(sse_events::<S>))
        .route(
            "/events/{client_id}/subscriptions",
            routing::put(update_sse_subscriptions::<S>),
        )
}

/// Build a ready-to-serve HTTP/SSE platform router secured with [`security::api_security_middleware`]
/// and `max_body_bytes`.
pub fn platform_router(state: Arc<WebRouterState>) -> Router {
    let max_body = state.config.max_body_bytes;
    let config = Arc::clone(&state.config);
    platform_routes::<Arc<WebRouterState>>()
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            config,
            security::api_security_middleware,
        ))
        .with_state(state)
}
