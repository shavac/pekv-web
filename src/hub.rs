//! Real-time multiplexed SSE connection registry and ACL-filtered event dispatcher.

use crate::config;
use crate::error::WebApiError;
use crate::resolver::{TenantIdentity, TenantResolver};
use crate::schema::{self, AclResourceKind, ParsedAclResource};
use crate::store::{
    AclCheckQuery, AclLevel, AclRecord, AclStatus, DataMutationResult, MutationOp, StoreKind,
    WebStateStore,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{broadcast, mpsc};

/// Default maximum number of concurrent SSE client connections permitted by [`WebEventHub`].
pub const DEFAULT_MAX_SSE_CLIENTS: usize = 1024;

/// Default bounded outbound frame buffer capacity per SSE client connection.
pub const DEFAULT_SSE_CHANNEL_CAPACITY: usize = 128;

/// Outbound SSE event frame queued from [`WebEventHub`] to a connected client task.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct SseOutbound {
    /// Event frame name (e.g., `"data.changed"`, `"topic.message"`, `"acl.changed"`).
    pub event: &'static str,
    /// JSON-encoded event payload.
    pub data: String,
}

/// Newly registered SSE client handle returned by [`WebEventHub`] registration methods.
#[non_exhaustive]
#[derive(Debug)]
pub struct RegisteredClient {
    /// Unique server-assigned SSE client identifier.
    pub client_id: String,
    /// Bounded outbound event receiver feeding the client's SSE response stream.
    pub rx: mpsc::Receiver<SseOutbound>,
}

/// Client-requested data watch subscription.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WatchSubInput {
    /// Storage kind (`"persist"` or `"memory"`).
    pub store: String,
    /// Target owner identifier or domain.
    pub owner: String,
    /// Namespace to watch.
    pub namespace: String,
    /// Optional key prefix filter.
    #[serde(default)]
    pub prefix: Option<String>,
}

/// Client-requested topic subscription.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TopicSubInput {
    /// Topic owner identifier or domain.
    pub owner: String,
    /// Topic name.
    pub topic: String,
}

/// ACL-verified watch subscription stored on an active client connection.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AcceptedWatch {
    /// Verified storage kind.
    pub store: StoreKind,
    /// Canonical owner domain.
    pub owner: String,
    /// Original owner specifier supplied by the client.
    pub requested_owner: String,
    /// Watched namespace.
    pub namespace: String,
    /// Optional key prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

/// ACL-verified topic subscription stored on an active client connection.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AcceptedTopic {
    /// Canonical topic owner domain.
    pub owner: String,
    /// Original owner specifier supplied by the client.
    pub requested_owner: String,
    /// Topic name.
    pub topic: String,
}

/// Diagnostic item returned for denied or invalid subscriptions.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RejectedSub {
    /// Subscription category (`"watch"` or `"topic"`).
    pub kind: &'static str,
    /// Requested owner specifier.
    pub owner: String,
    /// Requested namespace or topic name.
    pub target: String,
    /// Error code describing why the subscription was rejected.
    pub code: &'static str,
    /// Human-readable rejection reason.
    pub message: String,
}

/// Combined outcome of validating a batch of watches and topics.
#[non_exhaustive]
#[derive(Clone, Debug, Default, Serialize)]
pub struct SubscriptionSyncResult {
    /// Subscriptions accepted after ACL evaluation.
    pub accepted_watches: Vec<AcceptedWatch>,
    /// Topics accepted after ACL evaluation.
    pub accepted_topics: Vec<AcceptedTopic>,
    /// Subscriptions rejected due to validation or ACL errors.
    pub rejected: Vec<RejectedSub>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientRole {
    Tenant,
    Admin,
}

struct SseClientRecord {
    role: ClientRole,
    caller_key: String,
    domain: String,
    watches: Vec<AcceptedWatch>,
    topics: Vec<AcceptedTopic>,
    tx: mpsc::Sender<SseOutbound>,
}

#[derive(Serialize)]
struct DataChangedPayload<'a> {
    store: StoreKind,
    owner: &'a str,
    namespace: &'a str,
    op: MutationOp,
    keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    values: Option<BTreeMap<String, serde_json::Value>>,
    by: &'a str,
    ts: i64,
}

#[derive(Serialize)]
struct TopicMessagePayload<'a> {
    owner: &'a str,
    topic: &'a str,
    payload: &'a serde_json::Value,
    ts: i64,
}

#[derive(Serialize)]
struct AclChangedPayload<'a> {
    action: &'a str,
    owner: &'a str,
    requester: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester_display: Option<&'a serde_json::Value>,
    resource: &'a str,
    level: AclLevel,
    status: AclStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_level: Option<AclLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
    ts: i64,
}

enum PruneTarget {
    Watch {
        cid: String,
        store: StoreKind,
        namespace: String,
    },
    Topic {
        cid: String,
        topic: String,
    },
}

struct PruneCandidate {
    cid: String,
    caller_domain: String,
    watches: Vec<AcceptedWatch>,
    topics: Vec<AcceptedTopic>,
}

struct StagedWatch {
    store_kind: StoreKind,
    owner_domain: String,
    requested_owner: String,
    namespace: String,
    prefix: Option<String>,
    parsed: ParsedAclResource,
}

struct StagedTopic {
    owner_domain: String,
    requested_owner: String,
    topic: String,
    parsed: ParsedAclResource,
}

/// Real-time multiplexed SSE connection registry and ACL-filtered event dispatcher.
pub struct WebEventHub {
    clients: RwLock<HashMap<String, SseClientRecord>>,
    next_id: AtomicU64,
    acl_notify_tx: broadcast::Sender<()>,
    max_clients: usize,
    channel_capacity: usize,
}

impl fmt::Debug for WebEventHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebEventHub")
            .field("client_count", &self.client_count())
            .field("max_clients", &self.max_clients)
            .field("channel_capacity", &self.channel_capacity)
            .finish_non_exhaustive()
    }
}

impl Default for WebEventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl WebEventHub {
    /// Construct a new empty [`WebEventHub`] using [`DEFAULT_MAX_SSE_CLIENTS`] and
    /// [`DEFAULT_SSE_CHANNEL_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_CHANNEL_CAPACITY)
    }

    /// Construct a new empty [`WebEventHub`] with explicit connection and outbound queue limits.
    #[must_use]
    pub fn with_limits(max_clients: usize, channel_capacity: usize) -> Self {
        let (acl_notify_tx, _) = broadcast::channel(64);
        Self {
            clients: RwLock::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            acl_notify_tx,
            max_clients: max_clients.max(1),
            channel_capacity: channel_capacity.max(1),
        }
    }

    /// Return the configured maximum number of concurrent SSE connections.
    #[must_use]
    pub fn max_clients(&self) -> usize {
        self.max_clients
    }

    /// Return the configured outbound channel buffer capacity per SSE client.
    #[must_use]
    pub fn channel_capacity(&self) -> usize {
        self.channel_capacity
    }

    /// Subscribe to notifications fired whenever ACL records change.
    #[must_use]
    pub fn subscribe_acl_changes(&self) -> broadcast::Receiver<()> {
        self.acl_notify_tx.subscribe()
    }

    /// Return the count of currently connected SSE clients.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.read().len()
    }

    /// Register a tenant subscriber with its validated watches and topics.
    ///
    /// # Errors
    ///
    /// Returns `429 TOO_MANY_REQUESTS` [`WebApiError`] when [`Self::max_clients`] is reached.
    pub fn try_register_client(
        &self,
        caller_key: String,
        domain: String,
        watches: Vec<AcceptedWatch>,
        topics: Vec<AcceptedTopic>,
    ) -> Result<RegisteredClient, WebApiError> {
        self.try_register_client_inner(ClientRole::Tenant, caller_key, domain, watches, topics)
    }

    /// Register a privileged admin subscriber receiving all global change notifications.
    ///
    /// # Errors
    ///
    /// Returns `429 TOO_MANY_REQUESTS` [`WebApiError`] when [`Self::max_clients`] is reached.
    pub fn try_register_admin_client(
        &self,
        admin_domain: &str,
    ) -> Result<RegisteredClient, WebApiError> {
        self.try_register_client_inner(
            ClientRole::Admin,
            "admin".to_string(),
            admin_domain.to_string(),
            Vec::new(),
            Vec::new(),
        )
    }

    /// Register a tenant subscriber with its validated watches and topics.
    ///
    /// Prefer [`Self::try_register_client`] when handling concurrent connection limits directly;
    /// if capacity is full, this falls back to a closed receiver without tracking the overflow
    /// connection.
    pub fn register_client(
        &self,
        caller_key: String,
        domain: String,
        watches: Vec<AcceptedWatch>,
        topics: Vec<AcceptedTopic>,
    ) -> RegisteredClient {
        if let Ok(reg) = self.try_register_client(caller_key, domain, watches, topics) {
            reg
        } else {
            let (_tx, rx) = mpsc::channel(1);
            let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
            RegisteredClient {
                client_id: format!("c_rejected_{seq}"),
                rx,
            }
        }
    }

    /// Register a privileged admin subscriber receiving all global change notifications.
    ///
    /// Prefer [`Self::try_register_admin_client`] when handling concurrent connection limits.
    pub fn register_admin_client(&self, admin_domain: &str) -> RegisteredClient {
        if let Ok(reg) = self.try_register_admin_client(admin_domain) {
            reg
        } else {
            let (_tx, rx) = mpsc::channel(1);
            let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
            RegisteredClient {
                client_id: format!("c_rejected_{seq}"),
                rx,
            }
        }
    }

    fn try_register_client_inner(
        &self,
        role: ClientRole,
        caller_key: String,
        domain: String,
        watches: Vec<AcceptedWatch>,
        topics: Vec<AcceptedTopic>,
    ) -> Result<RegisteredClient, WebApiError> {
        let mut map = self.clients.write();
        if map.len() >= self.max_clients {
            return Err(WebApiError::too_many_requests(format!(
                "Too many concurrent SSE connections (limit: {})",
                self.max_clients
            )));
        }
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let client_id = format!("c_{seq}");
        let (tx, rx) = mpsc::channel(self.channel_capacity);
        map.insert(
            client_id.clone(),
            SseClientRecord {
                role,
                caller_key,
                domain,
                watches,
                topics,
                tx,
            },
        );
        Ok(RegisteredClient { client_id, rx })
    }

    /// Remove a disconnected client by `client_id`.
    pub fn unregister_client(&self, client_id: &str) {
        self.clients.write().remove(client_id);
    }

    /// Replace active watch and topic subscriptions for `client_id`.
    ///
    /// # Errors
    ///
    /// Returns `CLIENT_NOT_FOUND` if `client_id` is disconnected, or `ACL_DENIED` if the caller
    /// does not own `client_id`.
    pub fn replace_subscriptions(
        &self,
        client_id: &str,
        expected_caller_key: &str,
        watches: Vec<AcceptedWatch>,
        topics: Vec<AcceptedTopic>,
    ) -> Result<(), WebApiError> {
        let mut map = self.clients.write();
        let Some(rec) = map.get_mut(client_id) else {
            return Err(WebApiError::client_not_found(format!(
                "SSE client '{client_id}' not found or already closed"
            )));
        };
        if rec.caller_key != expected_caller_key {
            return Err(WebApiError::acl_denied(format!(
                "SSE client '{client_id}' belongs to another caller"
            )));
        }
        rec.watches = watches;
        rec.topics = topics;
        Ok(())
    }

    /// Broadcast a `data.changed` frame to matching watch clients and admin clients.
    pub fn publish_data_changed(&self, mutation: &DataMutationResult, by_domain: &str) {
        let ts = config::now_unix_ms();
        let map = self.clients.read();

        for (client_id, rec) in map.iter() {
            let (filtered_keys, filtered_values) = if rec.role == ClientRole::Admin {
                (mutation.keys.clone(), mutation.inline_values.clone())
            } else {
                let matching: Vec<&AcceptedWatch> = rec
                    .watches
                    .iter()
                    .filter(|w| {
                        w.store == mutation.store
                            && w.owner == mutation.owner_domain
                            && w.namespace == mutation.namespace
                    })
                    .collect();
                if matching.is_empty() {
                    continue;
                }

                let wildcard_match =
                    mutation.op == MutationOp::Clear || matching.iter().any(|w| w.prefix.is_none());

                if wildcard_match {
                    (mutation.keys.clone(), mutation.inline_values.clone())
                } else {
                    let mut matched_keys = Vec::new();
                    for k in &mutation.keys {
                        if matching
                            .iter()
                            .any(|w| w.prefix.as_deref().is_some_and(|p| k.starts_with(p)))
                        {
                            matched_keys.push(k.clone());
                        }
                    }
                    if matched_keys.is_empty() {
                        continue;
                    }
                    let matched_values = mutation.inline_values.as_ref().map(|all_vals| {
                        let mut out = BTreeMap::new();
                        for k in &matched_keys {
                            if let Some(v) = all_vals.get(k) {
                                out.insert(k.clone(), v.clone());
                            }
                        }
                        out
                    });
                    (matched_keys, matched_values)
                }
            };

            let payload = DataChangedPayload {
                store: mutation.store,
                owner: &mutation.owner_domain,
                namespace: &mutation.namespace,
                op: mutation.op,
                keys: filtered_keys,
                values: filtered_values,
                by: by_domain,
                ts,
            };
            let Ok(data) = serde_json::to_string(&payload) else {
                continue;
            };
            if rec
                .tx
                .try_send(SseOutbound {
                    event: "data.changed",
                    data,
                })
                .is_err()
            {
                log::warn!(
                    "Dropped data.changed SSE frame for slow client '{client_id}' ({})",
                    rec.caller_key
                );
            }
        }
    }

    /// Broadcast a `topic.message` frame to clients subscribed to `(owner_domain, topic)`.
    pub fn publish_topic_message(
        &self,
        owner_domain: &str,
        topic: &str,
        payload: &serde_json::Value,
    ) -> usize {
        let ts = config::now_unix_ms();
        let msg = TopicMessagePayload {
            owner: owner_domain,
            topic,
            payload,
            ts,
        };
        let Ok(data) = serde_json::to_string(&msg) else {
            return 0;
        };
        let map = self.clients.read();

        let mut delivered = 0usize;
        for (client_id, rec) in map.iter() {
            if !rec
                .topics
                .iter()
                .any(|t| t.owner == owner_domain && t.topic == topic)
            {
                continue;
            }
            if rec
                .tx
                .try_send(SseOutbound {
                    event: "topic.message",
                    data: data.clone(),
                })
                .is_ok()
            {
                delivered += 1;
            } else {
                log::warn!(
                    "Dropped topic.message SSE frame for slow client '{client_id}' ({})",
                    rec.caller_key
                );
            }
        }
        delivered
    }

    /// Broadcast a `topic.message` frame across multiple `owner_domains` (deduplicated),
    /// returning the total number of SSE client deliveries.
    pub fn broadcast_topic_message<'a, I>(
        &self,
        owner_domains: I,
        topic: &str,
        payload: &serde_json::Value,
    ) -> usize
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut seen = HashSet::new();
        let mut total = 0usize;
        for domain in owner_domains {
            if seen.insert(domain) {
                total += self.publish_topic_message(domain, topic, payload);
            }
        }
        total
    }

    /// Broadcast an `acl.changed` event to affected tenants and admin subscribers.
    pub fn publish_acl_changed(
        &self,
        action: &str,
        record: &AclRecord,
        requester_display: Option<&serde_json::Value>,
    ) {
        let _ = self.acl_notify_tx.send(());
        let payload = AclChangedPayload {
            action,
            owner: &record.owner,
            requester: &record.requester,
            requester_display,
            resource: &record.resource,
            level: record.level,
            status: record.status,
            requested_level: record.requested_level,
            reason: record.reason.as_deref(),
            note: record.note.as_deref(),
            ts: record.updated_at,
        };
        let Ok(data) = serde_json::to_string(&payload) else {
            return;
        };
        let map = self.clients.read();

        for (client_id, rec) in map.iter() {
            if rec.role != ClientRole::Admin
                && rec.domain != record.owner
                && rec.domain != record.requester
            {
                continue;
            }
            if rec
                .tx
                .try_send(SseOutbound {
                    event: "acl.changed",
                    data: data.clone(),
                })
                .is_err()
            {
                log::warn!(
                    "Dropped acl.changed SSE frame for slow client '{client_id}' ({})",
                    rec.caller_key
                );
            }
        }
    }

    /// Re-verify cross-tenant subscriptions targeting `owner_domain` and remove any revoked ones.
    pub fn prune_unauthorized_for_owner(&self, store: &WebStateStore, owner_domain: &str) {
        let candidates = self.collect_prune_candidates(owner_domain);
        if candidates.is_empty() {
            return;
        }

        let (queries, targets) = build_prune_queries(owner_domain, candidates);
        let Ok(levels) = store.check_effective_acl_batch(&queries) else {
            return;
        };

        let revoked = collect_revoked_targets(targets, levels);
        if revoked.watches.is_empty() && revoked.topics.is_empty() {
            return;
        }

        let mut map = self.clients.write();
        for (cid, pairs) in revoked.watches {
            if let Some(rec) = map.get_mut(&cid) {
                rec.watches.retain(|w| {
                    !(w.owner == owner_domain
                        && pairs
                            .iter()
                            .any(|(s, ns)| *s == w.store && ns == &w.namespace))
                });
            }
        }
        for (cid, names) in revoked.topics {
            if let Some(rec) = map.get_mut(&cid) {
                rec.topics
                    .retain(|t| !(t.owner == owner_domain && names.contains(&t.topic)));
            }
        }
    }

    fn collect_prune_candidates(&self, owner_domain: &str) -> Vec<PruneCandidate> {
        let map = self.clients.read();
        map.iter()
            .filter(|(_, rec)| {
                rec.role != ClientRole::Admin
                    && rec.domain != owner_domain
                    && (rec.watches.iter().any(|w| w.owner == owner_domain)
                        || rec.topics.iter().any(|t| t.owner == owner_domain))
            })
            .map(|(cid, rec)| PruneCandidate {
                cid: cid.clone(),
                caller_domain: rec.domain.clone(),
                watches: rec
                    .watches
                    .iter()
                    .filter(|w| w.owner == owner_domain)
                    .cloned()
                    .collect(),
                topics: rec
                    .topics
                    .iter()
                    .filter(|t| t.owner == owner_domain)
                    .cloned()
                    .collect(),
            })
            .collect()
    }

    /// Remove all topic subscriptions targeting `(owner_domain, topic)`.
    pub fn remove_topic_subscriptions(&self, owner_domain: &str, topic: &str) {
        let mut map = self.clients.write();
        for rec in map.values_mut() {
            rec.topics
                .retain(|t| !(t.owner == owner_domain && t.topic == topic));
        }
    }

    /// Force-close every connected client belonging to `caller_key`.
    pub fn disconnect_caller_clients(&self, caller_key: &str) {
        let mut map = self.clients.write();
        let to_remove: Vec<String> = map
            .iter()
            .filter(|(_, rec)| rec.role != ClientRole::Admin && rec.caller_key == caller_key)
            .map(|(cid, _)| cid.clone())
            .collect();
        for cid in &to_remove {
            map.remove(cid);
        }
        if !to_remove.is_empty() {
            log::info!(
                "Disconnected {} SSE client(s) for tenant '{caller_key}' after identity/domain change",
                to_remove.len()
            );
        }
    }

    /// Broadcast a custom admin-only event frame to active admin subscribers.
    pub fn publish_admin_event(&self, event: &'static str, data: &str) {
        let map = self.clients.read();
        for (client_id, rec) in map.iter() {
            if rec.role != ClientRole::Admin {
                continue;
            }
            if rec
                .tx
                .try_send(SseOutbound {
                    event,
                    data: data.to_string(),
                })
                .is_err()
            {
                log::warn!("Dropped '{event}' SSE frame for slow admin client '{client_id}'");
            }
        }
    }

    /// Serialize `payload` as JSON and broadcast it as an admin-only SSE frame.
    pub fn publish_admin_json<T: Serialize>(&self, event: &'static str, payload: &T) {
        if let Ok(data) = serde_json::to_string(payload) {
            self.publish_admin_event(event, &data);
        }
    }
}

fn build_prune_queries(
    owner_domain: &str,
    candidates: Vec<PruneCandidate>,
) -> (Vec<AclCheckQuery>, Vec<PruneTarget>) {
    let mut queries = Vec::new();
    let mut targets = Vec::new();
    for cand in candidates {
        for w in cand.watches {
            let res = format!("{}:{}", w.store.as_str(), w.namespace);
            if let Ok(parsed) = schema::parse_acl_resource(&res) {
                queries.push(AclCheckQuery::new(
                    cand.caller_domain.clone(),
                    owner_domain,
                    parsed,
                ));
                targets.push(PruneTarget::Watch {
                    cid: cand.cid.clone(),
                    store: w.store,
                    namespace: w.namespace,
                });
            }
        }
        for t in cand.topics {
            let res = format!("topic:{}", t.topic);
            if let Ok(parsed) = schema::parse_acl_resource(&res) {
                queries.push(AclCheckQuery::new(
                    cand.caller_domain.clone(),
                    owner_domain,
                    parsed,
                ));
                targets.push(PruneTarget::Topic {
                    cid: cand.cid.clone(),
                    topic: t.topic,
                });
            }
        }
    }
    (queries, targets)
}

struct RevokedTargets {
    watches: HashMap<String, Vec<(StoreKind, String)>>,
    topics: HashMap<String, Vec<String>>,
}

fn collect_revoked_targets(targets: Vec<PruneTarget>, levels: Vec<AclLevel>) -> RevokedTargets {
    let mut watches: HashMap<String, Vec<(StoreKind, String)>> = HashMap::new();
    let mut topics: HashMap<String, Vec<String>> = HashMap::new();
    for (target, eff_level) in targets.into_iter().zip(levels) {
        match target {
            PruneTarget::Watch {
                cid,
                store,
                namespace,
            } => {
                if !eff_level.satisfies(AclLevel::Read, &AclResourceKind::Persist) {
                    watches.entry(cid).or_default().push((store, namespace));
                }
            }
            PruneTarget::Topic { cid, topic } => {
                if !eff_level.satisfies(AclLevel::Subscribe, &AclResourceKind::Topic) {
                    topics.entry(cid).or_default().push(topic);
                }
            }
        }
    }
    RevokedTargets { watches, topics }
}

fn stage_watches(
    resolver: &dyn TenantResolver,
    caller: &TenantIdentity,
    raw_watches: Vec<WatchSubInput>,
    rejected: &mut Vec<RejectedSub>,
) -> Vec<StagedWatch> {
    let mut staged = Vec::with_capacity(raw_watches.len());
    for w in raw_watches {
        let store_kind = match StoreKind::parse(&w.store) {
            Ok(s) => s,
            Err(err) => {
                rejected.push(RejectedSub {
                    kind: "watch",
                    owner: w.owner,
                    target: w.namespace,
                    code: err.code,
                    message: err.message,
                });
                continue;
            }
        };
        let owner_info = match resolver.resolve_target(Some(caller), &w.owner) {
            Ok(info) => info,
            Err(err) => {
                rejected.push(RejectedSub {
                    kind: "watch",
                    owner: w.owner,
                    target: w.namespace,
                    code: err.code,
                    message: err.message,
                });
                continue;
            }
        };
        let resource_str = format!("{}:{}", store_kind.as_str(), w.namespace);
        let parsed = match schema::parse_acl_resource(&resource_str) {
            Ok(p) if !p.is_wildcard() => p,
            Ok(_) => {
                rejected.push(RejectedSub {
                    kind: "watch",
                    owner: w.owner,
                    target: w.namespace,
                    code: "INVALID_ARGUMENT",
                    message: "Wildcard namespaces cannot be watched".to_string(),
                });
                continue;
            }
            Err(err) => {
                rejected.push(RejectedSub {
                    kind: "watch",
                    owner: w.owner,
                    target: w.namespace,
                    code: err.code,
                    message: err.message,
                });
                continue;
            }
        };
        staged.push(StagedWatch {
            store_kind,
            owner_domain: owner_info.domain,
            requested_owner: w.owner,
            namespace: w.namespace,
            prefix: w.prefix,
            parsed,
        });
    }
    staged
}

fn stage_topics(
    resolver: &dyn TenantResolver,
    caller: &TenantIdentity,
    raw_topics: Vec<TopicSubInput>,
    rejected: &mut Vec<RejectedSub>,
) -> Vec<StagedTopic> {
    let mut staged = Vec::with_capacity(raw_topics.len());
    for t in raw_topics {
        let owner_info = match resolver.resolve_target(Some(caller), &t.owner) {
            Ok(info) => info,
            Err(err) => {
                rejected.push(RejectedSub {
                    kind: "topic",
                    owner: t.owner,
                    target: t.topic,
                    code: err.code,
                    message: err.message,
                });
                continue;
            }
        };
        let resource_str = format!("topic:{}", t.topic);
        let parsed = match schema::parse_acl_resource(&resource_str) {
            Ok(p) if !p.is_wildcard() => p,
            Ok(_) => {
                rejected.push(RejectedSub {
                    kind: "topic",
                    owner: t.owner,
                    target: t.topic,
                    code: "INVALID_ARGUMENT",
                    message: "Wildcard topics cannot be subscribed directly".to_string(),
                });
                continue;
            }
            Err(err) => {
                rejected.push(RejectedSub {
                    kind: "topic",
                    owner: t.owner,
                    target: t.topic,
                    code: err.code,
                    message: err.message,
                });
                continue;
            }
        };
        staged.push(StagedTopic {
            owner_domain: owner_info.domain,
            requested_owner: t.owner,
            topic: t.topic,
            parsed,
        });
    }
    staged
}

fn apply_evaluated_subscriptions(
    staged_watches: Vec<StagedWatch>,
    staged_topics: Vec<StagedTopic>,
    levels: &[AclLevel],
    result: &mut SubscriptionSyncResult,
) {
    let mut seen_watches: HashSet<(StoreKind, String, String, Option<String>)> = HashSet::new();
    let mut seen_topics: HashSet<(String, String)> = HashSet::new();
    let (watch_levels, topic_levels) = levels.split_at(staged_watches.len());

    for (sw, &eff_level) in staged_watches.into_iter().zip(watch_levels) {
        if !eff_level.satisfies(AclLevel::Read, &sw.parsed.kind) {
            result.rejected.push(RejectedSub {
                kind: "watch",
                owner: sw.requested_owner,
                target: sw.namespace,
                code: "ACL_DENIED",
                message: format!(
                    "Permission 'read' required on '{}' for target '{}'",
                    sw.parsed.canonical(),
                    sw.owner_domain
                ),
            });
            continue;
        }
        let clean_prefix = sw.prefix.filter(|p| !p.is_empty());
        let dedup_key = (
            sw.store_kind,
            sw.owner_domain.clone(),
            sw.namespace.clone(),
            clean_prefix.clone(),
        );
        if seen_watches.insert(dedup_key) {
            result.accepted_watches.push(AcceptedWatch {
                store: sw.store_kind,
                owner: sw.owner_domain,
                requested_owner: sw.requested_owner,
                namespace: sw.namespace,
                prefix: clean_prefix,
            });
        }
    }

    for (st, &eff_level) in staged_topics.into_iter().zip(topic_levels) {
        if !eff_level.satisfies(AclLevel::Subscribe, &st.parsed.kind) {
            result.rejected.push(RejectedSub {
                kind: "topic",
                owner: st.requested_owner,
                target: st.topic,
                code: "ACL_DENIED",
                message: format!(
                    "Permission 'subscribe' required on '{}' for target '{}'",
                    st.parsed.canonical(),
                    st.owner_domain
                ),
            });
            continue;
        }
        let dedup_key = (st.owner_domain.clone(), st.topic.clone());
        if seen_topics.insert(dedup_key) {
            result.accepted_topics.push(AcceptedTopic {
                owner: st.owner_domain,
                requested_owner: st.requested_owner,
                topic: st.topic,
            });
        }
    }
}

/// Evaluate ACL permissions for a batch of watch and topic inputs without emitting `acl.changed`.
pub async fn evaluate_subscriptions(
    resolver: &dyn TenantResolver,
    store: &WebStateStore,
    caller: &TenantIdentity,
    raw_watches: Vec<WatchSubInput>,
    raw_topics: Vec<TopicSubInput>,
) -> SubscriptionSyncResult {
    evaluate_subscriptions_with_hub(resolver, store, None, caller, raw_watches, raw_topics).await
}

/// Evaluate ACL permissions for watch and topic inputs, emitting `acl.changed` via `hub`
/// if `Open` mode creates any `AutoGranted` entries.
pub async fn evaluate_subscriptions_with_hub(
    resolver: &dyn TenantResolver,
    store: &WebStateStore,
    hub: Option<&WebEventHub>,
    caller: &TenantIdentity,
    raw_watches: Vec<WatchSubInput>,
    raw_topics: Vec<TopicSubInput>,
) -> SubscriptionSyncResult {
    let mut result = SubscriptionSyncResult::default();
    let staged_watches = stage_watches(resolver, caller, raw_watches, &mut result.rejected);
    let staged_topics = stage_topics(resolver, caller, raw_topics, &mut result.rejected);

    let mut acl_queries = Vec::with_capacity(staged_watches.len() + staged_topics.len());
    for (owner_domain, parsed) in staged_watches
        .iter()
        .map(|sw| (&sw.owner_domain, &sw.parsed))
        .chain(
            staged_topics
                .iter()
                .map(|st| (&st.owner_domain, &st.parsed)),
        )
    {
        acl_queries.push(AclCheckQuery::new(
            caller.domain.clone(),
            owner_domain.clone(),
            parsed.clone(),
        ));
    }

    match store
        .check_effective_acl_batch_for_subscriptions(acl_queries)
        .await
    {
        Ok(eval) => {
            if let Some(hub_ref) = hub {
                for rec in &eval.auto_granted {
                    let display = resolver.describe_domain_json(&rec.requester);
                    hub_ref.publish_acl_changed("auto_granted", rec, Some(&display));
                }
            }
            apply_evaluated_subscriptions(staged_watches, staged_topics, &eval.levels, &mut result);
        }
        Err(err) => {
            let reject_err = |kind, owner, target| RejectedSub {
                kind,
                owner,
                target,
                code: err.code,
                message: err.message.clone(),
            };
            result.rejected.extend(
                staged_watches
                    .into_iter()
                    .map(|sw| reject_err("watch", sw.requested_owner, sw.namespace)),
            );
            result.rejected.extend(
                staged_topics
                    .into_iter()
                    .map(|st| reject_err("topic", st.requested_owner, st.topic)),
            );
        }
    }

    result
}
