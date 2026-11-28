use axum::Router;
use http::StatusCode;
use pekv::{PekvEngine, SecurityMode};
use pekv_web::{
    SecurityConfig, SimpleTenantResolver, TenantIdentity, TenantResolver, TypedEntry, WebApiError,
    WebConfig, WebEventHub, WebRouterState, WebStateStore, WebStoreConfig,
    evaluate_subscriptions_with_hub, platform_router, schema::parse_default_entry,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "raw-api")]
use pekv_web::{RawRouterState, raw_router};

#[cfg(feature = "js-sdk")]
use pekv_web::{PEKV_WEB_DTS, PEKV_WEB_JS};

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

impl HttpResp {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| {
            panic!(
                "Invalid JSON body ({}): {} — raw: {}",
                self.status, e, self.body
            )
        })
    }
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&serde_json::Value>,
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.map(|b| serde_json::to_string(b).unwrap());
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n",
        method,
        path,
        addr.port()
    );
    for (k, v) in headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(ref p) = payload {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", p.len()));
    }
    req.push_str("\r\n");
    if let Some(ref p) = payload {
        req.push_str(p);
    }
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw_str = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = raw_str.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdr_map = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdr_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = decode_chunked_or_plain(
        body_part,
        hdr_map.get("transfer-encoding").map(String::as_str),
    );
    HttpResp {
        status,
        headers: hdr_map,
        body,
    }
}

fn decode_chunked_or_plain(raw: &str, transfer_encoding: Option<&str>) -> String {
    if !transfer_encoding.is_some_and(|te| te.to_ascii_lowercase().contains("chunked")) {
        return raw.to_string();
    }
    let mut out = String::new();
    let mut rest = raw;
    while let Some((len_line, after_len)) = rest.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(len_line.trim(), 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        out.push_str(&after_len[..len]);
        rest = &after_len[len + 2..];
    }
    out
}

async fn read_sse_frame(
    reader: &mut BufReader<TcpStream>,
    timeout_dur: Duration,
) -> Option<(String, String, Option<String>)> {
    tokio::time::timeout(timeout_dur, async {
        let mut event_name = String::new();
        let mut data_lines = Vec::new();
        let mut event_id = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.ok()?;
            if n == 0 {
                return None;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                if !event_name.is_empty() || !data_lines.is_empty() {
                    return Some((event_name, data_lines.join("\n"), event_id));
                }
                continue;
            }
            if trimmed.starts_with(':') {
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_string();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_lines.push(d.trim().to_string());
            } else if let Some(id) = trimmed.strip_prefix("id:") {
                event_id = Some(id.trim().to_string());
            }
        }
    })
    .await
    .ok()
    .flatten()
}

async fn spawn_app(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

struct AliasConfigResolver {
    inner: SimpleTenantResolver,
    defaults: HashMap<String, Arc<BTreeMap<String, TypedEntry>>>,
}

impl AliasConfigResolver {
    fn with_defaults(domain: &str, entries: Vec<(&str, serde_json::Value)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, raw) in entries {
            map.insert(k.to_string(), parse_default_entry(&raw).unwrap());
        }
        let mut defaults = HashMap::new();
        defaults.insert(domain.to_string(), Arc::new(map));
        Self {
            inner: SimpleTenantResolver::new(),
            defaults,
        }
    }
}

impl TenantResolver for AliasConfigResolver {
    fn resolve_caller(&self, raw_caller: &str) -> Result<TenantIdentity, WebApiError> {
        self.inner.resolve_caller(raw_caller)
    }

    fn resolve_target(
        &self,
        caller: Option<&TenantIdentity>,
        raw_target: &str,
    ) -> Result<TenantIdentity, WebApiError> {
        self.inner.resolve_target(caller, raw_target)
    }

    fn resolve_requester_domain(&self, raw_requester: &str) -> Result<String, WebApiError> {
        self.inner.resolve_requester_domain(raw_requester)
    }

    fn default_entries(
        &self,
        domain: &str,
        namespace: &str,
    ) -> Option<Arc<BTreeMap<String, TypedEntry>>> {
        if namespace == "config" {
            self.defaults.get(domain).cloned()
        } else {
            None
        }
    }
}

#[tokio::test]
async fn test_platform_kv_schema_acl_topics_security_and_sse() {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());
    let hub = Arc::new(WebEventHub::new());
    let resolver = Arc::new(AliasConfigResolver::with_defaults(
        "alice",
        vec![(
            "max_score",
            json!({ "type": "number", "value": 100, "meta": { "min": 0, "max": 1000 } }),
        )],
    ));
    let config = Arc::new(
        WebConfig::default()
            .with_caller_header("X-Custom-Caller")
            .with_security(
                SecurityConfig::default()
                    .with_security_mode(SecurityMode::Open)
                    .with_admin_token(Some("secret-token".to_string())),
            ),
    );
    let web_state = Arc::new(WebRouterState::new(
        Arc::clone(&store),
        Arc::clone(&hub),
        resolver,
        Default::default(),
        Arc::clone(&config),
        CancellationToken::new(),
    ));

    let addr = spawn_app(Router::new().nest("/api/v1", platform_router(web_state))).await;

    // 1. Health & missing caller header enforcement
    let health = send_http(addr, "GET", "/api/v1/health", &[], None).await;
    assert_eq!(health.status, StatusCode::OK.as_u16());
    assert_eq!(health.json()["status"], "ok");

    let missing_hdr = send_http(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/state/keys/count",
        &[],
        Some(&json!({ "value": 1 })),
    )
    .await;
    assert_eq!(missing_hdr.status, StatusCode::BAD_REQUEST.as_u16());
    assert!(
        missing_hdr.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("X-Custom-Caller")
    );

    // 2. Typed KV put, schema lock, defaults merge, mset
    let alice_hdr = [("X-Custom-Caller", "alice")];
    let bob_hdr = [("X-Custom-Caller", "bob")];

    let cfg_def = send_http(
        addr,
        "GET",
        "/api/v1/data/persist/@self/ns/config/keys/max_score",
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(cfg_def.status, StatusCode::OK.as_u16());
    assert_eq!(cfg_def.json()["type"], "number");
    assert_eq!(cfg_def.json()["value"], 100);

    let out_of_range = send_http(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/config/keys/max_score",
        &alice_hdr,
        Some(&json!({ "value": 9999 })),
    )
    .await;
    assert_eq!(out_of_range.status, StatusCode::BAD_REQUEST.as_u16());
    assert_eq!(out_of_range.json()["error"]["code"], "OUT_OF_RANGE");

    let put_score = send_http(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/scores/keys/u1",
        &alice_hdr,
        Some(&json!({ "value": 42 })),
    )
    .await;
    assert_eq!(put_score.status, StatusCode::OK.as_u16());
    assert_eq!(put_score.json()["type"], "number");

    let type_lock = send_http(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/scores/keys/u1",
        &alice_hdr,
        Some(&json!({ "value": "oops" })),
    )
    .await;
    assert_eq!(type_lock.status, StatusCode::BAD_REQUEST.as_u16());
    assert_eq!(type_lock.json()["error"]["code"], "TYPE_MISMATCH");

    // 3. Cross-tenant Scoped ACL block -> request -> grant -> read -> revoke
    let denied = send_http(
        addr,
        "GET",
        "/api/v1/data/persist/alice/ns/scores/keys/u1",
        &bob_hdr,
        None,
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN.as_u16());
    assert_eq!(denied.json()["error"]["code"], "ACL_DENIED");

    // Connect SSE as bob subscribed to bob:memory:local AND watching topic 'news'
    let watches_q = urlencoding_mini(r#"[{"store":"memory","owner":"@self","namespace":"local"}]"#);
    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let sse_req = format!(
        "GET /api/v1/events?caller=bob&mode=view&watches={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        watches_q,
        addr.port()
    );
    sse_stream.write_all(sse_req.as_bytes()).await.unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    loop {
        let mut line = String::new();
        sse_reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let (ev, data, _) = read_sse_frame(&mut sse_reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev, "connected");
    let connected_json: serde_json::Value = serde_json::from_str(&data).unwrap();
    let client_id = connected_json["client_id"].as_str().unwrap().to_string();
    assert_eq!(connected_json["caller"], "bob");
    assert_eq!(connected_json["domain"], "bob");

    // Grant read access on alice persist:scores to bob -> bob receives acl.changed SSE frame
    let grant = send_http(
        addr,
        "PUT",
        "/api/v1/acl/grants/bob",
        &alice_hdr,
        Some(&json!({ "resource": "persist:scores", "level": "read" })),
    )
    .await;
    assert_eq!(grant.status, StatusCode::OK.as_u16());

    let (ev, data, _) = read_sse_frame(&mut sse_reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev, "acl.changed");
    let acl_json: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(acl_json["action"], "granted");
    assert_eq!(acl_json["owner"], "alice");
    assert_eq!(acl_json["requester"], "bob");

    // Dynamic SSE subscription update to add alice persist:scores and alice topic 'alerts'
    let pub_topic = send_http(
        addr,
        "POST",
        "/api/v1/topics/alerts",
        &alice_hdr,
        Some(&json!({ "payload": { "msg": "warmup" }, "public": true })),
    )
    .await;
    assert_eq!(pub_topic.status, StatusCode::OK.as_u16());

    let upd = send_http(
        addr,
        "PUT",
        &format!("/api/v1/events/{}/subscriptions", client_id),
        &bob_hdr,
        Some(&json!({
            "watches": [{ "store": "persist", "owner": "alice", "namespace": "scores" }],
            "topics": [{ "owner": "alice", "topic": "alerts" }]
        })),
    )
    .await;
    assert_eq!(upd.status, StatusCode::OK.as_u16());
    assert_eq!(
        upd.json()["accepted"]["watches"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        upd.json()["accepted"]["topics"].as_array().unwrap().len(),
        1
    );

    // Mutation on alice persist:scores emits data.changed to bob over SSE
    let mut_resp = send_http(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/scores/keys/u1",
        &alice_hdr,
        Some(&json!({ "value": 99 })),
    )
    .await;
    assert_eq!(mut_resp.status, StatusCode::OK.as_u16());

    let (ev, data, _) = read_sse_frame(&mut sse_reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev, "data.changed");
    let dc_json: serde_json::Value = serde_json::from_str(&data).unwrap();
    assert_eq!(dc_json["values"]["u1"], 99);

    // Publishing topic delivers topic.message to bob over SSE
    let pub2 = send_http(
        addr,
        "POST",
        "/api/v1/topics/alerts",
        &alice_hdr,
        Some(&json!({ "payload": { "hello": "world" } })),
    )
    .await;
    assert_eq!(pub2.status, StatusCode::OK.as_u16());
    assert_eq!(pub2.json()["delivered"], 1);

    let (ev, data, _) = read_sse_frame(&mut sse_reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev, "topic.message");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&data).unwrap()["payload"]["hello"],
        "world"
    );

    // Demoting topic to private prunes bob's subscription immediately
    let demote = send_http(
        addr,
        "PUT",
        "/api/v1/topics/alerts",
        &alice_hdr,
        Some(&json!({ "public": false })),
    )
    .await;
    assert_eq!(demote.status, StatusCode::OK.as_u16());

    let pub3 = send_http(
        addr,
        "POST",
        "/api/v1/topics/alerts",
        &alice_hdr,
        Some(&json!({ "payload": { "secret": true } })),
    )
    .await;
    assert_eq!(pub3.status, StatusCode::OK.as_u16());
    assert_eq!(pub3.json()["delivered"], 0);

    drop(sse_reader);
}

#[tokio::test]
async fn test_security_strict_host_and_auth_manage_rate_limit() {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());
    let config = Arc::new(
        WebConfig::default().with_security(
            SecurityConfig::default()
                .with_security_mode(SecurityMode::Strict)
                .with_admin_token(Some("top-secret".to_string())),
        ),
    );
    let sessions = pekv_web::AdminSessionStore::with_limits(
        16,
        Duration::from_secs(60),
        2,
        Duration::from_secs(60),
    );
    let web_state = Arc::new(WebRouterState::new(
        store,
        Arc::new(WebEventHub::new()),
        Arc::new(SimpleTenantResolver::new()),
        sessions.clone(),
        config.clone(),
        CancellationToken::new(),
    ));

    let addr =
        spawn_app(Router::new().nest("/api/v1", platform_router(Arc::clone(&web_state)))).await;

    // DNS rebinding Host rejection
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let txt = String::from_utf8_lossy(&raw);
    assert!(txt.contains("403") && txt.contains("FORBIDDEN_ORIGIN"));

    // Cross-site Origin blocked on Strict write
    let cross_origin = send_http(
        addr,
        "POST",
        "/api/v1/acl/requests",
        &[("X-Pekv-Caller", "bob"), ("Origin", "https://evil.example")],
        Some(&json!({ "target": "alice", "resource": "persist:notes", "level": "read" })),
    )
    .await;
    assert_eq!(cross_origin.status, StatusCode::FORBIDDEN.as_u16());
    assert_eq!(cross_origin.json()["error"]["code"], "FORBIDDEN_ORIGIN");

    // Loopback auth/manage mints cookie automatically
    let ok_auth = send_http(addr, "POST", "/api/v1/auth/manage", &[], Some(&json!({}))).await;
    assert_eq!(ok_auth.status, StatusCode::OK.as_u16());
    assert!(
        ok_auth
            .headers
            .get("set-cookie")
            .unwrap()
            .contains("pekv_admin=")
    );

    // Rate limiting on remote auth failures via handle_auth_manage
    let empty_headers = http::HeaderMap::new();
    let remote = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    let err1 = pekv_web::router::handle_auth_manage(
        remote,
        &empty_headers,
        &web_state,
        &pekv_web::AuthManageBody {
            token: Some("wrong".to_string()),
        },
    )
    .unwrap_err();
    assert_eq!(err1.0.status, 401);
    let _ = pekv_web::router::handle_auth_manage(
        remote,
        &empty_headers,
        &web_state,
        &pekv_web::AuthManageBody {
            token: Some("wrong".to_string()),
        },
    );
    let locked = pekv_web::router::handle_auth_manage(
        remote,
        &empty_headers,
        &web_state,
        &pekv_web::AuthManageBody {
            token: Some("wrong".to_string()),
        },
    )
    .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers().contains_key(http::header::RETRY_AFTER));
}

#[tokio::test]
async fn test_redb_persistence_across_restart() {
    let temp_path = std::env::temp_dir().join(format!(
        "pekv-web-redb-test-{}-{}.redb",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    {
        let engine = Arc::new(PekvEngine::open_redb(&temp_path, SecurityMode::Scoped).unwrap());
        let store = WebStateStore::new(engine, WebStoreConfig::default()).unwrap();
        let target = pekv_web::NamespaceRef::new(pekv_web::StoreKind::Persist, "alice", "notes");
        store
            .put_entry(
                "alice",
                target,
                "k1",
                pekv_web::WriteEntryInput {
                    data_type: Some(pekv_web::DataType::String),
                    value: json!("hello redb"),
                    meta: None,
                },
                &BTreeMap::new(),
            )
            .await
            .unwrap();
        store
            .set_acl_grant(
                "alice",
                "bob",
                "persist:notes",
                pekv_web::AclLevel::Read,
                None,
            )
            .await
            .unwrap();
        store
            .configure_topic(
                "alice",
                "events",
                pekv_web::TopicVisibility::Public,
                Some("public feed".into()),
            )
            .await
            .unwrap();
    }

    {
        let engine2 = Arc::new(PekvEngine::open_redb(&temp_path, SecurityMode::Scoped).unwrap());
        let store2 = WebStateStore::new(engine2, WebStoreConfig::default()).unwrap();

        let target2 = pekv_web::NamespaceRef::new(pekv_web::StoreKind::Persist, "alice", "notes");
        let entry = store2
            .get_entry("bob", target2, "k1", &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(entry.value, json!("hello redb"));

        let topics = store2.list_topics("alice").unwrap();
        assert_eq!(topics.len(), 1);
        assert!(topics[0].public);

        let sub = evaluate_subscriptions_with_hub(
            &SimpleTenantResolver::new(),
            &store2,
            None,
            &TenantIdentity::simple("bob"),
            vec![pekv_web::WatchSubInput {
                store: "persist".into(),
                owner: "alice".into(),
                namespace: "notes".into(),
                prefix: None,
            }],
            vec![pekv_web::TopicSubInput {
                owner: "alice".into(),
                topic: "events".into(),
            }],
        )
        .await;
        assert_eq!(sub.accepted_watches.len(), 1);
        assert_eq!(sub.accepted_topics.len(), 1);
        assert!(sub.rejected.is_empty());
    }

    let _ = std::fs::remove_file(&temp_path);
}

#[cfg(feature = "raw-api")]
#[tokio::test]
async fn test_raw_pekv_cas_batch_scan_lease_acl_and_watch_replay() {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
    let config = Arc::new(
        WebConfig::default()
            .with_security(SecurityConfig::default().with_security_mode(SecurityMode::Strict)),
    );
    let raw_state = Arc::new(RawRouterState::new(Arc::clone(&engine), config));
    let addr = spawn_app(Router::new().nest("/raw/v1", raw_router(raw_state))).await;

    let alice_hdr = [("X-Pekv-Caller", "alice")];
    let bob_hdr = [("X-Pekv-Caller", "bob")];

    // 1. Strict write & CAS create-only + conflict
    let create = send_http(
        addr,
        "PUT",
        "/raw/v1/kv/ns:alice:counter",
        &alice_hdr,
        Some(&json!({ "value": 1, "expected_mod_revision": 0, "persistence": "persistent" })),
    )
    .await;
    assert_eq!(create.status, StatusCode::OK.as_u16());
    let rev1 = create.json()["mod_revision"].as_u64().unwrap();
    assert_eq!(create.json()["persistent"], true);

    let conflict = send_http(
        addr,
        "PUT",
        "/raw/v1/kv/ns:alice:counter",
        &alice_hdr,
        Some(&json!({ "value": 9, "expected_mod_revision": 0 })),
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT.as_u16());
    assert_eq!(conflict.json()["error"]["code"], "CAS_CONFLICT");

    let update = send_http(
        addr,
        "PUT",
        "/raw/v1/kv/ns:alice:counter",
        &alice_hdr,
        Some(&json!({ "value": 2, "expected_mod_revision": rev1 })),
    )
    .await;
    assert_eq!(update.status, StatusCode::OK.as_u16());
    assert_eq!(update.json()["value"], 2);

    // 2. Atomic batch & paginated scan
    let batch = send_http(
        addr,
        "POST",
        "/raw/v1/batch",
        &alice_hdr,
        Some(&json!({
            "ops": [
                { "scope": "ns:alice:item:a", "value": "A" },
                { "scope": "ns:alice:item:b", "value": "B" },
                { "scope": "ns:alice:item:c", "value": "C" }
            ]
        })),
    )
    .await;
    assert_eq!(batch.status, StatusCode::OK.as_u16());

    let p1 = send_http(
        addr,
        "GET",
        "/raw/v1/scan?pattern=ns:alice:item:*&limit=2",
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(p1.status, StatusCode::OK.as_u16());
    let p1j = p1.json();
    assert_eq!(p1j["records"].as_array().unwrap().len(), 2);
    assert_eq!(p1j["has_more"], true);
    let cursor = p1j["next_cursor"].as_str().unwrap();

    let p2 = send_http(
        addr,
        "GET",
        &format!(
            "/raw/v1/scan?pattern=ns:alice:item:*&limit=2&after={}",
            cursor
        ),
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(p2.status, StatusCode::OK.as_u16());
    assert_eq!(p2.json()["records"].as_array().unwrap().len(), 1);
    assert_eq!(p2.json()["has_more"], false);

    // 3. Lease lifecycle
    let lease = send_http(
        addr,
        "POST",
        "/raw/v1/leases",
        &alice_hdr,
        Some(&json!({ "ttl_ms": 5000 })),
    )
    .await;
    assert_eq!(lease.status, StatusCode::OK.as_u16());
    let lease_id = lease.json()["lease_id"].as_u64().unwrap();

    let leased_put = send_http(
        addr,
        "PUT",
        "/raw/v1/kv/ns:alice:ephemeral",
        &alice_hdr,
        Some(&json!({ "value": "temp", "lease": lease_id })),
    )
    .await;
    assert_eq!(leased_put.status, StatusCode::OK.as_u16());

    let ka = send_http(
        addr,
        "POST",
        &format!("/raw/v1/leases/{}/keepalive", lease_id),
        &alice_hdr,
        Some(&json!({})),
    )
    .await;
    assert_eq!(ka.status, StatusCode::OK.as_u16());

    let rev = send_http(
        addr,
        "DELETE",
        &format!("/raw/v1/leases/{}", lease_id),
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(rev.status, StatusCode::OK.as_u16());
    assert_eq!(rev.json()["revoked"], true);

    let gone = send_http(
        addr,
        "GET",
        "/raw/v1/kv/ns:alice:ephemeral",
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND.as_u16());

    // 4. ACL isolation -> admin rule grant -> bob revision-replay SSE watch
    let blocked = send_http(addr, "GET", "/raw/v1/kv/ns:alice:counter", &bob_hdr, None).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN.as_u16());

    let auth = send_http(addr, "POST", "/raw/v1/acl/rules", &[], None).await;
    let _ = auth; // verify PUT /acl/rules below directly in Strict mode with cookie
    // In Strict mode, manage/admin cookie is required for /acl/rules:
    let no_cookie = send_http(
        addr,
        "PUT",
        "/raw/v1/acl/rules",
        &[],
        Some(&json!({
            "caller": "bob",
            "pattern": "ns:alice:**",
            "actions": ["read", "watch"]
        })),
    )
    .await;
    assert_eq!(no_cookie.status, StatusCode::UNAUTHORIZED.as_u16());

    // Grant rule via engine.acl() (or via cookie on platform auth/manage) to test watch replay
    engine.acl().upsert_rule(pekv::AclRule::allow(
        Some(pekv::CallerId::client("bob")),
        pekv::ScopePattern::parse("ns:alice:**").unwrap(),
        vec![pekv::ScopeAction::Read, pekv::ScopeAction::Watch],
    ));

    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let watch_req = format!(
        "GET /raw/v1/watch?pattern=ns:alice:counter&start_revision={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Pekv-Caller: bob\r\nAccept: text/event-stream\r\n\r\n",
        rev1,
        addr.port()
    );
    sse_stream.write_all(watch_req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(sse_stream);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let (ev0, _, _) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev0, "connected");

    // Replayed Put rev1 & rev2
    let (ev1, d1, id1) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev1, "watch");
    assert!(id1.is_some());
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&d1).unwrap()["value"],
        1
    );

    let (ev2, d2, _) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev2, "watch");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&d2).unwrap()["value"],
        2
    );

    // Live delete emits watch Delete frame
    let del = send_http(
        addr,
        "DELETE",
        "/raw/v1/kv/ns:alice:counter",
        &alice_hdr,
        None,
    )
    .await;
    assert_eq!(del.status, StatusCode::OK.as_u16());
    let (ev3, d3, _) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev3, "watch");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&d3).unwrap()["kind"],
        "delete"
    );
}

#[cfg(feature = "raw-api")]
async fn spawn_shutdown_app(
    app: Router,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
        .unwrap();
    });
    (addr, handle)
}

#[cfg(feature = "raw-api")]
#[tokio::test]
async fn test_raw_router_auth_manage_persisted_acl_system_and_watch_compaction() {
    let temp_path = std::env::temp_dir().join(format!(
        "pekv_web_raw_persist_{}_{}.redb",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let config = Arc::new(
        WebConfig::default().with_security(
            SecurityConfig::default()
                .with_security_mode(SecurityMode::Strict)
                .with_trust_loopback_without_token(false)
                .with_admin_token(Some("raw-secret".to_string()))
                .with_cookie_secure(true),
        ),
    );

    {
        let shutdown = CancellationToken::new();
        let engine = Arc::new(PekvEngine::open_redb(&temp_path, SecurityMode::Strict).unwrap());
        engine
            .put_persistent(
                &pekv::CallerId::client("alice"),
                pekv::NameScope::parse("ns:alice:secret").unwrap(),
                json!("persisted-val"),
            )
            .unwrap();

        let raw_state = Arc::new(
            RawRouterState::new(Arc::clone(&engine), Arc::clone(&config))
                .with_persist_acl_rules(true),
        );
        let (addr, handle) = spawn_shutdown_app(
            Router::new().nest("/raw/v1", raw_router(raw_state)),
            shutdown.clone(),
        )
        .await;

        let bad_auth = send_http(
            addr,
            "POST",
            "/raw/v1/auth/manage",
            &[],
            Some(&json!({ "token": "wrong" })),
        )
        .await;
        assert_eq!(bad_auth.status, StatusCode::UNAUTHORIZED.as_u16());

        let ok_auth = send_http(
            addr,
            "POST",
            "/raw/v1/auth/manage",
            &[],
            Some(&json!({ "token": "raw-secret" })),
        )
        .await;
        assert_eq!(ok_auth.status, StatusCode::OK.as_u16());
        let set_cookie = ok_auth.headers.get("set-cookie").unwrap();
        assert!(set_cookie.contains("; HttpOnly"));
        assert!(set_cookie.contains("; SameSite=Strict"));
        assert!(set_cookie.contains("; Secure"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Grant bob read+watch via HTTP PUT /acl/rules (persisted into `sys:persist:acl`)
        let grant = send_http(
            addr,
            "PUT",
            "/raw/v1/acl/rules",
            &[("Cookie", &cookie_pair)],
            Some(&json!({
                "caller": "bob",
                "pattern": "ns:alice:**",
                "actions": ["read", "watch"]
            })),
        )
        .await;
        assert_eq!(grant.status, StatusCode::OK.as_u16());

        // `caller = "system"` requires admin session cookie
        let sys_no_cookie = send_http(
            addr,
            "GET",
            "/raw/v1/scan?pattern=ns:alice:**",
            &[("X-Pekv-Caller", "system")],
            None,
        )
        .await;
        assert_eq!(sys_no_cookie.status, StatusCode::UNAUTHORIZED.as_u16());

        let sys_with_cookie = send_http(
            addr,
            "GET",
            "/raw/v1/scan?pattern=ns:alice:**",
            &[("X-Pekv-Caller", "system"), ("Cookie", &cookie_pair)],
            None,
        )
        .await;
        assert_eq!(sys_with_cookie.status, StatusCode::OK.as_u16());
        assert_eq!(
            sys_with_cookie.json()["records"].as_array().unwrap().len(),
            1
        );

        shutdown.cancel();
        handle.await.unwrap();
    }

    // Reopen redb engine, restore persisted ACL snapshot, verify rule survived restart & deletion persists
    {
        let shutdown2 = CancellationToken::new();
        let engine2 = Arc::new(PekvEngine::open_redb(&temp_path, SecurityMode::Strict).unwrap());
        assert!(engine2.load_acl_snapshot().unwrap().is_some());
        let raw_state2 = Arc::new(RawRouterState::new(
            Arc::clone(&engine2),
            Arc::clone(&config),
        ));
        let (addr2, handle2) = spawn_shutdown_app(
            Router::new().nest("/raw/v1", raw_router(raw_state2)),
            shutdown2.clone(),
        )
        .await;

        let bob_read = send_http(
            addr2,
            "GET",
            "/raw/v1/kv/ns:alice:secret",
            &[("X-Pekv-Caller", "bob")],
            None,
        )
        .await;
        assert_eq!(bob_read.status, StatusCode::OK.as_u16());
        assert_eq!(bob_read.json()["value"], "persisted-val");

        let ok_auth2 = send_http(
            addr2,
            "POST",
            "/raw/v1/auth/manage",
            &[],
            Some(&json!({ "token": "raw-secret" })),
        )
        .await;
        let cookie2 = ok_auth2
            .headers
            .get("set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let del_rule = send_http(
            addr2,
            "DELETE",
            "/raw/v1/acl/rules?pattern=ns:alice:**&caller=bob",
            &[("Cookie", &cookie2)],
            None,
        )
        .await;
        assert_eq!(del_rule.status, StatusCode::OK.as_u16());

        shutdown2.cancel();
        handle2.await.unwrap();
    }

    {
        let engine3 = Arc::new(PekvEngine::open_redb(&temp_path, SecurityMode::Strict).unwrap());
        assert!(engine3.load_acl_snapshot().unwrap().is_some());
        let res = engine3.get(
            &pekv::CallerId::client("bob"),
            &pekv::NameScope::parse("ns:alice:secret").unwrap(),
        );
        assert!(matches!(res, Err(pekv::PekvError::AccessDenied { .. })));
    }
    let _ = std::fs::remove_file(&temp_path);

    // Watch Last-Event-ID resume & RevisionCompacted handling
    let compact_engine = Arc::new(PekvEngine::in_memory_with_config(
        SecurityMode::Strict,
        pekv::EngineConfig::default().with_watch_history_capacity(2),
    ));
    let alice = pekv::CallerId::client("alice");
    for i in 1..=4 {
        compact_engine
            .put(
                &alice,
                pekv::NameScope::parse("ns:alice:seq").unwrap(),
                json!(i),
            )
            .unwrap();
    }
    let compact_state = Arc::new(RawRouterState::new(
        compact_engine,
        Arc::new(WebConfig::default()),
    ));
    let addr = spawn_app(Router::new().nest("/raw/v1", raw_router(compact_state))).await;

    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /raw/v1/watch?pattern=ns:alice:seq HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Pekv-Caller: alice\r\nLast-Event-ID: 2\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    sse_stream.write_all(req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(sse_stream);
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let (ev0, _, _) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev0, "connected");
    let (ev1, d1, id1) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev1, "watch");
    assert_eq!(id1.as_deref(), Some("3"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&d1).unwrap()["value"],
        3
    );
    let (ev2, d2, id2) = read_sse_frame(&mut reader, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ev2, "watch");
    assert_eq!(id2.as_deref(), Some("4"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&d2).unwrap()["value"],
        4
    );

    let compacted = send_http(
        addr,
        "GET",
        "/raw/v1/watch?pattern=ns:alice:seq&start_revision=1",
        &[("X-Pekv-Caller", "alice")],
        None,
    )
    .await;
    assert_eq!(compacted.status, StatusCode::GONE.as_u16());
    assert_eq!(compacted.json()["error"]["code"], "REVISION_COMPACTED");
}

#[cfg(feature = "js-sdk")]
#[test]
fn test_embedded_js_sdk_surface() {
    assert!(!PEKV_WEB_JS.is_empty());
    assert!(PEKV_WEB_JS.contains("VERSION = '0.1.0'"));
    assert!(PEKV_WEB_JS.contains("class PekvWebError"));
    assert!(PEKV_WEB_JS.contains("createPlatformClient"));
    assert!(PEKV_WEB_JS.contains("createRawClient"));
    assert!(
        !PEKV_WEB_JS
            .to_ascii_lowercase()
            .contains(concat!("plug", "in"))
    );
    assert!(!PEKV_WEB_DTS.is_empty());
    assert!(PEKV_WEB_DTS.contains("createPlatformClient"));
    assert!(PEKV_WEB_DTS.contains("createRawClient"));
    assert!(
        !PEKV_WEB_DTS
            .to_ascii_lowercase()
            .contains(concat!("plug", "in"))
    );
}

fn urlencoding_mini(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{:02X}", b);
            }
        }
    }
    out
}
