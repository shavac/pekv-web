use axum::Router;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use pekv::{PekvEngine, SecurityMode};
use pekv_web::security;
use pekv_web::{
    AclLevel, AclStatus, AdminSessionStore, AuthManageBody, DataMeta, DataType, EnumOption,
    FieldSchema, ItemSchema, MutationOp, NamespaceRef, ParsedAclResource, RegisteredClient,
    SessionAuthOutcome, SimpleTenantResolver, StoreKind, TenantResolver, WebApiError, WebConfig,
    WebEventHub, WebRouterState, WebStateStore, WebStoreConfig, WriteEntryInput,
    api_security_middleware, authorize_and_maybe_mint_manage_cookie, check_remote_manage_allowed,
    handle_auth_manage_parts, platform_router, validate_host_header,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

fn no_defaults() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::new()
}

fn entry(data_type: Option<DataType>, value: serde_json::Value) -> WriteEntryInput {
    WriteEntryInput {
        data_type,
        value,
        meta: None,
    }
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

async fn send_http_with_host(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host_override: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&serde_json::Value>,
) -> (u16, HashMap<String, String>, String) {
    use std::collections::HashMap;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let default_host = format!("127.0.0.1:{}", addr.port());
    let host = host_override.unwrap_or(&default_host);
    let payload = body.map(|b| serde_json::to_string(b).unwrap());
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, path, host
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
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, hdrs, body_part.to_string())
}

use std::collections::HashMap;

#[tokio::test]
async fn test_acl_precedence_cooldown_protected_config_and_target_domain() {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());

    let put_res = store
        .put_entry(
            "alice",
            NamespaceRef::new(StoreKind::Persist, "alice", "public"),
            "k",
            entry(Some(DataType::String), json!("open-to-readers")),
            &no_defaults(),
        )
        .await
        .unwrap();
    assert_eq!(put_res.mutation.owner_domain, "alice");

    store
        .put_entry(
            "alice",
            NamespaceRef::new(StoreKind::Persist, "alice", "secret"),
            "k",
            entry(Some(DataType::String), json!("top-secret")),
            &no_defaults(),
        )
        .await
        .unwrap();
    store
        .put_entry(
            "alice",
            NamespaceRef::new(StoreKind::Persist, "alice", "config"),
            "theme",
            entry(Some(DataType::String), json!("dark")),
            &no_defaults(),
        )
        .await
        .unwrap();

    // Wildcard Write grant overridden by specific Deny on `persist:secret`
    store
        .set_acl_grant("alice", "bob", "persist:*", AclLevel::Write, None)
        .await
        .unwrap();
    store
        .set_acl_grant(
            "alice",
            "bob",
            "persist:secret",
            AclLevel::None,
            Some("sensitive".into()),
        )
        .await
        .unwrap();

    let pub_chk = store
        .check_effective_acl("bob", "alice", "persist:public")
        .unwrap();
    assert_eq!(pub_chk.effective_level, "write");

    let sec_chk = store
        .check_effective_acl("bob", "alice", "persist:secret")
        .unwrap();
    assert_eq!(sec_chk.effective_level, "none");

    let pub_val = store
        .get_entry(
            "bob",
            NamespaceRef::new(StoreKind::Persist, "alice", "public"),
            "k",
            &no_defaults(),
        )
        .await
        .unwrap();
    assert_eq!(pub_val.value, json!("open-to-readers"));

    let denied_err = store
        .get_entry(
            "bob",
            NamespaceRef::new(StoreKind::Persist, "alice", "secret"),
            "k",
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(denied_err.code, "ACL_DENIED");
    let details = denied_err.details.unwrap();
    assert_eq!(details["target_domain"], "alice");
    assert!(details.get("target_namedomain").is_none());

    // Cooldown throttling after explicit denial (default 5000ms)
    store
        .set_acl_grant(
            "alice",
            "bob",
            "persist:cooldown",
            AclLevel::None,
            Some("wait".into()),
        )
        .await
        .unwrap();
    let denied_list = store.list_acl("alice").unwrap().incoming;
    let denied_ts = denied_list
        .iter()
        .find(|r| r.resource == "persist:cooldown")
        .unwrap()
        .updated_at;

    let too_soon = store
        .request_acl_at(
            "bob",
            "alice",
            "persist:cooldown",
            AclLevel::Read,
            None,
            denied_ts + 1_000,
        )
        .await
        .unwrap_err();
    assert_eq!(too_soon.code, "TOO_MANY_REQUESTS");
    assert_eq!(too_soon.status, 429);

    let after_cooldown = store
        .request_acl_at(
            "bob",
            "alice",
            "persist:cooldown",
            AclLevel::Read,
            Some("ready now".into()),
            denied_ts + 5_000,
        )
        .await
        .unwrap();
    assert_eq!(after_cooldown.status, AclStatus::Pending);

    // Zero-cooldown config allows immediate re-request
    let engine_zero = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store_zero = Arc::new(
        WebStateStore::new(
            engine_zero,
            WebStoreConfig::new().with_acl_deny_cooldown_ms(0),
        )
        .unwrap(),
    );
    let denied_zero = store_zero
        .set_acl_grant("alice", "bob", "persist:fast", AclLevel::None, None)
        .await
        .unwrap();
    let instant_req = store_zero
        .request_acl_at(
            "bob",
            "alice",
            "persist:fast",
            AclLevel::Read,
            None,
            denied_zero.updated_at,
        )
        .await
        .unwrap();
    assert_eq!(instant_req.status, AclStatus::Pending);

    // `persist:config` is locked against external writes even when `persist:*` is Write-granted
    let req_cfg = store
        .request_acl("bob", "alice", "persist:config", AclLevel::Write, None)
        .await
        .unwrap_err();
    assert_eq!(req_cfg.code, "ACL_DENIED");

    let grant_cfg = store
        .set_acl_grant("alice", "bob", "persist:config", AclLevel::Write, None)
        .await
        .unwrap_err();
    assert_eq!(grant_cfg.code, "ACL_DENIED");

    let write_cfg = store
        .put_entry(
            "bob",
            NamespaceRef::new(StoreKind::Persist, "alice", "config"),
            "theme",
            entry(Some(DataType::String), json!("light")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(write_cfg.code, "ACL_DENIED");
}

#[tokio::test]
async fn test_quotas_and_mset_atomicity() {
    let mut cfg = WebStoreConfig::new();
    cfg.max_keys_per_store = 2;
    cfg.max_bytes_per_store = 256;
    cfg.max_value_bytes = 64;

    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store = Arc::new(WebStateStore::new(engine, cfg).unwrap());
    let target = NamespaceRef::new(StoreKind::Persist, "alice", "q");

    store
        .put_entry(
            "alice",
            target,
            "k1",
            entry(Some(DataType::String), json!("a")),
            &no_defaults(),
        )
        .await
        .unwrap();

    // Atomic mset failing on 2nd entry (oversized value) writes 0 keys and leaves quotas untouched
    let mut batch = BTreeMap::new();
    batch.insert("k2".into(), entry(Some(DataType::String), json!("ok")));
    batch.insert(
        "k3_too_big".into(),
        entry(Some(DataType::String), json!("x".repeat(128))),
    );
    let err = store
        .mset_entries("alice", target, batch, &no_defaults())
        .await
        .unwrap_err();
    assert_eq!(err.code, "QUOTA_EXCEEDED");
    assert_eq!(store.quota_stats("alice", StoreKind::Persist).keys, 1);

    // Fill 2nd slot, then verify 3rd distinct key fails `QUOTA_EXCEEDED`
    store
        .put_entry(
            "alice",
            target,
            "k2",
            entry(Some(DataType::String), json!("b")),
            &no_defaults(),
        )
        .await
        .unwrap();
    let over_keys = store
        .put_entry(
            "alice",
            target,
            "k3",
            entry(Some(DataType::String), json!("c")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(over_keys.code, "QUOTA_EXCEEDED");
    assert_eq!(store.quota_stats("alice", StoreKind::Persist).keys, 2);
}

#[tokio::test]
async fn test_all_six_schema_types_and_immutable_type_locks() {
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());

    let types_persist = NamespaceRef::new(StoreKind::Persist, "alice", "types");
    let types_memory = NamespaceRef::new(StoreKind::Memory, "alice", "types");

    // 1. Number (integer + bounds)
    let num_meta = DataMeta {
        min: Some(0.0),
        max: Some(10.0),
        format: Some("integer".into()),
        ..Default::default()
    };
    store
        .put_entry(
            "alice",
            types_persist,
            "n",
            WriteEntryInput {
                data_type: Some(DataType::Number),
                value: json!(7),
                meta: Some(num_meta),
            },
            &no_defaults(),
        )
        .await
        .unwrap();
    let frac_err = store
        .put_entry(
            "alice",
            types_persist,
            "n",
            entry(None, json!(2.5)),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(frac_err.code, "OUT_OF_RANGE");
    let wrong_kind = store
        .put_entry(
            "alice",
            types_persist,
            "n",
            entry(None, json!("not-a-number")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_kind.code, "TYPE_MISMATCH");
    // Non-owner writer with Write grant cannot alter existing type/meta (`SCHEMA_LOCKED`),
    // and default-locked `persist:config` keys are schema-locked even for the owner.
    store
        .set_acl_grant("alice", "bob", "persist:types", AclLevel::Write, None)
        .await
        .unwrap();
    let type_redeclare = store
        .put_entry(
            "bob",
            types_persist,
            "n",
            entry(Some(DataType::String), json!("7")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(type_redeclare.code, "SCHEMA_LOCKED");

    let mut cfg_defaults = BTreeMap::new();
    cfg_defaults.insert(
        "rate".to_string(),
        json!({ "type": "number", "value": 1, "meta": { "min": 0 } }),
    );
    let default_redeclare = store
        .put_entry(
            "alice",
            NamespaceRef::new(StoreKind::Persist, "alice", "config"),
            "rate",
            entry(Some(DataType::String), json!("fast")),
            &cfg_defaults,
        )
        .await
        .unwrap_err();
    assert_eq!(default_redeclare.code, "SCHEMA_LOCKED");

    // 2. String (`max_length`)
    let str_meta = DataMeta {
        max_length: Some(5),
        ..Default::default()
    };
    store
        .put_entry(
            "alice",
            types_persist,
            "s",
            WriteEntryInput {
                data_type: Some(DataType::String),
                value: json!("hello"),
                meta: Some(str_meta),
            },
            &no_defaults(),
        )
        .await
        .unwrap();
    let too_long = store
        .put_entry(
            "alice",
            types_persist,
            "s",
            entry(None, json!("too-long")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(too_long.code, "OUT_OF_RANGE");

    // 3. Bool
    store
        .put_entry(
            "alice",
            types_memory,
            "b",
            entry(Some(DataType::Bool), json!(true)),
            &no_defaults(),
        )
        .await
        .unwrap();
    let bad_bool = store
        .put_entry(
            "alice",
            types_memory,
            "b",
            entry(None, json!("true")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_bool.code, "TYPE_MISMATCH");

    // 4. Enum
    let enum_meta = DataMeta {
        options: Some(vec![
            EnumOption::Plain("light".into()),
            EnumOption::Labeled {
                value: "dark".into(),
                label: Some("Dark".into()),
            },
        ]),
        ..Default::default()
    };
    store
        .put_entry(
            "alice",
            types_persist,
            "e",
            WriteEntryInput {
                data_type: Some(DataType::Enum),
                value: json!("dark"),
                meta: Some(enum_meta),
            },
            &no_defaults(),
        )
        .await
        .unwrap();
    let bad_enum = store
        .put_entry(
            "alice",
            types_persist,
            "e",
            entry(None, json!("solarized")),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_enum.code, "INVALID_ENUM_VALUE");

    // 5. List
    let list_meta = DataMeta {
        max_items: Some(2),
        item: Some(Box::new(ItemSchema {
            data_type: DataType::Number,
            meta: Some(Box::new(DataMeta {
                min: Some(1.0),
                ..Default::default()
            })),
            nullable: false,
        })),
        ..Default::default()
    };
    store
        .put_entry(
            "alice",
            types_persist,
            "l",
            WriteEntryInput {
                data_type: Some(DataType::List),
                value: json!([1, 2]),
                meta: Some(list_meta),
            },
            &no_defaults(),
        )
        .await
        .unwrap();
    let too_many = store
        .put_entry(
            "alice",
            types_persist,
            "l",
            entry(None, json!([1, 2, 3])),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(too_many.code, "OUT_OF_RANGE");

    // 6. Struct
    let mut fields = BTreeMap::new();
    fields.insert(
        "host".into(),
        FieldSchema {
            data_type: DataType::String,
            meta: None,
            optional: false,
            nullable: false,
        },
    );
    fields.insert(
        "port".into(),
        FieldSchema {
            data_type: DataType::Number,
            meta: None,
            optional: true,
            nullable: false,
        },
    );
    let struct_meta = DataMeta {
        fields: Some(fields),
        ..Default::default()
    };
    store
        .put_entry(
            "alice",
            types_persist,
            "cfg",
            WriteEntryInput {
                data_type: Some(DataType::Struct),
                value: json!({ "host": "localhost" }),
                meta: Some(struct_meta),
            },
            &no_defaults(),
        )
        .await
        .unwrap();
    let missing_required = store
        .put_entry(
            "alice",
            types_persist,
            "cfg",
            entry(None, json!({ "port": 8080 })),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing_required.code, "STRUCT_FIELD_INVALID");

    let bad_field_type = store
        .put_entry(
            "alice",
            types_persist,
            "cfg",
            entry(None, json!({ "host": "localhost", "port": "bad" })),
            &no_defaults(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_field_type.code, "STRUCT_FIELD_INVALID");
}

#[tokio::test]
async fn test_reverse_proxy_cookie_secure_host_origin_and_neutral_referer() {
    let loopback = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // 1. Disabling loopback trust without token/allow_remote_manage rejects localhost
    let proxy_no_token = pekv_web::SecurityConfig::new()
        .with_security_mode(SecurityMode::Open)
        .with_trust_loopback_without_token(false);
    let err = check_remote_manage_allowed(&proxy_no_token, loopback).unwrap_err();
    assert_eq!(err.code, "FORBIDDEN_ORIGIN");

    // 2. With admin_token + cookie_secure(true) in Open mode, localhost still requires cookie
    let sessions = AdminSessionStore::new();
    let proxy_with_token = pekv_web::SecurityConfig::new()
        .with_security_mode(SecurityMode::Open)
        .with_trust_loopback_without_token(false)
        .with_admin_token(Some("proxy-secret".into()))
        .with_cookie_secure(true);
    let cfg = WebConfig::new().with_security(proxy_with_token.clone());

    let no_cookie_err = security::authorize_cookie_session(
        &HeaderMap::new(),
        loopback,
        &proxy_with_token,
        &sessions,
        &cfg.admin_cookie_name,
        "admin",
    )
    .unwrap_err();
    assert_eq!(no_cookie_err.code, "UNAUTHORIZED");

    let no_auto_mint = authorize_and_maybe_mint_manage_cookie(
        &HeaderMap::new(),
        loopback,
        &proxy_with_token,
        &sessions,
        &cfg.admin_cookie_name,
        &cfg.cookie_path,
    )
    .unwrap();
    assert!(no_auto_mint.is_none());

    let bad_unlock = handle_auth_manage_parts(
        loopback,
        &HeaderMap::new(),
        &cfg,
        &sessions,
        &AuthManageBody {
            token: Some("wrong".into()),
        },
    )
    .unwrap_err();
    assert_eq!(bad_unlock.0.code, "UNAUTHORIZED");

    let good_unlock = handle_auth_manage_parts(
        loopback,
        &HeaderMap::new(),
        &cfg,
        &sessions,
        &AuthManageBody {
            token: Some("proxy-secret".into()),
        },
    )
    .unwrap();
    assert_eq!(good_unlock.status(), StatusCode::OK);
    let set_cookie = good_unlock
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("; HttpOnly"));
    assert!(set_cookie.contains("; SameSite=Lax"));
    assert!(set_cookie.contains("; Secure"));

    let cookie_pair = set_cookie.split(';').next().unwrap();
    let mut authed_headers = HeaderMap::new();
    authed_headers.insert(header::COOKIE, HeaderValue::from_str(cookie_pair).unwrap());
    let outcome = security::authorize_cookie_session(
        &authed_headers,
        loopback,
        &proxy_with_token,
        &sessions,
        &cfg.admin_cookie_name,
        "admin",
    )
    .unwrap();
    assert_eq!(outcome, SessionAuthOutcome::VerifiedCookie);

    // 3. Strict auto-mint sets SameSite=Strict and `; Secure`
    let strict_secure = pekv_web::SecurityConfig::new()
        .with_security_mode(SecurityMode::Strict)
        .with_cookie_secure(true);
    let mut nav_headers = HeaderMap::new();
    nav_headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3000"));
    nav_headers.insert("sec-fetch-dest", HeaderValue::from_static("document"));
    let strict_cookie = authorize_and_maybe_mint_manage_cookie(
        &nav_headers,
        loopback,
        &strict_secure,
        &sessions,
        &cfg.admin_cookie_name,
        &cfg.cookie_path,
    )
    .unwrap()
    .unwrap();
    let strict_cookie_str = strict_cookie.to_str().unwrap();
    assert!(strict_cookie_str.contains("; SameSite=Strict"));
    assert!(strict_cookie_str.contains("; Secure"));

    // 4. Neutral SimpleTenantResolver referer defaults & Host/Origin/Sec-Fetch-Site middleware
    let resolver = SimpleTenantResolver::new();
    assert!(!resolver.is_manage_referer("alice", "/alice/m"));
    assert!(resolver.allow_manage_referer("alice", "/"));
    assert!(resolver.allow_manage_referer("alice", "/admin"));
    assert!(!resolver.allow_manage_referer("alice", "/alice/m"));
    assert!(resolver.allow_admin_referer("/admin"));
    assert!(!resolver.allow_admin_referer("/alice/m"));

    let strict_cfg = WebConfig::new().with_security(
        pekv_web::SecurityConfig::new()
            .with_security_mode(SecurityMode::Strict)
            .with_allowed_hosts(["api.example.com"]),
    );
    let mut bad_host = HeaderMap::new();
    bad_host.insert(header::HOST, HeaderValue::from_static("evil.example.com"));
    assert_eq!(
        validate_host_header(&bad_host, &strict_cfg.security)
            .unwrap_err()
            .code,
        "FORBIDDEN_ORIGIN"
    );
    let mut good_host = HeaderMap::new();
    good_host.insert(header::HOST, HeaderValue::from_static("api.example.com"));
    assert!(validate_host_header(&good_host, &strict_cfg.security).is_ok());
    let mut unallowlisted_lan = HeaderMap::new();
    unallowlisted_lan.insert(header::HOST, HeaderValue::from_static("192.168.1.50:3000"));
    assert_eq!(
        validate_host_header(&unallowlisted_lan, &strict_cfg.security)
            .unwrap_err()
            .code,
        "FORBIDDEN_ORIGIN"
    );

    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Strict));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());
    let web_state = Arc::new(WebRouterState::with_simple_resolver(
        store,
        Arc::new(strict_cfg),
    ));
    let addr = spawn_app(Router::new().nest("/api/v1", platform_router(web_state))).await;

    let (status_bad_origin, _, _) = send_http_with_host(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/s/keys/k",
        Some("api.example.com"),
        &[
            ("X-Pekv-Caller", "alice"),
            ("Origin", "https://evil.example.com"),
        ],
        Some(&json!({ "value": 1 })),
    )
    .await;
    assert_eq!(status_bad_origin, StatusCode::FORBIDDEN.as_u16());

    let (status_cross_site, _, _) = send_http_with_host(
        addr,
        "PUT",
        "/api/v1/data/persist/@self/ns/s/keys/k",
        Some("api.example.com"),
        &[("X-Pekv-Caller", "alice"), ("Sec-Fetch-Site", "cross-site")],
        Some(&json!({ "value": 1 })),
    )
    .await;
    assert_eq!(status_cross_site, StatusCode::FORBIDDEN.as_u16());

    let req: Request<axum::body::Body> = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .body(axum::body::Body::empty())
        .unwrap();
    let _ = (api_security_middleware, req);
}

#[test]
fn test_admin_session_store_csprng_and_fifo_eviction() {
    let store =
        AdminSessionStore::with_limits(2, Duration::from_secs(60), 5, Duration::from_secs(60));
    let t1 = store.mint();
    let t2 = store.mint();
    assert_eq!(t1.len(), 64);
    assert_eq!(t2.len(), 64);
    assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(t2.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(t1, t2);
    assert!(store.is_valid(&t1));
    assert!(store.is_valid(&t2));

    let t3 = store.mint();
    assert!(!store.is_valid(&t1));
    assert!(store.is_valid(&t2));
    assert!(store.is_valid(&t3));
}

#[tokio::test]
async fn test_sse_hub_connection_limits_unit_and_http() {
    let hub = Arc::new(WebEventHub::with_limits(2, 8));
    assert_eq!(hub.max_clients(), 2);
    assert_eq!(hub.channel_capacity(), 8);

    let RegisteredClient {
        client_id: c1,
        rx: _r1,
        ..
    } = hub
        .try_register_client("alice".into(), "alice".into(), Vec::new(), Vec::new())
        .unwrap();
    let _c2 = hub.try_register_admin_client("admin").unwrap();

    let overflow_client = hub
        .try_register_client("bob".into(), "bob".into(), Vec::new(), Vec::new())
        .unwrap_err();
    assert_eq!(overflow_client.code, "TOO_MANY_REQUESTS");
    assert_eq!(overflow_client.status, 429);

    let overflow_admin = hub.try_register_admin_client("admin").unwrap_err();
    assert_eq!(overflow_admin.code, "TOO_MANY_REQUESTS");

    hub.unregister_client(&c1);
    let _c3 = hub
        .try_register_client("bob".into(), "bob".into(), Vec::new(), Vec::new())
        .unwrap();

    // Live HTTP `/events` enforces the limit with 429 TOO_MANY_REQUESTS
    let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Open));
    let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default()).unwrap());
    let live_hub = Arc::new(WebEventHub::with_limits(1, 8));
    let web_state = Arc::new(WebRouterState::new(
        store,
        live_hub,
        Arc::new(SimpleTenantResolver::new()),
        AdminSessionStore::new(),
        Arc::new(WebConfig::default()),
        CancellationToken::new(),
    ));
    let addr = spawn_app(Router::new().nest("/api/v1", platform_router(web_state))).await;

    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /api/v1/events?caller=alice HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
        addr.port()
    );
    sse_stream.write_all(req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("200"));
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }

    let (overflow_status, _, overflow_body) =
        send_http_with_host(addr, "GET", "/api/v1/events?caller=bob", None, &[], None).await;
    assert_eq!(overflow_status, StatusCode::TOO_MANY_REQUESTS.as_u16());
    let parsed: serde_json::Value = serde_json::from_str(&overflow_body).unwrap();
    assert_eq!(parsed["error"]["code"], "TOO_MANY_REQUESTS");
}

#[test]
fn test_std_trait_conversions_and_error_impls() {
    assert_eq!("persist".parse::<StoreKind>().unwrap(), StoreKind::Persist);
    assert_eq!(StoreKind::Memory.to_string(), "memory");
    assert_eq!(StoreKind::Persist.as_ref(), "persist");

    assert_eq!("write".parse::<AclLevel>().unwrap(), AclLevel::Write);
    assert_eq!(AclLevel::Subscribe.to_string(), "subscribe");
    assert_eq!(AclLevel::Read.as_ref(), "read");

    assert_eq!(AclStatus::AutoGranted.to_string(), "auto_granted");
    assert_eq!(AclStatus::Pending.as_ref(), "pending");

    assert_eq!(MutationOp::Mset.to_string(), "mset");
    assert_eq!(MutationOp::Clear.as_ref(), "clear");

    assert_eq!("struct".parse::<DataType>().unwrap(), DataType::Struct);
    assert_eq!(DataType::Enum.to_string(), "enum");
    assert_eq!(DataType::Bool.as_ref(), "bool");

    let parsed: ParsedAclResource = "persist:notes".parse().unwrap();
    assert_eq!(parsed.to_string(), "persist:notes");
    assert_eq!(parsed.kind.to_string(), "persist");
    assert_eq!(parsed.kind.as_ref(), "persist");

    let api_err = pekv_web::ApiError::from(WebApiError::invalid_argument("bad input"));
    let err_ref: &dyn std::error::Error = &api_err;
    assert_eq!(err_ref.to_string(), "INVALID_ARGUMENT (400): bad input");
}

#[allow(dead_code)]
fn _check_error_type(err: WebApiError) -> u16 {
    err.status
}
