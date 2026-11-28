# pekv-web

Axum HTTP/SSE multi-tenant state, typed KV + schema validation, ACL workflow, topic pub/sub, optional raw `pekv` gateway, and zero-dependency browser SDK layer for [`pekv`](https://crates.io/crates/pekv).

[![CI](https://github.com/shavac/pekv-web/actions/workflows/ci.yml/badge.svg)](https://github.com/shavac/pekv-web/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/pekv-web.svg)](https://crates.io/crates/pekv-web)
[![Documentation](https://docs.rs/pekv-web/badge.svg)](https://docs.rs/pekv-web)
[![License](https://img.shields.io/crates/l/pekv-web.svg)](LICENSE-MIT)

## Capabilities

- **Multi-Tenant State Platform (`platform_router` / `platform_routes`)**:
  - **Typed KV + Schema Locks**: Persistent (`persist`) and volatile (`memory`) namespaces with automatic type inference (`number`, `string`, `bool`, `enum`, `list`, `struct`), range/enum/nested-struct validation, per-tenant key/byte quotas, atomic `mset`, and immutable type locks.
  - **Protected Configuration Namespaces**: Schema-validated overrides merged over host-provided defaults (`persist/config` by default).
  - **Multi-Tenant ACL Approval Workflow**: Cross-tenant permission requests (`POST /acl/requests`) with deny cooldown throttling, owner/admin grants & revocations (`PUT/DELETE /acl/grants/{requester}`, `/admin/acl`), and automatic open-mode read auditing synced live into `pekv::AclEngine`.
  - **Topic Pub/Sub**: Explicit public/private topic metadata (`sys:persist:topic_meta:*`), instant demotion pruning, and payload size checks.
  - **Multiplexed SSE Hub**: Single persistent connection per browser/client (`GET /events`) multiplexing `data.changed`, `topic.message`, and `acl.changed` with bounded per-hub client limits, ACL-filtered fanout, and dynamic updates (`PUT /events/{client_id}/subscriptions`).
  - **Defense-in-Depth HTTP Security**: DNS-rebinding `Host` allowlists, CORS handling, same-origin checks (`Origin`, `Sec-Fetch-Site`, `Referer`), `HttpOnly` cookie sessions (`POST /auth/manage`), optional `; Secure` cookies, reverse-proxy loopback hardening, and brute-force rate limiting with `Retry-After`.
- **Optional Raw `pekv` HTTP/SSE Gateway (`raw-api` feature)**:
  - Direct REST + SSE endpoints (`/auth/manage`, `/kv/{scope}`, `/scan`, `/batch`, `/publish/{scope}`, `/leases`, `/acl/rules`, `/watch`) exposing optimistic CAS (`expected_mod_revision`), cursor pagination, ephemeral leases, persisted ACL rules, and revision-replay SSE (`Last-Event-ID` / `start_revision`).
- **Embedded Zero-Dependency Browser/UMD SDK (`js-sdk` feature)**:
  - Single-file `PEKV_WEB_JS` exporting `PekvWeb.createPlatformClient(...)`, `PekvWeb.createRawClient(...)`, and `PekvWebError`, accompanied by TypeScript declarations in `PEKV_WEB_DTS` (`assets/pekv-web.d.ts`).

## Feature Flags

| Feature | Default | Description |
|---|---|---|
| `js-sdk` | Yes | Embeds `assets/pekv-web.js` / `assets/pekv-web.d.ts` and exports `PEKV_WEB_JS` / `PEKV_WEB_DTS`. |
| `raw-api` | Yes | Enables `pekv_web::raw_router`, `raw_routes`, and `RawRouterState`. |

## Quick Start

```rust
use axum::Router;
use pekv::{PekvEngine, SecurityMode};
use pekv_web::{
    DataType, NamespaceRef, StoreKind, WebConfig, WebRouterState, WebStateStore, WebStoreConfig,
    WriteEntryInput, platform_router,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let engine = Arc::new(PekvEngine::in_memory(SecurityMode::Scoped));
let store = Arc::new(WebStateStore::new(engine, WebStoreConfig::default())?);

let defaults = BTreeMap::new();
let input = WriteEntryInput {
    data_type: Some(DataType::Number),
    value: json!(42),
    meta: None,
};
let scores = NamespaceRef::new(StoreKind::Persist, "alice", "scores");
store
    .put_entry("alice", scores, "best", input, &defaults)
    .await?;

let entry = store
    .get_entry("alice", scores, "best", &defaults)
    .await?;
assert_eq!(entry.value, json!(42));
assert_eq!(store.quota_stats("alice", StoreKind::Persist).keys, 1);

let config = Arc::new(WebConfig::default());
let web_state = Arc::new(WebRouterState::with_simple_resolver(store, config));
let _app: Router = Router::new().nest("/api/v1", platform_router(web_state));
# Ok(())
# }
```

Runnable server examples are provided in [examples/platform_server.rs](examples/platform_server.rs) and [examples/raw_gateway.rs](examples/raw_gateway.rs).

## Reverse-Proxy & HTTPS Security

By default, `SecurityConfig::trust_loopback_without_token` is `true` so local desktop/development tools work without extra login prompts.

> **Important behind Nginx / Caddy / Cloudflare Tunnel**: Local reverse proxies connect to your backend over `127.0.0.1` (`::1`). Leaving `trust_loopback_without_token = true` causes proxied remote traffic to appear as trusted loopback. Always harden reverse-proxied deployments:

```rust
use pekv::SecurityMode;
use pekv_web::SecurityConfig;

let security = SecurityConfig::new()
    .with_security_mode(SecurityMode::Strict)
    .with_allowed_hosts(["data.example.com"])
    .with_trust_loopback_without_token(false)
    .with_admin_token(Some("strong-random-admin-secret".to_string()))
    .with_cookie_secure(true);
assert!(!security.trust_loopback_without_token);
assert!(security.cookie_secure);
```

## Raw Gateway ACL Persistence & Shared-Engine Prefix Isolation

`raw_router` exposes `POST /auth/manage` so standalone raw deployments can authenticate remote admin cookies before calling `PUT/DELETE /acl/rules` or passing `X-Pekv-Caller: system`. When `RawRouterState::persist_acl_rules` is `true` (the default), rule mutations automatically persist to `sys:persist:acl` via `PekvEngine::save_acl_snapshot()`; call `engine.load_acl_snapshot()` on startup when using `RedbKvBackend`.

When sharing a single `PekvEngine` instance between `platform_router` (`WebStateStore`) and `raw_router`, add `pekv` ACL rules that deny untrusted raw callers access to the platform store's reserved scope prefixes (`ns:*`, `shared:*`, and `sys:*` by default).

## Storage & Architecture

All platform data, ACL approval records (`sys:persist:acl_records:*`), and topic declarations (`sys:persist:topic_meta:*`) persist inside `pekv::PekvEngine` without any sidecar database dependency, operating seamlessly over either `MemoryKvBackend` or `RedbKvBackend`.

Hosts with custom routes or domain aliasing (such as multi-version tenant identifiers) implement `TenantResolver` and compose `platform_routes::<AppState>()` via Axum's `FromRef`.

## License

Dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
