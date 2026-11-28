# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-28

### Added

- **Typed Schema & Multi-Tenant State Store (`pekv_web::store`, `pekv_web::schema`)**: Persists typed `persist`/`memory` KV namespaces, incremental quota accounting, `AclRecord` approval workflows, and `TopicMeta` declarations directly inside `pekv::PekvEngine` without external database dependencies.
- **Pluggable Identity Resolution & Config (`pekv_web::resolver`, `pekv_web::config`)**: `TenantResolver` trait (plus default `SimpleTenantResolver`) and `WebConfig` / `SecurityConfig` / `WebStoreConfig` builders.
- **Lazy Multiplexed SSE Dispatcher (`pekv_web::hub`)**: `WebEventHub` routing `data.changed`, `topic.message`, and `acl.changed` events with dynamic subscription syncing and ACL revocation pruning.
- **HTTP Security Middleware (`pekv_web::security`)**: Bounded `AdminSessionStore`, failed-unlock rate limiting, `Host` validation, same-origin write checks, Referer validation, and `AdminGuard` / `ManageSession` extractors.
- **Axum Routers (`pekv_web::router`, `pekv_web::raw_router`)**: Multi-tenant platform HTTP/SSE router plus optional raw `pekv` KV/CAS/Batch/Lease/Watch HTTP+SSE router (`raw-api` feature).
- **Embedded Zero-Dependency Browser SDK (`pekv_web::sdk`)**: `PEKV_WEB_JS` (`assets/pekv-web.js`) providing `PekvWeb.createPlatformClient` and `PekvWeb.createRawClient` (`js-sdk` feature).
