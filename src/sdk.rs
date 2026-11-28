//! Embedded browser JavaScript SDK bundle and TypeScript declarations (`js-sdk` feature).

/// Embedded zero-dependency browser/UMD JavaScript SDK (`pekv-web.js`).
///
/// Serves both [`PekvWeb.createPlatformClient`](PEKV_WEB_JS) (multi-tenant typed KV,
/// schema validation, ACL workflow, topic pub/sub, and multiplexed SSE) and
/// [`PekvWeb.createRawClient`](PEKV_WEB_JS) (direct `pekv` CAS, atomic batch,
/// cursor scan, lease lifecycle, ACL rule management, and revision-replay watch SSE).
pub const PEKV_WEB_JS: &str = include_str!("../assets/pekv-web.js");

/// Embedded TypeScript ambient and module declarations (`pekv-web.d.ts`) accompanying [`PEKV_WEB_JS`].
pub const PEKV_WEB_DTS: &str = include_str!("../assets/pekv-web.d.ts");
