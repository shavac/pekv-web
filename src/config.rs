//! Runtime security, storage layout, header, and HTTP limit configuration types.

use pekv::SecurityMode;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// HTTP Host/Origin/session/remote-manage security settings for `pekv-web`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityConfig {
    /// Bound listen host string used when evaluating `Host` headers in `Strict` mode.
    pub host: String,
    /// Active [`SecurityMode`] (`Open`, `Scoped`, or `Strict`).
    pub security_mode: SecurityMode,
    /// Explicitly permitted custom hostnames (or origins) allowed in `Strict` mode.
    pub allowed_hosts: Vec<String>,
    /// Whether non-loopback peers may access management endpoints without an `admin_token`.
    pub allow_remote_manage: bool,
    /// Optional shared admin unlock secret used for remote management sessions.
    pub admin_token: Option<String>,
    /// Whether loopback (`127.0.0.1` / `::1`) and (in `SecurityMode::Open`) private-LAN peers may
    /// access management endpoints without an `admin_token` cookie (default `true`).
    ///
    /// **Reverse-proxy warning**: When running behind a local reverse proxy (Nginx, Caddy,
    /// Cloudflare Tunnel, etc.) that connects over `127.0.0.1`, set this to `false` and
    /// configure [`Self::admin_token`] so proxied remote requests are not treated as trusted
    /// local traffic.
    pub trust_loopback_without_token: bool,
    /// Whether issued session `Set-Cookie` headers include the `; Secure` attribute (default
    /// `false`; set `true` behind HTTPS termination).
    pub cookie_secure: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            security_mode: SecurityMode::Open,
            allowed_hosts: Vec::new(),
            allow_remote_manage: false,
            admin_token: None,
            trust_loopback_without_token: true,
            cookie_secure: false,
        }
    }
}

impl SecurityConfig {
    /// Construct default [`SecurityConfig`] (`127.0.0.1`, [`SecurityMode::Open`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the non-empty trimmed `admin_token`, if configured.
    #[must_use]
    pub fn trimmed_admin_token(&self) -> Option<&str> {
        self.admin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Set the bound server host string.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Set the [`SecurityMode`].
    #[must_use]
    pub fn with_security_mode(mut self, mode: SecurityMode) -> Self {
        self.security_mode = mode;
        self
    }

    /// Configure allowed custom hostnames.
    #[must_use]
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Configure whether remote unauthenticated management is permitted.
    #[must_use]
    pub fn with_allow_remote_manage(mut self, allow: bool) -> Self {
        self.allow_remote_manage = allow;
        self
    }

    /// Configure the optional admin token.
    #[must_use]
    pub fn with_admin_token(mut self, token: Option<String>) -> Self {
        self.admin_token = token;
        self
    }

    /// Configure whether loopback/LAN peers bypass `admin_token` checks (default `true`).
    ///
    /// Set to `false` when running behind a local reverse proxy (Nginx, Caddy, Cloudflare Tunnel)
    /// that connects to this server over `127.0.0.1`.
    #[must_use]
    pub fn with_trust_loopback_without_token(mut self, trust: bool) -> Self {
        self.trust_loopback_without_token = trust;
        self
    }

    /// Configure whether session cookies include the `; Secure` attribute (default `false`).
    #[must_use]
    pub fn with_cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }
}

/// Configuration controlling scope layout, quotas, and ACL behavior inside [`crate::WebStateStore`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebStoreConfig {
    /// Top-level `pekv` scope prefix used for tenant KV entries (default `"ns"`).
    pub scope_prefix: String,
    /// Top-level `pekv` scope prefix used for topic pub/sub scopes (default `"shared"`).
    pub topic_prefix: String,
    /// Persistent namespace reserved for owner-managed configuration (default `"config"`).
    pub protected_config_namespace: String,
    /// Cooldown window in milliseconds after an explicit ACL denial before re-requesting (default `5000`).
    pub acl_deny_cooldown_ms: i64,
    /// Maximum serialized JSON byte size for inline `values` payloads in `data.changed` SSE events (`16 KB`).
    pub inline_values_max_bytes: usize,
    /// Maximum entry count per domain within a single store (`persist` or `memory`, default `10_000`).
    pub max_keys_per_store: usize,
    /// Maximum total serialized byte count per domain within a single store (default `16 MB`).
    pub max_bytes_per_store: usize,
    /// Maximum serialized byte size of a single typed entry or topic payload (default `256 KB`).
    pub max_value_bytes: usize,
}

impl Default for WebStoreConfig {
    fn default() -> Self {
        Self {
            scope_prefix: "ns".to_string(),
            topic_prefix: "shared".to_string(),
            protected_config_namespace: "config".to_string(),
            acl_deny_cooldown_ms: 5_000,
            inline_values_max_bytes: 16 * 1024,
            max_keys_per_store: 10_000,
            max_bytes_per_store: 16 * 1024 * 1024,
            max_value_bytes: 256 * 1024,
        }
    }
}

impl WebStoreConfig {
    /// Construct default [`WebStoreConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the top-level tenant data scope prefix (for example `"ns"` or `"app"`).
    #[must_use]
    pub fn with_scope_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.scope_prefix = prefix.into();
        self
    }

    /// Set the top-level topic scope prefix (default `"shared"`).
    #[must_use]
    pub fn with_topic_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.topic_prefix = prefix.into();
        self
    }

    /// Set the protected configuration namespace under `persist` (default `"config"`).
    #[must_use]
    pub fn with_protected_config_namespace(mut self, ns: impl Into<String>) -> Self {
        self.protected_config_namespace = ns.into();
        self
    }

    /// Set the ACL deny cooldown window in milliseconds.
    #[must_use]
    pub fn with_acl_deny_cooldown_ms(mut self, ms: i64) -> Self {
        self.acl_deny_cooldown_ms = ms;
        self
    }
}

/// Top-level configuration for `pekv-web` Axum routers and security middleware.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebConfig {
    /// Store scope/quota settings.
    pub store: WebStoreConfig,
    /// Host/origin/session security policy.
    pub security: SecurityConfig,
    /// HTTP header name carrying the calling tenant identifier (case-insensitive HTTP lookup; configured casing preserved in errors and CORS, default `"x-pekv-caller"`).
    pub caller_header: String,
    /// Query parameter carrying the calling tenant identifier on `GET /events` (default `"caller"`).
    pub sse_caller_param: String,
    /// HTTP cookie name used for admin/management sessions (default `"pekv_admin"`).
    pub admin_cookie_name: String,
    /// Path scope written into `Set-Cookie` headers (default `"/api/v1/"`).
    pub cookie_path: String,
    /// Actor domain recorded on admin-initiated mutations (default `"admin"`).
    pub admin_domain: String,
    /// Global maximum JSON request body size in bytes (default `2 MiB`).
    pub max_body_bytes: usize,
    /// Maximum number of entries allowed in a single `mset` batch request (default `256`).
    pub max_mset_entries: usize,
    /// Mount prefix stripped from `OriginalUri` when evaluating middleware exemptions (default `"/api/v1"`).
    pub api_mount_prefix: String,
    /// Route path prefixes exempted from requiring `caller_header` on state-mutating HTTP methods.
    pub exempt_caller_header_prefixes: Vec<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            store: WebStoreConfig::default(),
            security: SecurityConfig::default(),
            caller_header: "x-pekv-caller".to_string(),
            sse_caller_param: "caller".to_string(),
            admin_cookie_name: "pekv_admin".to_string(),
            cookie_path: "/api/v1/".to_string(),
            admin_domain: "admin".to_string(),
            max_body_bytes: 2 * 1024 * 1024,
            max_mset_entries: 256,
            api_mount_prefix: "/api/v1".to_string(),
            exempt_caller_header_prefixes: vec![
                "/auth/manage".to_string(),
                "/admin".to_string(),
                "/admin/".to_string(),
            ],
        }
    }
}

impl WebConfig {
    /// Construct default [`WebConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Override store settings.
    #[must_use]
    pub fn with_store(mut self, store: WebStoreConfig) -> Self {
        self.store = store;
        self
    }

    /// Override HTTP security settings.
    #[must_use]
    pub fn with_security(mut self, security: SecurityConfig) -> Self {
        self.security = security;
        self
    }

    /// Set the caller HTTP header name (HTTP lookup is case-insensitive; preserves exact casing for errors and CORS).
    #[must_use]
    pub fn with_caller_header(mut self, header: impl Into<String>) -> Self {
        self.caller_header = header.into();
        self
    }

    /// Set the caller query parameter name on SSE `/events`.
    #[must_use]
    pub fn with_sse_caller_param(mut self, param: impl Into<String>) -> Self {
        self.sse_caller_param = param.into();
        self
    }

    /// Set the admin session cookie name.
    #[must_use]
    pub fn with_admin_cookie_name(mut self, cookie_name: impl Into<String>) -> Self {
        self.admin_cookie_name = cookie_name.into();
        self
    }

    /// Set the cookie `Path` attribute.
    #[must_use]
    pub fn with_cookie_path(mut self, cookie_path: impl Into<String>) -> Self {
        self.cookie_path = cookie_path.into();
        self
    }

    /// Set the actor domain string stamped onto admin mutations.
    #[must_use]
    pub fn with_admin_domain(mut self, domain: impl Into<String>) -> Self {
        self.admin_domain = domain.into();
        self
    }

    /// Set the API mount prefix stripped before checking exemptions.
    #[must_use]
    pub fn with_api_mount_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.api_mount_prefix = prefix.into();
        self
    }

    /// Replace the path prefixes exempted from requiring `caller_header` on write requests.
    #[must_use]
    pub fn with_exempt_caller_header_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exempt_caller_header_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }
}
