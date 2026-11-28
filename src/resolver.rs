//! Tenant identity resolution and default configuration hooks.

use crate::error::WebApiError;
use crate::schema::TypedEntry;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Resolved caller or target tenant identity supplied by a host [`TenantResolver`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantIdentity {
    /// Short route/header identifier of the tenant (e.g., `"alice"` or directory name).
    pub caller_key: String,
    /// Canonical storage and ACL ownership domain (e.g., `"alice"` or `"alice@1"`).
    pub domain: String,
    /// Optional human-readable title displayed in UIs or events.
    pub display_name: Option<String>,
    /// Optional extra JSON properties merged into SSE `connected` frames.
    pub extra_connected_fields: serde_json::Map<String, serde_json::Value>,
}

impl TenantIdentity {
    /// Construct a [`TenantIdentity`] with identical `caller_key` and `domain`.
    #[must_use]
    pub fn simple(id: impl Into<String>) -> Self {
        let id = id.into();
        Self {
            caller_key: id.clone(),
            domain: id,
            display_name: None,
            extra_connected_fields: serde_json::Map::new(),
        }
    }

    /// Construct a [`TenantIdentity`] with explicit `caller_key` and canonical `domain`.
    #[must_use]
    pub fn with_domain(caller_key: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            caller_key: caller_key.into(),
            domain: domain.into(),
            display_name: None,
            extra_connected_fields: serde_json::Map::new(),
        }
    }
}

/// Host abstraction translating HTTP/SSE caller headers and target specifiers into
/// canonical `domain` ownership identities and optional per-domain configuration defaults.
pub trait TenantResolver: Send + Sync {
    /// Resolve the `caller` extracted from the HTTP header or SSE query string.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if `raw_caller` is empty, malformed, or does not exist.
    fn resolve_caller(&self, raw_caller: &str) -> Result<TenantIdentity, WebApiError>;

    /// Resolve `@self`, alias, or canonical domain into the target [`TenantIdentity`].
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if `@self` is used without an active caller or `raw_target` is
    /// invalid or unknown.
    fn resolve_target(
        &self,
        caller: Option<&TenantIdentity>,
        raw_target: &str,
    ) -> Result<TenantIdentity, WebApiError>;

    /// Resolve the `requester` (or `owner`) parameter passed to ACL grant/revoke endpoints
    /// into a canonical domain string (preserving support for offline/historical domains).
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if `raw_requester` is malformed.
    fn resolve_requester_domain(&self, raw_requester: &str) -> Result<String, WebApiError>;

    /// Produce optional UI metadata attached to incoming ACL rows and `acl.changed` events.
    fn describe_domain_json(&self, domain: &str) -> serde_json::Value {
        serde_json::json!({
            "domain": domain,
            "name": domain,
            "installed": true,
        })
    }

    /// Optionally return parsed manifest defaults for `(domain, namespace)` (such as `persist:config`).
    fn default_entries(
        &self,
        _domain: &str,
        _namespace: &str,
    ) -> Option<Arc<BTreeMap<String, TypedEntry>>> {
        None
    }

    /// Return `true` when `domain` declares non-empty default configuration entries.
    fn has_default_config(&self, domain: &str) -> bool {
        self.default_entries(domain, "config")
            .is_some_and(|m| !m.is_empty())
    }

    /// Return `true` if `referer_path` points directly to a host-mounted tenant management page
    /// (used to decide whether remote `GET /acl` requires an admin session cookie).
    ///
    /// Returns `false` by default because `pekv-web` does not assume a specific HTML UI URL
    /// layout; hosts that mount per-tenant management views should override this hook.
    fn is_manage_referer(&self, _caller_key: &str, _referer_path: &str) -> bool {
        false
    }

    /// Return `true` if `referer_path` is authorized for a tenant management mutation.
    fn allow_manage_referer(&self, caller_key: &str, referer_path: &str) -> bool {
        self.is_manage_referer(caller_key, referer_path)
            || referer_path == "/"
            || referer_path == "/admin"
    }

    /// Return `true` if `referer_path` is authorized for a global admin mutation.
    fn allow_admin_referer(&self, referer_path: &str) -> bool {
        referer_path == "/" || referer_path == "/admin"
    }
}

/// Default [`TenantResolver`] treating every non-empty identifier directly as its canonical `domain`
/// (with `@self` resolving to the active caller).
#[derive(Clone, Debug, Default)]
pub struct SimpleTenantResolver;

impl SimpleTenantResolver {
    /// Construct a new [`SimpleTenantResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

fn validate_simple_tenant_id(raw: &str) -> Result<String, WebApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c == '/'
                || c == '\\'
                || c == '\0'
                || c == '*'
                || c == ':'
        })
    {
        return Err(WebApiError::invalid_argument(format!(
            "Invalid tenant identifier '{raw}'"
        )));
    }
    Ok(trimmed.to_string())
}

impl TenantResolver for SimpleTenantResolver {
    fn resolve_caller(&self, raw_caller: &str) -> Result<TenantIdentity, WebApiError> {
        let id = validate_simple_tenant_id(raw_caller)?;
        Ok(TenantIdentity::simple(id))
    }

    fn resolve_target(
        &self,
        caller: Option<&TenantIdentity>,
        raw_target: &str,
    ) -> Result<TenantIdentity, WebApiError> {
        let trimmed = raw_target.trim();
        if trimmed == "@self" {
            return caller.cloned().ok_or_else(|| {
                WebApiError::invalid_argument("Target '@self' requires an active caller identity")
            });
        }
        let id = validate_simple_tenant_id(trimmed)?;
        Ok(TenantIdentity::simple(id))
    }

    fn resolve_requester_domain(&self, raw_requester: &str) -> Result<String, WebApiError> {
        validate_simple_tenant_id(raw_requester)
    }
}
