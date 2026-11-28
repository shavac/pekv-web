//! Host, CORS, same-origin, admin cookie/session, and rate-limit security primitives.

use crate::config::{SecurityConfig, WebConfig};
use crate::error::{ApiError, WebApiError};
use crate::resolver::{TenantIdentity, TenantResolver};
use axum::body::Body;
use axum::extract::{ConnectInfo, OriginalUri, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use parking_lot::{Mutex, RwLock};
use pekv::SecurityMode;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Maximum concurrent process-scoped admin cookies retained in memory.
pub const MAX_ADMIN_SESSIONS: usize = 64;

/// Lifetime of each process-scoped admin cookie.
pub const ADMIN_SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum failed remote `admin_token` attempts allowed per source IP within [`AUTH_FAILURE_WINDOW`].
pub const AUTH_MAX_FAILURES: usize = 5;

/// Sliding rate-limit window for failed `admin_token` authentication attempts.
pub const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);

const MAX_TRACKED_AUTH_IPS: usize = 1024;

#[derive(Debug)]
struct AdminSessionInner {
    sessions: RwLock<HashMap<String, (Instant, u64)>>,
    max_sessions: usize,
    ttl: Duration,
    auth_failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    auth_max_failures: usize,
    auth_failure_window: Duration,
    counter: AtomicU64,
}

/// Bounded process-scoped admin session cookie store (random tokens + FIFO/LRU eviction)
/// and per-IP failed `admin_token` authentication rate-limit state.
#[derive(Clone, Debug)]
pub struct AdminSessionStore {
    inner: Arc<AdminSessionInner>,
}

impl Default for AdminSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AdminSessionStore {
    /// Construct a new store using default capacity, TTL, and auth rate limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            MAX_ADMIN_SESSIONS,
            ADMIN_SESSION_TTL,
            AUTH_MAX_FAILURES,
            AUTH_FAILURE_WINDOW,
        )
    }

    /// Construct a new store with explicit capacity, cookie lifetime, and per-IP rate limits.
    #[must_use]
    pub fn with_limits(
        max_sessions: usize,
        ttl: Duration,
        auth_max_failures: usize,
        auth_failure_window: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(AdminSessionInner {
                sessions: RwLock::new(HashMap::new()),
                max_sessions: max_sessions.max(1),
                ttl,
                auth_failures: Mutex::new(HashMap::new()),
                auth_max_failures: auth_max_failures.max(1),
                auth_failure_window,
                counter: AtomicU64::new(1),
            }),
        }
    }

    /// Mint a new cryptographically random session token.
    ///
    /// # Panics
    ///
    /// Panics if the underlying OS CSPRNG fails to provide random bytes.
    #[must_use]
    pub fn mint(&self) -> String {
        let token = generate_random_hex_token();
        let seq = self.inner.counter.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut guard = self.inner.sessions.write();
        guard.retain(|_, (created_at, _)| {
            now.saturating_duration_since(*created_at) < self.inner.ttl
        });
        while guard.len() >= self.inner.max_sessions {
            let oldest_key = guard
                .iter()
                .min_by_key(|(_, (created_at, order))| (*created_at, *order))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                guard.remove(&k);
            } else {
                break;
            }
        }
        guard.insert(token.clone(), (now, seq));
        token
    }

    /// Return `true` if `token` exists in the store and has not expired.
    #[must_use]
    pub fn is_valid(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let now = Instant::now();
        let guard = self.inner.sessions.read();
        guard.get(token).is_some_and(|(created_at, _)| {
            now.saturating_duration_since(*created_at) < self.inner.ttl
        })
    }

    /// Return the number of currently tracked (unexpired/evictable) session tokens.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.sessions.read().len()
    }

    /// Return `true` when no session tokens are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Check whether `peer_ip` has exceeded recent `admin_token` failure limits.
    ///
    /// # Errors
    ///
    /// Returns `Err(retry_after_secs)` when `peer_ip` is currently rate-limited.
    pub fn check_auth_rate_limit(&self, peer_ip: Option<IpAddr>) -> Result<(), u64> {
        let ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let now = Instant::now();
        let mut guard = self.inner.auth_failures.lock();
        let Some(queue) = guard.get_mut(&ip) else {
            return Ok(());
        };
        prune_expired_failures(queue, now, self.inner.auth_failure_window);
        if queue.is_empty() {
            guard.remove(&ip);
            return Ok(());
        }
        if queue.len() >= self.inner.auth_max_failures
            && let Some(&oldest) = queue.front()
        {
            let remaining = self
                .inner
                .auth_failure_window
                .saturating_sub(now.saturating_duration_since(oldest));
            return Err(remaining.as_secs().max(1));
        }
        Ok(())
    }

    /// Record a failed `admin_token` attempt for `peer_ip`.
    pub fn record_auth_failure(&self, peer_ip: Option<IpAddr>) {
        let ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let now = Instant::now();
        let mut guard = self.inner.auth_failures.lock();
        if !guard.contains_key(&ip) && guard.len() >= MAX_TRACKED_AUTH_IPS {
            guard.retain(|_, q| {
                prune_expired_failures(q, now, self.inner.auth_failure_window);
                !q.is_empty()
            });
            if guard.len() >= MAX_TRACKED_AUTH_IPS {
                let oldest_ip = guard
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| *k);
                if let Some(victim) = oldest_ip {
                    guard.remove(&victim);
                }
            }
        }

        let queue = guard.entry(ip).or_default();
        prune_expired_failures(queue, now, self.inner.auth_failure_window);
        queue.push_back(now);
    }

    /// Clear recorded failure history for `peer_ip` upon successful unlock.
    pub fn clear_auth_failures(&self, peer_ip: Option<IpAddr>) {
        let ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        self.inner.auth_failures.lock().remove(&ip);
    }
}

fn prune_expired_failures(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&front) = queue.front() {
        if now.saturating_duration_since(front) >= window {
            queue.pop_front();
        } else {
            break;
        }
    }
}

fn generate_random_hex_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .expect("OS CSPRNG must be available for session token generation");

    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Transport security attribute attached to minted session cookies.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieSecurity {
    /// Cookie may be sent over plain HTTP (typical direct localhost development).
    InsecureHttp,
    /// Cookie includes `; Secure` and is restricted to HTTPS origins.
    SecureHttps,
}

impl CookieSecurity {
    /// Construct [`CookieSecurity`] from `cookie_secure` boolean configuration.
    #[must_use]
    pub fn from_secure_flag(secure: bool) -> Self {
        if secure {
            Self::SecureHttps
        } else {
            Self::InsecureHttp
        }
    }

    /// Return `true` when `; Secure` should be appended.
    #[must_use]
    pub fn is_secure(self) -> bool {
        matches!(self, Self::SecureHttps)
    }
}

/// HTTP request kind controlling CORS response header emission in `Open` mode.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorsRequestKind {
    /// Normal CORS response without preflight caching headers.
    Standard,
    /// `OPTIONS` CORS preflight response including `Access-Control-Max-Age`.
    Preflight,
}

/// Outcome of validating an admin or management cookie session.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAuthOutcome {
    /// Request bypassed cookie verification under trusted local/LAN `Open` mode.
    LocalOpenBypass,
    /// Request carried a valid session cookie stored in [`AdminSessionStore`].
    VerifiedCookie,
}

/// Optional peer IP extracted from Axum `ConnectInfo<SocketAddr>` extensions (fail-closed `None` if absent).
#[derive(Clone, Copy, Debug)]
pub struct OptionalPeerIp(pub Option<IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for OptionalPeerIp {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        std::future::ready(Ok(Self(ip)))
    }
}

/// Constant-time byte slice equality comparison for shared tokens.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract a named session token from HTTP `Cookie` request headers.
#[must_use]
pub fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for cookie_hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = cookie_hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == cookie_name
            {
                let tok = v.trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

/// Optional/required auth manage body used by `POST /auth/manage`.
#[derive(Clone, Debug, Deserialize, Default)]
pub struct AuthManageBody {
    /// Shared admin token supplied when unlocking from a remote origin.
    #[serde(default)]
    pub token: Option<String>,
}

/// Build an HTTP `Set-Cookie` header value with `HttpOnly`, `SameSite`, and optional `Secure` attributes.
#[must_use]
pub fn build_set_cookie_with_options(
    cookie_name: &str,
    token: &str,
    cookie_path: &str,
    mode: SecurityMode,
    security: CookieSecurity,
) -> Option<HeaderValue> {
    let same_site = if mode.is_strict() { "Strict" } else { "Lax" };
    let secure_attr = if security.is_secure() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{cookie_name}={token}; Path={cookie_path}; HttpOnly; SameSite={same_site}{secure_attr}"
    ))
    .ok()
}

/// Build an HTTP `Set-Cookie` header value with `HttpOnly` and `SameSite` policy matched to `mode`.
#[must_use]
pub fn build_set_cookie_for_mode(
    cookie_name: &str,
    token: &str,
    cookie_path: &str,
    mode: SecurityMode,
) -> Option<HeaderValue> {
    build_set_cookie_with_options(
        cookie_name,
        token,
        cookie_path,
        mode,
        CookieSecurity::InsecureHttp,
    )
}

/// Return `true` if `peer_ip` may access management endpoints without an `admin_token` cookie.
#[must_use]
pub fn is_auto_unlocked_peer(cfg: &SecurityConfig, peer_ip: Option<IpAddr>) -> bool {
    if !cfg.trust_loopback_without_token {
        return false;
    }
    is_peer_loopback(peer_ip)
        || (cfg.security_mode.is_open() && is_peer_loopback_or_private(peer_ip))
}

fn is_loopback_host_label(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn is_non_public_lan_or_tailnet_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_link_local() {
                return true;
            }
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn parse_host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let s = authority.trim();
    if s.is_empty()
        || s.contains('/')
        || s.contains('\\')
        || s.contains('@')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let (ip_part, rest) = after_open.split_once(']')?;
        if ip_part.is_empty() {
            return None;
        }
        if rest.is_empty() {
            return Some((ip_part, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((ip_part, Some(port)));
    }

    let colon_count = s.chars().filter(|&c| c == ':').count();
    if colon_count == 0 {
        return Some((s, None));
    }
    if colon_count == 1 {
        let (host_part, port_str) = s.split_once(':')?;
        if host_part.is_empty()
            || port_str.is_empty()
            || !port_str.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host_part, Some(port)));
    }

    if s.parse::<IpAddr>().is_ok() {
        Some((s, None))
    } else {
        None
    }
}

fn normalize_allowed_host_entry(raw: &str) -> Option<&str> {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
    {
        s = rest.split('/').next().unwrap_or(rest);
    }
    parse_host_and_port(s).map(|(h, _)| h)
}

/// Validate the HTTP `Host` header against configured bind host & `allowed_hosts` (DNS rebinding guard).
///
/// # Errors
///
/// Returns `FORBIDDEN_ORIGIN` [`WebApiError`] if the `Host` header is missing, malformed, or not
/// permitted by `cfg`.
pub fn validate_host_header(headers: &HeaderMap, cfg: &SecurityConfig) -> Result<(), WebApiError> {
    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| WebApiError::forbidden_origin("Missing or non-UTF8 Host header"))?;

    let Some((req_host, _)) = parse_host_and_port(raw_host) else {
        return Err(WebApiError::forbidden_origin(format!(
            "Malformed Host header '{raw_host}'"
        )));
    };

    if is_loopback_host_label(req_host) {
        return Ok(());
    }

    for entry in &cfg.allowed_hosts {
        if let Some(allowed) = normalize_allowed_host_entry(entry)
            && req_host.eq_ignore_ascii_case(allowed)
        {
            return Ok(());
        }
    }

    let server_is_loopback = is_loopback_host_label(cfg.host.trim());
    if server_is_loopback {
        return Err(WebApiError::forbidden_origin(format!(
            "Host '{raw_host}' rejected while bound to loopback '{}'",
            cfg.host
        )));
    }

    if let Some((cfg_host, _)) = parse_host_and_port(cfg.host.trim())
        && req_host.eq_ignore_ascii_case(cfg_host)
    {
        return Ok(());
    }

    if let Ok(ip) = req_host.parse::<IpAddr>()
        && is_non_public_lan_or_tailnet_ip(ip)
    {
        return Ok(());
    }

    Err(WebApiError::forbidden_origin(format!(
        "Host '{raw_host}' is not permitted (add to allowed_hosts if using custom hostname)"
    )))
}

/// Extract `(authority, path)` from an `http://` or `https://` URL header (`Origin` / `Referer`).
#[must_use]
pub fn parse_url_authority_and_path(raw_url: &str) -> Option<(&str, &str)> {
    let rest = raw_url
        .strip_prefix("http://")
        .or_else(|| raw_url.strip_prefix("https://"))?;
    let (authority, path_and_more) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path = path_and_more
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_more);
    Some((authority, path))
}

fn authorities_match(a: &str, b: &str) -> bool {
    let Some((ha, pa)) = parse_host_and_port(a) else {
        return false;
    };
    let Some((hb, pb)) = parse_host_and_port(b) else {
        return false;
    };
    ha.eq_ignore_ascii_case(hb) && pa == pb
}

/// Enforce same-origin `Sec-Fetch-Site` and `Origin` checks on state-mutating requests in `Strict` mode.
///
/// # Errors
///
/// Returns `FORBIDDEN_ORIGIN` [`WebApiError`] on cross-site `Sec-Fetch-Site` or `Origin`/`Host`
/// mismatch.
pub fn validate_same_origin_write(headers: &HeaderMap) -> Result<(), WebApiError> {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let raw = sfs.to_str().unwrap_or("");
        if !raw.eq_ignore_ascii_case("same-origin") && !raw.eq_ignore_ascii_case("none") {
            return Err(WebApiError::forbidden_origin(format!(
                "Cross-site request blocked (Sec-Fetch-Site: {raw})"
            )));
        }
    }

    if let Some(origin) = headers.get(header::ORIGIN) {
        let raw_origin = origin
            .to_str()
            .map_err(|_| WebApiError::forbidden_origin("Invalid Origin header"))?;
        if raw_origin == "null" {
            return Err(WebApiError::forbidden_origin(
                "Opaque 'null' Origin rejected",
            ));
        }
        let Some((origin_auth, _)) = parse_url_authority_and_path(raw_origin) else {
            return Err(WebApiError::forbidden_origin(format!(
                "Invalid Origin URL '{raw_origin}'"
            )));
        };
        let host_hdr = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| WebApiError::forbidden_origin("Missing Host header"))?;
        if !authorities_match(origin_auth, host_hdr) {
            return Err(WebApiError::forbidden_origin(format!(
                "Origin '{raw_origin}' does not match Host '{host_hdr}'"
            )));
        }
    }

    Ok(())
}

/// Return `true` when `peer_ip` is loopback (normalizing IPv4-mapped IPv6 addresses).
#[must_use]
pub fn is_peer_loopback(peer_ip: Option<IpAddr>) -> bool {
    peer_ip.is_some_and(|ip| ip.to_canonical().is_loopback())
}

/// Return `true` when `peer_ip` is loopback or a non-public LAN/Tailnet IP address.
#[must_use]
pub fn is_peer_loopback_or_private(peer_ip: Option<IpAddr>) -> bool {
    peer_ip.is_some_and(is_non_public_lan_or_tailnet_ip)
}

/// Verify whether management endpoints may be accessed from `peer_ip` under `cfg`.
///
/// # Errors
///
/// Returns `FORBIDDEN_ORIGIN` [`WebApiError`] when remote management is disallowed and no
/// `admin_token` is configured.
pub fn check_remote_manage_allowed(
    cfg: &SecurityConfig,
    peer_ip: Option<IpAddr>,
) -> Result<(), WebApiError> {
    if is_auto_unlocked_peer(cfg, peer_ip) {
        return Ok(());
    }
    if !cfg.allow_remote_manage && cfg.trimmed_admin_token().is_none() {
        return Err(WebApiError::forbidden_origin(
            "Remote management access is disabled (set allow_remote_manage or admin_token)",
        ));
    }
    Ok(())
}

/// Evaluate access for tenant management HTML navigation and optionally mint a session cookie.
///
/// # Errors
///
/// Returns `FORBIDDEN_ORIGIN` [`WebApiError`] if the `Host` header is rejected in `Strict` mode or
/// remote management access is disabled.
pub fn authorize_and_maybe_mint_manage_cookie(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    cfg: &SecurityConfig,
    sessions: &AdminSessionStore,
    cookie_name: &str,
    cookie_path: &str,
) -> Result<Option<HeaderValue>, WebApiError> {
    if cfg.security_mode.is_strict() {
        validate_host_header(headers, cfg)?;
    }
    check_remote_manage_allowed(cfg, peer_ip)?;

    let sec_fetch_dest = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok());
    let is_manage_nav = if cfg.security_mode.is_open() {
        match sec_fetch_dest {
            Some(d) => d.eq_ignore_ascii_case("document") || d.eq_ignore_ascii_case("iframe"),
            None => true,
        }
    } else {
        sec_fetch_dest.is_some_and(|d| d.eq_ignore_ascii_case("document"))
    };

    if !is_manage_nav {
        return Ok(None);
    }

    let auto_issue = is_auto_unlocked_peer(cfg, peer_ip)
        || (cfg.allow_remote_manage && cfg.trimmed_admin_token().is_none());
    if !auto_issue {
        return Ok(None);
    }

    if let Some(existing) = extract_cookie(headers, cookie_name)
        && sessions.is_valid(&existing)
    {
        return Ok(None);
    }

    let token = sessions.mint();
    Ok(build_set_cookie_with_options(
        cookie_name,
        &token,
        cookie_path,
        cfg.security_mode,
        CookieSecurity::from_secure_flag(cfg.cookie_secure),
    ))
}

/// Core `POST /auth/manage` logic shared across platform and raw gateways:
/// validates remote access and optional `admin_token` with brute-force throttling and
/// issues an `HttpOnly` session cookie.
///
/// # Errors
///
/// Returns [`ApiError`] if remote management is disabled or `admin_token` fails validation.
pub fn handle_auth_manage_parts(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    config: &WebConfig,
    sessions: &AdminSessionStore,
    body: &AuthManageBody,
) -> Result<Response, ApiError> {
    check_remote_manage_allowed(&config.security, peer_ip)?;

    let auto_unlocked = is_auto_unlocked_peer(&config.security, peer_ip);

    if !auto_unlocked && let Some(expected) = config.security.trimmed_admin_token() {
        if let Err(retry_after) = sessions.check_auth_rate_limit(peer_ip) {
            let err = WebApiError::too_many_requests(format!(
                "Too many failed admin_token attempts; retry after {retry_after}s"
            ))
            .with_details(serde_json::json!({ "retry_after_secs": retry_after }));
            let mut res = ApiError(err).into_response();
            if let Ok(hdr) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, hdr);
            }
            return Ok(res);
        }
        let provided = body.token.as_deref().map_or("", str::trim);
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            sessions.record_auth_failure(peer_ip);
            return Err(ApiError(WebApiError::unauthorized("Invalid admin_token")));
        }
        sessions.clear_auth_failures(peer_ip);
    }

    let cookie_val = if let Some(existing) = extract_cookie(headers, &config.admin_cookie_name)
        && sessions.is_valid(&existing)
    {
        existing
    } else {
        sessions.mint()
    };

    let mut res = axum::Json(serde_json::json!({
        "authenticated": true,
        "security_mode": config.security.security_mode
    }))
    .into_response();
    if let Some(hdr) = build_set_cookie_with_options(
        &config.admin_cookie_name,
        &cookie_val,
        &config.cookie_path,
        config.security.security_mode,
        CookieSecurity::from_secure_flag(config.security.cookie_secure),
    ) {
        res.headers_mut().insert(header::SET_COOKIE, hdr);
    }
    Ok(res)
}

/// Validate `Referer` header authority matches `Host` and path satisfies `allow_path`.
///
/// # Errors
///
/// Returns `UNAUTHORIZED` [`WebApiError`] when `Referer` is malformed, lacks a `Host` header, has a
/// mismatched authority, or fails `allow_path`.
pub fn validate_referer_authority_and_path(
    headers: &HeaderMap,
    allow_path: impl FnOnce(&str) -> bool,
    err_msg: impl FnOnce(&str) -> String,
) -> Result<(), WebApiError> {
    let Some(ref_hdr) = headers.get(header::REFERER) else {
        return Ok(());
    };
    let raw_ref = ref_hdr
        .to_str()
        .map_err(|_| WebApiError::unauthorized("Invalid Referer header"))?;
    let Some((ref_auth, ref_path)) = parse_url_authority_and_path(raw_ref) else {
        return Err(WebApiError::unauthorized("Malformed Referer URL"));
    };
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| WebApiError::unauthorized("Missing Host header"))?;
    if !authorities_match(ref_auth, host_hdr) {
        return Err(WebApiError::unauthorized(
            "Referer authority mismatch on management action",
        ));
    }
    if !allow_path(ref_path) {
        return Err(WebApiError::unauthorized(err_msg(ref_path)));
    }
    Ok(())
}

/// Verify caller cookie session (or auto-allow local/LAN peers in `Open` mode when
/// `trust_loopback_without_token` is enabled).
///
/// # Errors
///
/// Returns `FORBIDDEN_ORIGIN` if remote management is disallowed, or `UNAUTHORIZED` if the session
/// cookie is missing, invalid, or expired.
pub fn authorize_cookie_session(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    cfg: &SecurityConfig,
    sessions: &AdminSessionStore,
    cookie_name: &str,
    role_label: &str,
) -> Result<SessionAuthOutcome, WebApiError> {
    check_remote_manage_allowed(cfg, peer_ip)?;

    if cfg.trust_loopback_without_token
        && cfg.security_mode.is_open()
        && is_peer_loopback_or_private(peer_ip)
    {
        return Ok(SessionAuthOutcome::LocalOpenBypass);
    }

    let cookie = extract_cookie(headers, cookie_name).ok_or_else(|| {
        WebApiError::unauthorized(format!("Missing {cookie_name} {role_label} session"))
    })?;
    if !sessions.is_valid(&cookie) {
        return Err(WebApiError::unauthorized(format!(
            "Invalid or expired {cookie_name} {role_label} session"
        )));
    }
    Ok(SessionAuthOutcome::VerifiedCookie)
}

/// Enforce tenant management session + `Referer` check via `resolver.allow_manage_referer`.
///
/// # Errors
///
/// Returns [`WebApiError`] when session cookie authentication or `Referer` validation fails.
pub fn require_manage_session(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    cfg: &SecurityConfig,
    sessions: &AdminSessionStore,
    cookie_name: &str,
    resolver: &dyn TenantResolver,
    caller_key: &str,
) -> Result<(), WebApiError> {
    if authorize_cookie_session(headers, peer_ip, cfg, sessions, cookie_name, "management")?
        == SessionAuthOutcome::LocalOpenBypass
    {
        return Ok(());
    }
    validate_referer_authority_and_path(
        headers,
        |p| resolver.allow_manage_referer(caller_key, p),
        |got| {
            format!("Management action for '{caller_key}' is not authorized from Referer '{got}'")
        },
    )
}

/// Enforce global admin session + `Referer` check via `resolver.allow_admin_referer`.
///
/// # Errors
///
/// Returns [`WebApiError`] when admin cookie authentication or `Referer` validation fails.
pub fn require_admin_session(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    cfg: &SecurityConfig,
    sessions: &AdminSessionStore,
    cookie_name: &str,
    resolver: &dyn TenantResolver,
) -> Result<(), WebApiError> {
    if authorize_cookie_session(headers, peer_ip, cfg, sessions, cookie_name, "admin")?
        == SessionAuthOutcome::LocalOpenBypass
    {
        return Ok(());
    }
    validate_referer_authority_and_path(
        headers,
        |p| resolver.allow_admin_referer(p),
        |got| format!("Admin action requires Referer '/' (got '{got}')"),
    )
}

/// Extract optional caller identity from `caller_header` using `resolver`.
///
/// # Errors
///
/// Returns [`ApiError`] if the caller header is non-UTF-8 or fails tenant resolution.
pub fn optional_caller_identity(
    headers: &HeaderMap,
    caller_header: &str,
    resolver: &dyn TenantResolver,
) -> Result<Option<TenantIdentity>, ApiError> {
    let hdr_key = caller_header.to_ascii_lowercase();
    let Some(hdr) = headers.get(hdr_key.as_str()) else {
        return Ok(None);
    };
    let raw = hdr
        .to_str()
        .map_err(|_| {
            ApiError(WebApiError::invalid_argument(format!(
                "Invalid '{caller_header}' header"
            )))
        })?
        .trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let identity = resolver.resolve_caller(raw)?;
    Ok(Some(identity))
}

/// Require and resolve caller identity from `caller_header` using `resolver`.
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` [`ApiError`] when `caller_header` is absent/empty or resolution fails.
pub fn require_caller_identity(
    headers: &HeaderMap,
    caller_header: &str,
    resolver: &dyn TenantResolver,
) -> Result<TenantIdentity, ApiError> {
    optional_caller_identity(headers, caller_header, resolver)?.ok_or_else(|| {
        ApiError(WebApiError::invalid_argument(format!(
            "Missing required '{caller_header}' header"
        )))
    })
}

/// Attach permissive CORS headers matching `SecurityMode::Open` policy.
pub fn attach_permissive_cors(
    headers: &mut HeaderMap,
    caller_header: &str,
    req_origin: Option<&HeaderValue>,
    kind: CorsRequestKind,
) {
    if let Some(origin) = req_origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
    } else {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"),
    );
    if let Ok(allow_hdrs) = HeaderValue::from_str(&format!(
        "Content-Type, Authorization, {caller_header}, Last-Event-ID"
    )) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, allow_hdrs);
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    if kind == CorsRequestKind::Preflight {
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("3600"),
        );
    }
}

/// Global security middleware enforcing Host, CORS/Origin/`Sec-Fetch-Site`, and `caller_header`
/// presence on writes.
pub async fn api_security_middleware(
    State(config): State<Arc<WebConfig>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mode = config.security.security_mode;
    let req_origin = req.headers().get(header::ORIGIN).cloned();

    if mode.is_open() && *req.method() == Method::OPTIONS {
        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        attach_permissive_cors(
            res.headers_mut(),
            &config.caller_header,
            req_origin.as_ref(),
            CorsRequestKind::Preflight,
        );
        return res;
    }

    if mode.is_strict()
        && let Err(err) = validate_host_header(req.headers(), &config.security)
    {
        return ApiError(err).into_response();
    }

    let finalize = |mut res: Response| -> Response {
        if mode.is_open() {
            attach_permissive_cors(
                res.headers_mut(),
                &config.caller_header,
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
    if is_write {
        if mode.is_strict()
            && let Err(err) = validate_same_origin_write(req.headers())
        {
            return finalize(ApiError(err).into_response());
        }
        let raw_path = req
            .extensions()
            .get::<OriginalUri>()
            .map_or_else(|| req.uri().path(), |u| u.0.path());
        let path = if config.api_mount_prefix.is_empty() {
            raw_path
        } else {
            raw_path
                .strip_prefix(&config.api_mount_prefix)
                .unwrap_or(raw_path)
        };
        let is_exempt = config.exempt_caller_header_prefixes.iter().any(|prefix| {
            path == prefix.as_str() || (prefix.ends_with('/') && path.starts_with(prefix.as_str()))
        });
        if !is_exempt {
            let lookup_name = config.caller_header.to_ascii_lowercase();
            let has_caller = req
                .headers()
                .get(lookup_name.as_str())
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| !s.trim().is_empty());
            if !has_caller {
                return finalize(
                    ApiError(WebApiError::invalid_argument(format!(
                        "Missing required '{}' header",
                        config.caller_header
                    )))
                    .into_response(),
                );
            }
        }
    }

    finalize(next.run(req).await)
}
