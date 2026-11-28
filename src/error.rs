//! Unified structured API error types and `pekv` error conversion.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use pekv::PekvError;
use std::fmt;

/// Unified HTTP/storage/ACL/schema error returned across `pekv-web`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct WebApiError {
    /// Numeric HTTP status code corresponding to the error category (e.g., `400`, `403`, `404`).
    pub status: u16,
    /// Stable machine-readable error code (e.g., `"ACL_DENIED"`, `"KEY_NOT_FOUND"`).
    pub code: &'static str,
    /// Human-readable diagnostic error message.
    pub message: String,
    /// Optional structured error details payload.
    pub details: Option<serde_json::Value>,
}

impl WebApiError {
    /// Convert a [`PekvError`] into a structured [`WebApiError`].
    #[must_use]
    pub fn from_pekv_error(err: PekvError) -> Self {
        let msg = err.to_string();
        match err {
            PekvError::InvalidScope { reason, .. } | PekvError::InvalidPattern { reason, .. } => {
                Self::invalid_argument(reason)
            }
            PekvError::AccessDenied {
                caller,
                action,
                scope,
            } => Self::acl_denied(format!("Caller '{caller}' denied '{action}' on '{scope}'")),
            PekvError::CasConflict {
                scope,
                expected,
                actual,
            } => Self::cas_conflict(msg).with_details(serde_json::json!({
                "scope": scope,
                "expected": expected,
                "actual": actual,
            })),
            PekvError::LeaseConflict { scope, reason } => {
                Self::lease_conflict(reason).with_details(serde_json::json!({ "scope": scope }))
            }
            PekvError::LimitExceeded {
                resource,
                limit,
                actual,
            } => Self::quota_exceeded(msg).with_details(serde_json::json!({
                "resource": resource,
                "limit": limit,
                "actual": actual,
            })),
            PekvError::LeaseNotFound { lease_id } => {
                Self::lease_not_found(msg).with_details(serde_json::json!({ "lease_id": lease_id }))
            }
            PekvError::RevisionCompacted {
                requested,
                earliest_available,
            } => Self::revision_compacted(msg).with_details(serde_json::json!({
                "requested": requested,
                "earliest_available": earliest_available,
            })),
            other => Self::internal(other.to_string()),
        }
    }

    /// Construct a [`WebApiError`] with an explicit numeric status, error code, and message.
    #[must_use]
    pub fn new(status: impl Into<u16>, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Attach a structured JSON `details` object to this error.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Build a `400 INVALID_ARGUMENT` error.
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(400u16, "INVALID_ARGUMENT", message)
    }

    /// Build a `400 INVALID_DATA_TYPE` error.
    #[must_use]
    pub fn invalid_data_type(message: impl Into<String>) -> Self {
        Self::new(400u16, "INVALID_DATA_TYPE", message)
    }

    /// Build a `400 TYPE_MISMATCH` error.
    #[must_use]
    pub fn type_mismatch(message: impl Into<String>) -> Self {
        Self::new(400u16, "TYPE_MISMATCH", message)
    }

    /// Build a `400 INVALID_ENUM_VALUE` error.
    #[must_use]
    pub fn invalid_enum_value(message: impl Into<String>) -> Self {
        Self::new(400u16, "INVALID_ENUM_VALUE", message)
    }

    /// Build a `400 OUT_OF_RANGE` error.
    #[must_use]
    pub fn out_of_range(message: impl Into<String>) -> Self {
        Self::new(400u16, "OUT_OF_RANGE", message)
    }

    /// Build a `400 STRUCT_FIELD_INVALID` error.
    #[must_use]
    pub fn struct_field_invalid(message: impl Into<String>) -> Self {
        Self::new(400u16, "STRUCT_FIELD_INVALID", message)
    }

    /// Build a `401 UNAUTHORIZED` error.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401u16, "UNAUTHORIZED", message)
    }

    /// Build a `403 ACL_DENIED` error.
    #[must_use]
    pub fn acl_denied(message: impl Into<String>) -> Self {
        Self::new(403u16, "ACL_DENIED", message)
    }

    /// Build a `403 SCHEMA_LOCKED` error.
    #[must_use]
    pub fn schema_locked(message: impl Into<String>) -> Self {
        Self::new(403u16, "SCHEMA_LOCKED", message)
    }

    /// Build a `403 FORBIDDEN_ORIGIN` error.
    #[must_use]
    pub fn forbidden_origin(message: impl Into<String>) -> Self {
        Self::new(403u16, "FORBIDDEN_ORIGIN", message)
    }

    /// Build a `404 TENANT_NOT_FOUND` error.
    #[must_use]
    pub fn tenant_not_found(message: impl Into<String>) -> Self {
        Self::new(404u16, "TENANT_NOT_FOUND", message)
    }

    /// Build a `404 KEY_NOT_FOUND` error.
    #[must_use]
    pub fn key_not_found(message: impl Into<String>) -> Self {
        Self::new(404u16, "KEY_NOT_FOUND", message)
    }

    /// Build a `404 CLIENT_NOT_FOUND` error.
    #[must_use]
    pub fn client_not_found(message: impl Into<String>) -> Self {
        Self::new(404u16, "CLIENT_NOT_FOUND", message)
    }

    /// Build a `404 LEASE_NOT_FOUND` error.
    #[must_use]
    pub fn lease_not_found(message: impl Into<String>) -> Self {
        Self::new(404u16, "LEASE_NOT_FOUND", message)
    }

    /// Build a `409 CAS_CONFLICT` error.
    #[must_use]
    pub fn cas_conflict(message: impl Into<String>) -> Self {
        Self::new(409u16, "CAS_CONFLICT", message)
    }

    /// Build a `409 LEASE_CONFLICT` error.
    #[must_use]
    pub fn lease_conflict(message: impl Into<String>) -> Self {
        Self::new(409u16, "LEASE_CONFLICT", message)
    }

    /// Build a `410 REVISION_COMPACTED` error.
    #[must_use]
    pub fn revision_compacted(message: impl Into<String>) -> Self {
        Self::new(410u16, "REVISION_COMPACTED", message)
    }

    /// Build a `413 QUOTA_EXCEEDED` error.
    #[must_use]
    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::new(413u16, "QUOTA_EXCEEDED", message)
    }

    /// Build a `429 TOO_MANY_REQUESTS` error.
    #[must_use]
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(429u16, "TOO_MANY_REQUESTS", message)
    }

    /// Build a `500 INTERNAL_ERROR` error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500u16, "INTERNAL_ERROR", message)
    }

    /// Serialize into the canonical JSON error envelope `{ "error": { "code", "message", "details"? } }`.
    #[must_use]
    pub fn to_json_envelope(&self) -> serde_json::Value {
        let mut inner = serde_json::Map::new();
        inner.insert(
            "code".to_string(),
            serde_json::Value::String(self.code.to_string()),
        );
        inner.insert(
            "message".to_string(),
            serde_json::Value::String(self.message.clone()),
        );
        if let Some(ref details) = self.details {
            inner.insert("details".to_string(), details.clone());
        }
        serde_json::json!({ "error": serde_json::Value::Object(inner) })
    }
}

impl fmt::Display for WebApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for WebApiError {}

/// Axum wrapper converting [`WebApiError`] into the canonical JSON error envelope response.
#[derive(Debug)]
pub struct ApiError(pub WebApiError);

impl From<WebApiError> for ApiError {
    fn from(err: WebApiError) -> Self {
        Self(err)
    }
}

impl From<PekvError> for WebApiError {
    fn from(err: PekvError) -> Self {
        Self::from_pekv_error(err)
    }
}

impl From<PekvError> for ApiError {
    fn from(err: PekvError) -> Self {
        Self(WebApiError::from_pekv_error(err))
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0.to_json_envelope())).into_response()
    }
}

/// Convert a [`PekvError`] into a structured [`WebApiError`] with appropriate HTTP status code.
#[must_use]
pub fn map_pekv_error(err: PekvError) -> WebApiError {
    WebApiError::from_pekv_error(err)
}
