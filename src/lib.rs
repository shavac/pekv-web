//! Axum HTTP/SSE multi-tenant state, typed KV, ACL workflow, topic pub/sub,
//! optional raw `pekv` gateway, and browser JavaScript SDK layer for [`pekv`].
//!
//! # Features
//! - `js-sdk` (enabled by default): embeds [`PEKV_WEB_JS`] for serving to browsers.
//! - `raw-api` (enabled by default): enables [`mod@raw_router`] exposing raw [`pekv::PekvEngine`] HTTP/SSE endpoints.

#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    missing_debug_implementations,
    clippy::pedantic,
    clippy::wildcard_imports,
    clippy::unwrap_used,
    clippy::panic
)]
#![allow(
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use
)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

/// Optional multi-tenant sandboxed media asset store with magic-byte validation,
/// quotas, and HTTP `Range` (`206 Partial Content`) file streaming.
#[cfg(feature = "assets")]
#[cfg_attr(docsrs, doc(cfg(feature = "assets")))]
pub mod assets;
/// Runtime security, storage layout, header, and HTTP limits configuration.
pub mod config;
/// Structured API errors and `pekv` error translation.
pub mod error;
/// Real-time multiplexed SSE hub and ACL-filtered event dispatcher.
pub mod hub;
/// Optional raw `pekv` HTTP/SSE router (CAS, batch, leases, pagination scan, and revision watch).
#[cfg(feature = "raw-api")]
#[cfg_attr(docsrs, doc(cfg(feature = "raw-api")))]
pub mod raw_router;
/// Tenant identity resolution and default configuration hooks.
pub mod resolver;
/// Composable Axum HTTP/SSE platform router (`/data/*`, `/topics/*`, `/acl*`, `/events*`, `/admin/*`).
pub mod router;
/// Schema validation, typed value inference, and size limits.
pub mod schema;
/// Embedded zero-dependency JavaScript SDK bundle (`pekv-web.js`).
#[cfg(feature = "js-sdk")]
#[cfg_attr(docsrs, doc(cfg(feature = "js-sdk")))]
pub mod sdk;
/// Host, CORS, same-origin, admin cookie/session, and rate-limit security primitives.
pub mod security;
/// Pure-`pekv` multi-tenant KV, ACL workflow, and topic metadata persistence store.
pub mod store;

#[cfg(feature = "assets")]
#[cfg_attr(docsrs, doc(cfg(feature = "assets")))]
pub use assets::{
    ASSET_MAX_DIMENSION, AssetDeleteResponse, AssetFormat, AssetItemDto, AssetListResponse,
    AssetMeta, AssetQuotaConfig, AssetQuotaDto, AssetStore, AssetUploadResponse, ImageFormat,
    ImageMeta, inspect_asset_bytes, inspect_image_bytes, is_valid_uploaded_asset_id,
    is_valid_uploaded_filename, mime_for_uploaded_filename, serve_path_with_range,
};
pub use config::{SecurityConfig, WebConfig, WebStoreConfig};
pub use error::{ApiError, WebApiError, map_pekv_error};
pub use hub::{
    AcceptedTopic, AcceptedWatch, DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_CHANNEL_CAPACITY,
    RegisteredClient, RejectedSub, SseOutbound, SubscriptionSyncResult, TopicSubInput,
    WatchSubInput, WebEventHub, evaluate_subscriptions, evaluate_subscriptions_with_hub,
};
#[cfg(feature = "raw-api")]
#[cfg_attr(docsrs, doc(cfg(feature = "raw-api")))]
pub use raw_router::{RawRouterState, raw_router, raw_routes};
pub use resolver::{SimpleTenantResolver, TenantIdentity, TenantResolver};
pub use router::{
    AdminGuard, AuthManageBody, ManageSession, WebRouterState, platform_router, platform_routes,
};
pub use schema::{
    AclResourceKind, DataMeta, DataType, EnumOption, FieldSchema, ItemSchema, ParsedAclResource,
    TypedEntry, WriteEntryInput, infer_data_type, is_valid_key, is_valid_namespace,
    is_valid_ns_or_topic, is_valid_topic_name, parse_acl_resource, parse_default_entry,
    parse_defaults_map, serialize_and_check_entry_size, serialize_and_check_entry_size_with_limit,
    validate_schema_definition, validate_value_against,
};
#[cfg(feature = "js-sdk")]
#[cfg_attr(docsrs, doc(cfg(feature = "js-sdk")))]
pub use sdk::{PEKV_WEB_DTS, PEKV_WEB_JS};
pub use security::{
    AdminSessionStore, CookieSecurity, CorsRequestKind, OptionalPeerIp, SessionAuthOutcome,
    api_security_middleware, authorize_and_maybe_mint_manage_cookie, build_set_cookie_for_mode,
    build_set_cookie_with_options, check_remote_manage_allowed, handle_auth_manage_parts,
    is_auto_unlocked_peer, require_admin_session, require_manage_session, validate_host_header,
};
pub use store::{
    AclCheckQuery, AclCheckResult, AclLevel, AclListing, AclRecord, AclStatus,
    ClearNamespaceResult, ConfigEntryView, ConfigWithAcl, DataMutationResult,
    DefaultConfigPresence, DeleteEntryResult, EntriesWithAcl, EntryWithAcl, ListEntriesFilter,
    MsetEntriesResult, MutationOp, NamespaceRef, PutEntryResult, QuotaStats, StoreKind,
    SubscriptionAclEvaluation, TopicMeta, TopicUpdateResult, TopicVisibility, WebStateStore,
    kv_scope_with_prefix, namespace_pattern_with_prefix, topic_scope_with_prefix,
};
