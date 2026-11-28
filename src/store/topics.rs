use super::state::{self, WebStateStore};
use crate::config;
use crate::error::WebApiError;
use crate::schema;
use pekv::{CallerId, ScopePattern};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Explicit visibility policy when configuring or publishing a topic.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopicVisibility {
    /// Only the owner and explicitly ACL-approved subscribers may subscribe.
    Private,
    /// Any caller may subscribe without an explicit ACL grant.
    Public,
}

impl TopicVisibility {
    /// Return `true` when visibility is [`TopicVisibility::Public`].
    #[must_use]
    pub fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct TopicMetaValue {
    pub(super) public: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<String>,
    pub(super) updated_at: i64,
}

/// Persisted topic declaration owned by a tenant domain.
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopicMeta {
    /// Topic identifier within the owner tenant's namespace.
    pub name: String,
    /// Whether external tenants may subscribe without explicit ACL approval.
    pub public: bool,
    /// Optional topic description displayed in management UIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at: i64,
}

/// Result of creating or updating a topic's persisted metadata.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicUpdateResult {
    /// Resulting persisted topic metadata.
    pub meta: TopicMeta,
    /// `true` if a previously public topic was demoted to private visibility.
    pub demoted_to_private: bool,
}

impl WebStateStore {
    /// Create or update persisted topic metadata.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid topic name, corrupt stored metadata, or engine failure.
    pub async fn configure_topic(
        &self,
        owner_domain: &str,
        topic_name: &str,
        visibility: TopicVisibility,
        description: Option<String>,
    ) -> Result<TopicUpdateResult, WebApiError> {
        self.upsert_topic(owner_domain, topic_name, Some(visibility), description)
            .await
    }

    /// Ensure topic metadata exists on publish, preserving existing visibility if `visibility` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid topic name, corrupt stored metadata, or engine failure.
    pub async fn ensure_topic_for_publish(
        &self,
        owner_domain: &str,
        topic_name: &str,
        visibility: Option<TopicVisibility>,
        description: Option<String>,
    ) -> Result<TopicUpdateResult, WebApiError> {
        self.upsert_topic(owner_domain, topic_name, visibility, description)
            .await
    }

    async fn upsert_topic(
        &self,
        owner_domain: &str,
        topic_name: &str,
        visibility: Option<TopicVisibility>,
        description: Option<String>,
    ) -> Result<TopicUpdateResult, WebApiError> {
        if !schema::is_valid_topic_name(topic_name) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid topic name '{topic_name}': must match [A-Za-z0-9_.-] (1..=128 bytes)"
            )));
        }
        let now_ms = config::now_unix_ms();
        let this = self.clone_handles();
        let owner = owner_domain.to_string();
        let name = topic_name.to_string();
        let clean_desc = description.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });

        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let scope = state::topic_meta_scope(&owner, &name)?;
            let prev: Option<TopicMetaValue> = this
                .engine
                .storage()
                .get(&scope)
                .map(|kv| serde_json::from_value(kv.value))
                .transpose()
                .map_err(|e| WebApiError::internal(format!("Corrupt topic_meta: {e}")))?;

            let was_public = prev.as_ref().is_some_and(|p| p.public);
            let next_public = visibility.map_or(was_public, TopicVisibility::is_public);
            let next_desc = clean_desc.or_else(|| prev.and_then(|p| p.description));

            let val = TopicMetaValue {
                public: next_public,
                description: next_desc.clone(),
                updated_at: now_ms,
            };
            let json_val = serde_json::to_value(&val).map_err(|e| {
                WebApiError::internal(format!("Failed to serialize topic_meta: {e}"))
            })?;
            this.engine
                .put_persistent(&CallerId::System, scope, json_val)
                .map_err(WebApiError::from)?;

            let meta = TopicMeta {
                name: name.clone(),
                public: next_public,
                description: next_desc,
                updated_at: now_ms,
            };
            state::sync_topic_meta_to_engine(
                &this.engine,
                &this.config.topic_prefix,
                &owner,
                &name,
                meta.public,
            );
            Ok(TopicUpdateResult {
                meta,
                demoted_to_private: was_public && !next_public,
            })
        })
        .await
    }

    /// Delete persisted topic metadata. Returns whether the topic existed.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid topic name or storage engine error.
    pub async fn delete_topic(
        &self,
        owner_domain: &str,
        topic_name: &str,
    ) -> Result<bool, WebApiError> {
        if !schema::is_valid_topic_name(topic_name) {
            return Err(WebApiError::invalid_argument(format!(
                "Invalid topic name '{topic_name}': must match [A-Za-z0-9_.-] (1..=128 bytes)"
            )));
        }
        let this = self.clone_handles();
        let owner = owner_domain.to_string();
        let name = topic_name.to_string();
        self.run_maybe_blocking(move || {
            let _lock = this.meta_write_lock.lock();
            let scope = state::topic_meta_scope(&owner, &name)?;
            let existed = this
                .engine
                .delete(&CallerId::System, &scope)
                .map_err(WebApiError::from)?
                .is_some();
            state::sync_topic_meta_to_engine(
                &this.engine,
                &this.config.topic_prefix,
                &owner,
                &name,
                false,
            );
            Ok(existed)
        })
        .await
    }

    /// Publish a topic payload through `pekv` (`<topic_prefix>:<owner>:<topic>`), advancing
    /// `Revision` and emitting a reactive `Publish` event on [`pekv::WatchHub`].
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] if the topic scope is invalid or `pekv` rejects the publish.
    pub fn publish_topic(
        &self,
        owner_domain: &str,
        topic_name: &str,
        payload: &serde_json::Value,
    ) -> Result<u64, WebApiError> {
        let scope =
            state::topic_scope_with_prefix(&self.config.topic_prefix, owner_domain, topic_name)?;
        let caller = CallerId::client(owner_domain);
        self.engine
            .publish(&caller, scope, payload.clone())
            .map_err(WebApiError::from)
    }

    /// List all persisted topics declared by `owner_domain`.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid scope pattern or corrupt topic metadata JSON.
    pub fn list_topics(&self, owner_domain: &str) -> Result<Vec<TopicMeta>, WebApiError> {
        let enc_owner = pekv::encode_segment(owner_domain);
        let pat = ScopePattern::parse(&format!("sys:persist:topic_meta:{enc_owner}:*"))
            .map_err(WebApiError::from)?;
        let mut list = Vec::new();
        for kv in self.engine.storage().scan(&pat) {
            let Some(topic_name) = kv
                .scope
                .segments()
                .get(4)
                .and_then(|s| pekv::decode_segment(s))
            else {
                continue;
            };
            let val: TopicMetaValue = serde_json::from_value(kv.value)
                .map_err(|e| WebApiError::internal(format!("Corrupt topic_meta JSON: {e}")))?;
            list.push(TopicMeta {
                name: topic_name,
                public: val.public,
                description: val.description,
                updated_at: val.updated_at,
            });
        }
        Ok(list)
    }

    /// List all persisted topics grouped by owner domain.
    ///
    /// # Errors
    ///
    /// Returns [`WebApiError`] on invalid scope pattern or corrupt topic metadata JSON.
    pub fn list_all_topics_grouped(&self) -> Result<HashMap<String, Vec<TopicMeta>>, WebApiError> {
        let pat = ScopePattern::parse("sys:persist:topic_meta:*:*").map_err(WebApiError::from)?;
        let mut grouped: HashMap<String, Vec<TopicMeta>> = HashMap::new();
        for kv in self.engine.storage().scan(&pat) {
            let segs = kv.scope.segments();
            if segs.len() != 5 {
                continue;
            }
            let (Some(owner), Some(topic_name)) = (
                pekv::decode_segment(&segs[3]),
                pekv::decode_segment(&segs[4]),
            ) else {
                continue;
            };
            let val: TopicMetaValue = serde_json::from_value(kv.value)
                .map_err(|e| WebApiError::internal(format!("Corrupt topic_meta JSON: {e}")))?;
            grouped.entry(owner).or_default().push(TopicMeta {
                name: topic_name,
                public: val.public,
                description: val.description,
                updated_at: val.updated_at,
            });
        }
        Ok(grouped)
    }
}
