//! Pure-`pekv` multi-tenant KV, ACL workflow, and topic metadata persistence store.

mod acl;
mod kv;
mod state;
mod topics;

pub use acl::{
    AclCheckQuery, AclCheckResult, AclLevel, AclListing, AclRecord, AclStatus,
    SubscriptionAclEvaluation,
};
pub use kv::{
    ClearNamespaceResult, ConfigEntryView, ConfigWithAcl, DataMutationResult,
    DefaultConfigPresence, DeleteEntryResult, EntriesWithAcl, EntryWithAcl, ListEntriesFilter,
    MsetEntriesResult, MutationOp, NamespaceRef, PutEntryResult, QuotaStats, StoreKind,
};
pub use state::{
    WebStateStore, kv_scope_with_prefix, namespace_pattern_with_prefix, topic_scope_with_prefix,
};
pub use topics::{TopicMeta, TopicUpdateResult, TopicVisibility};
