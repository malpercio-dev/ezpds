// pattern: Functional Core
//
// Shared `com.atproto.admin.defs` wire types for the admin subject-status endpoints
// (`get_subject_status.rs`, `update_subject_status.rs`). Not a route handler itself — mirrors
// `oauth_templates.rs`'s precedent for non-handler support code living under `routes/` and
// imported by the handlers that use it, so the two handlers can't drift out of sync on these
// shapes without one importing from the other.

use common::Did;
use serde::{Deserialize, Serialize};

/// The subjects ezpds can take down, tagged by `$type`: an account, or one of its blobs.
/// Record-level takedown (`com.atproto.repo.strongRef`) is not modelled.
///
/// Unknown fields are rejected rather than ignored: they mean the caller sent something other
/// than the subject its `$type` names.
#[derive(Serialize, Deserialize)]
#[serde(tag = "$type", deny_unknown_fields)]
pub(super) enum AdminSubject {
    #[serde(rename = "com.atproto.admin.defs#repoRef")]
    Repo { did: Did },
    #[serde(rename = "com.atproto.admin.defs#repoBlobRef")]
    Blob {
        did: Did,
        cid: String,
        /// The record the blob was reported in. Echoed back, never stored.
        #[serde(rename = "recordUri", default, skip_serializing_if = "Option::is_none")]
        record_uri: Option<String>,
    },
}

/// `com.atproto.admin.defs#statusAttr`.
#[derive(Serialize)]
pub(super) struct StatusAttrView {
    pub(super) applied: bool,
}
