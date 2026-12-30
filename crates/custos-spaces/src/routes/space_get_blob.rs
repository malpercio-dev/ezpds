// pattern: Imperative Shell

//! com.atproto.space.getBlob — space-authed blob serving.
//!
//! Blobs upload once via `com.atproto.repo.uploadBlob` and are associated on reference, so
//! this route serves the same stored bytes as the public `sync.getBlob` — but only to a caller
//! the space read seam admits, and only for a blob some record in this `(space, repo)` still
//! references. An unreferenced-but-stored blob, an unknown CID, a CID owned by another
//! account, a blob the operator took down, and any CID in a repo never written to all read as the same `BlobNotFound`:
//! whether an unreferenced blob exists is not a fact a space reader is entitled to learn (the
//! reference's `isBlobInSpace` posture).

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use custos_core::CoreState;
use serde::Deserialize;

use common::{ApiError, ErrorCode};
use custos_core::lexicon::LexiconParams;

#[derive(Deserialize)]
pub struct SpaceGetBlobParams {
    space: String,
    repo: String,
    cid: String,
}

/// GET /xrpc/com.atproto.space.getBlob
pub async fn space_get_blob(
    State(state): State<CoreState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    LexiconParams(params): LexiconParams<SpaceGetBlobParams>,
) -> Result<Response, ApiError> {
    let space = crate::views::parse_space(&params.space)?;
    crate::auth::space::authenticate_space_read(
        &state,
        &headers,
        &method,
        &uri,
        &space,
        &params.repo,
    )
    .await?;

    // Referenced-in-this-space gate, before any lookup that could leak existence.
    let referenced = crate::views::space_blob_cids(&state, &space.uri, &params.repo, None).await?;
    if !referenced.contains(&params.cid) {
        return Err(blob_not_found());
    }

    let blob = custos_db::blobs::get_servable_blob(&state.db, &params.repo, &params.cid)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, cid = %params.cid, "failed to query blob metadata");
            ApiError::new(ErrorCode::InternalError, "failed to query blob metadata")
        })?
        .ok_or_else(blob_not_found)?;

    let content = custos_core::blob_store::read_blob(&state.config.data_dir, &blob.storage_path)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, cid = %params.cid, path = %blob.storage_path, "failed to read blob from filesystem");
            ApiError::new(ErrorCode::InternalError, "failed to read blob")
        })?;

    // Same integrity gate as the public route: content-addressed bytes are re-hashed before
    // serving, and corrupt bytes read as absent rather than ever going out.
    let computed = custos_core::blob_store::compute_cid(&content);
    if computed != blob.cid {
        tracing::error!(
            cid = %blob.cid,
            computed = %computed,
            path = %blob.storage_path,
            "blob file failed integrity check on serve; refusing to serve corrupt bytes"
        );
        state.metrics.blob_scrub_flagged.add(1, &[]);
        return Err(blob_not_found());
    }

    let content_type = if blob.mime_type.is_empty() {
        "application/octet-stream".to_string()
    } else {
        blob.mime_type
    };

    // Unlike the public route's immutable-public caching, this response required a space
    // credential or OAuth grant — `private` keeps shared caches out of the access perimeter.
    // The CSP/nosniff/attachment trio is the reference's stored-XSS hardening for
    // client-declared MIME types.
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "private".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", blob.cid),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox".to_string(),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        Body::from(content),
    )
        .into_response())
}

fn blob_not_found() -> ApiError {
    ApiError::new(ErrorCode::BlobNotFound, "blob not found")
}
