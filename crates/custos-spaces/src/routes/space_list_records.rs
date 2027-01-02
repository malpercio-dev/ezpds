// pattern: Imperative Shell

//! com.atproto.space.listRecords — page an account's records in one permissioned space repo.

use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use custos_core::CoreState;
use serde::Deserialize;

use common::{ApiError, ErrorCode};
use custos_core::lexicon::LexiconParams;
use custos_core::space_uri::SpaceRef;

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 1000;

#[derive(Deserialize)]
pub struct SpaceListRecordsParams {
    space: String,
    repo: String,
    collection: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
    #[serde(default)]
    reverse: bool,
    /// Values are inlined by default; this asks for a metadata-only listing, which is what the
    /// healing path wants — it diffs cids against its own copy and fetches only what changed.
    #[serde(default, rename = "excludeValues")]
    exclude_values: bool,
}

/// GET /xrpc/com.atproto.space.listRecords
///
/// A repo the account has never written to lists as empty (`views::load_repo` has the reason).
pub async fn space_list_records(
    State(state): State<CoreState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    LexiconParams(params): LexiconParams<SpaceListRecordsParams>,
) -> Result<impl IntoResponse, ApiError> {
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

    // The lexicon already rejects a `limit` outside [1, 1000], so this only applies the default.
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let cursor = params
        .cursor
        .as_deref()
        .map(|cursor| parse_cursor(cursor, &space, &params.repo))
        .transpose()?;

    let rows = crate::db::space_repos::list_repo_records(
        &state.db,
        &space.uri,
        &params.repo,
        params.collection.as_deref(),
        cursor.as_ref().map(|(c, r)| (c.as_str(), r.as_str())),
        params.reverse,
        params.exclude_values,
        limit,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, space = %space.uri, "failed to list space records");
        ApiError::new(ErrorCode::InternalError, "failed to list space records")
    })?;

    // A short page is the last one, so it carries no cursor — the same rule the reference uses,
    // and what lets a syncer stop without a extra empty round trip.
    let next = (rows.len() as i64 == limit)
        .then(|| {
            rows.last()
                .map(|row| space.record_uri(&params.repo, &row.collection, &row.rkey))
        })
        .flatten();

    let records: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            let mut entry = serde_json::json!({
                "collection": row.collection,
                "rkey": row.rkey,
                "cid": row.cid,
            });
            if let Some(value) = row.value {
                entry["value"] = crate::views::decode_value(&value)?;
            }
            Ok(entry)
        })
        .collect::<Result<_, ApiError>>()?;

    let mut body = serde_json::json!({ "records": records });
    if let Some(cursor) = next {
        body["cursor"] = serde_json::Value::String(cursor);
    }
    Ok((StatusCode::OK, axum::Json(body)))
}

/// A cursor is the last row's record URI, as on the reference PDS. Clients build their own to
/// start a listing partway into a collection, so the rkey half is a bound and need not be a valid
/// record key. The bare `collection/rkey` this route used to issue is still accepted.
///
/// The collection check is what refuses a URI from another space or repo: its prefix is not
/// stripped, and `at:space` is not an NSID.
fn parse_cursor(cursor: &str, space: &SpaceRef, repo: &str) -> Result<(String, String), ApiError> {
    let path = cursor
        .strip_prefix(&format!("{}/{repo}/", space.uri))
        .unwrap_or(cursor);
    path.split_once('/')
        .filter(|(collection, _)| repo_engine::validate_collection(collection).is_ok())
        .map(|(collection, rkey)| (collection.to_string(), rkey.to_string()))
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidCursor, "Malformed cursor"))
}
