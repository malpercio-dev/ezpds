// pattern: Imperative Shell

//! com.atproto.repo.listRecords - List records in a collection with pagination.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::app::AppState;
use common::{ApiError, ErrorCode};
use custos_core::lexicon::LexiconParams;
use custos_db::blocks::SqliteBlockStore;
use repo_engine::Repository;

const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 100;

#[derive(Deserialize)]
pub struct ListRecordsParams {
    repo: String,
    collection: String,
    limit: Option<usize>,
    cursor: Option<String>,
    #[serde(default)]
    reverse: bool,
}

/// GET /xrpc/com.atproto.repo.listRecords?repo=<did>&collection=<nsid>&limit=50&cursor=<rkey>&reverse=false
///
/// List the records in a collection, highest rkey first (newest first for TID keys), with
/// cursor-based pagination. `reverse=true` lists lowest first.
/// No authentication required (public data).
pub async fn list_records(
    State(state): State<AppState>,
    LexiconParams(params): LexiconParams<ListRecordsParams>,
) -> Result<impl IntoResponse, ApiError> {
    let did = &params.repo;
    let collection = &params.collection;

    // The lexicon's `repo` format is `at-identifier` (DID or handle), but this route resolves
    // only DIDs directly — a stricter, deliberate restriction the lexicon layer doesn't cover, so
    // it stays a handler-level check rather than being subsumed by `LexiconParams`.
    if !custos_core::identity::did::is_valid_did(did) {
        return Err(ApiError::new(ErrorCode::InvalidClaim, "invalid DID format"));
    }

    // `collection`'s lexicon format is `nsid`, already enforced by `LexiconParams` above.

    // Clamp the page size to the documented bounds (default 50, max 100, min 1) — the lexicon
    // already rejects a `limit` outside [1, 100], so this only applies the default.
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);

    // Look up the repo root CID.
    let root_cid_str = custos_db::accounts::get_repo_root_cid(&state.db, did)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, did = %did, "failed to query repo root CID");
            ApiError::new(ErrorCode::InternalError, "failed to list records")
        })?;

    let root_cid_str =
        root_cid_str.ok_or_else(|| ApiError::new(ErrorCode::NotFound, "account not found"))?;

    let root_cid = repo_engine::Cid::try_from(root_cid_str.as_str()).map_err(|e| {
        tracing::error!(error = %e, did = %did, "invalid repo root CID in database");
        ApiError::new(ErrorCode::InternalError, "failed to list records")
    })?;

    // Open the repo.
    let block_store = SqliteBlockStore::new(state.db.clone(), did.to_string());
    let mut repo = Repository::open(block_store, root_cid).await.map_err(|e| {
        tracing::error!(error = %e, did = %did, "failed to open repo");
        ApiError::new(ErrorCode::InternalError, "failed to list records")
    })?;

    let page = repo_engine::list_records_json(
        &mut repo,
        collection,
        limit,
        params.cursor.as_deref(),
        // The engine's flag is relative to MST order (ascending). The lexicon leaves the default
        // order open; the reference PDS's is descending, and clients seek with cursors built for it.
        !params.reverse,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, did = %did, collection = %collection, "failed to list records");
        ApiError::new(ErrorCode::InternalError, "failed to list records")
    })?;

    let records: Vec<serde_json::Value> = page
        .records
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "uri": format!("at://{did}/{collection}/{}", r.rkey),
                "cid": r.cid.to_string(),
                "value": r.value,
            })
        })
        .collect();

    let mut body = serde_json::json!({ "records": records });
    if let Some(cursor) = page.cursor {
        body["cursor"] = serde_json::Value::String(cursor);
    }

    Ok((StatusCode::OK, axum::Json(body)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{self, Request};
    use tower::ServiceExt;

    use crate::routes::test_utils::{access_jwt, setup_account_with_repo};

    /// Put a record via the putRecord handler (keeps the test honest: real write path).
    async fn put(app: &axum::Router, token: &str, did: &str, rkey: &str, value: serde_json::Value) {
        let request = crate::routes::test_utils::put_record_request(
            did,
            "app.bsky.feed.post",
            rkey,
            serde_json::json!({ "record": value }),
            Some(token),
        );
        let resp = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "putRecord {rkey} should succeed"
        );
    }

    async fn list(app: &axum::Router, query: &str) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(http::Method::GET)
            .uri(format!("/xrpc/com.atproto.repo.listRecords?{query}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(request).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, json)
    }

    fn rkeys(page: &serde_json::Value) -> Vec<&str> {
        page["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["uri"].as_str().unwrap().rsplit('/').next().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn empty_collection_returns_empty_array() {
        let (state, did) = setup_account_with_repo().await;
        let app = crate::app::app(state);

        let (status, json) = list(&app, &format!("repo={did}&collection=app.bsky.feed.post")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["records"].as_array().unwrap().len(), 0);
        assert!(json.get("cursor").is_none());
    }

    #[tokio::test]
    async fn lists_records_in_collection_with_uri_and_cid() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        put(
            &app,
            &token,
            &did,
            "aaa",
            serde_json::json!({ "text": "first" }),
        )
        .await;
        put(
            &app,
            &token,
            &did,
            "bbb",
            serde_json::json!({ "text": "second" }),
        )
        .await;

        let (status, json) = list(&app, &format!("repo={did}&collection=app.bsky.feed.post")).await;
        assert_eq!(status, StatusCode::OK);

        let records = json["records"].as_array().unwrap();
        assert_eq!(records.len(), 2);
        // The default order is descending by rkey.
        assert_eq!(
            records[0]["uri"],
            format!("at://{did}/app.bsky.feed.post/bbb")
        );
        assert_eq!(records[0]["value"]["text"], "second");
        assert_eq!(
            records[1]["uri"],
            format!("at://{did}/app.bsky.feed.post/aaa")
        );
        assert!(records[0]["cid"].as_str().unwrap().starts_with("bafy"));
    }

    #[tokio::test]
    async fn only_returns_records_in_requested_collection() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        put(
            &app,
            &token,
            &did,
            "post1",
            serde_json::json!({ "text": "a post" }),
        )
        .await;
        // A record in a different collection must not leak into the listing.
        let like_request = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.like",
            "like1",
            serde_json::json!({ "record": { "subject": "x" } }),
            Some(&token),
        );
        assert_eq!(
            app.clone().oneshot(like_request).await.unwrap().status(),
            StatusCode::OK
        );

        let (_, json) = list(&app, &format!("repo={did}&collection=app.bsky.feed.post")).await;
        let records = json["records"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0]["uri"],
            format!("at://{did}/app.bsky.feed.post/post1")
        );
    }

    #[tokio::test]
    async fn cursor_pages_through_in_either_order() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        for rkey in ["k1", "k2", "k3"] {
            put(
                &app,
                &token,
                &did,
                rkey,
                serde_json::json!({ "text": rkey }),
            )
            .await;
        }

        for (reverse, first, second) in [(false, ["k3", "k2"], "k1"), (true, ["k1", "k2"], "k3")] {
            let query =
                format!("repo={did}&collection=app.bsky.feed.post&limit=2&reverse={reverse}");

            let (_, page1) = list(&app, &query).await;
            assert_eq!(rkeys(&page1), first);
            let cursor = page1["cursor"].as_str().expect("cursor for next page");
            assert_eq!(cursor, first[1]);

            let (_, page2) = list(&app, &format!("{query}&cursor={cursor}")).await;
            assert_eq!(rkeys(&page2), [second]);
            assert!(page2.get("cursor").is_none(), "listing is exhausted");
        }
    }

    /// A client that keeps several records under one rkey prefix seeks to them with a cursor just
    /// above the prefix and reads down. knotless lists a repository's refs and packs this way.
    #[tokio::test]
    async fn cursor_above_a_prefix_seeks_to_its_records() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        for rkey in ["repo1.a", "repo1.b", "repo2.a"] {
            put(
                &app,
                &token,
                &did,
                rkey,
                serde_json::json!({ "text": rkey }),
            )
            .await;
        }

        let (_, json) = list(
            &app,
            &format!("repo={did}&collection=app.bsky.feed.post&cursor=repo1.~"),
        )
        .await;
        assert_eq!(rkeys(&json), ["repo1.b", "repo1.a"]);
    }

    #[tokio::test]
    async fn invalid_collection_returns_400() {
        let (state, did) = setup_account_with_repo().await;
        let app = crate::app::app(state);

        // "app.bsky" is only two segments — not a valid NSID. Must be rejected, not
        // silently matched as an empty collection.
        let (status, _) = list(&app, &format!("repo={did}&collection=app.bsky")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
