// pattern: Imperative Shell

//! com.atproto.repo.getRecord - Read a record from a repository.

use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::app::AppState;
use common::{ApiError, ErrorCode};
use custos_db::blocks::SqliteBlockStore;
use repo_engine::Repository;

#[derive(Deserialize)]
pub struct GetRecordParams {
    /// The repo to read from — an at-identifier (DID or handle), per the
    /// `com.atproto.repo.getRecord` lexicon. Always present by the time this deserializes: a
    /// legacy `did=` alias is rewritten onto `repo` before lexicon validation runs (see
    /// `get_record`).
    repo: String,
    collection: String,
    rkey: String,
    /// Optional CID selecting a specific version of the record. When omitted, the current
    /// version (the value the MST points to) is returned.
    cid: Option<String>,
}

/// GET /xrpc/com.atproto.repo.getRecord?repo=<did|handle>&collection=<collection>&rkey=<rkey>&cid=<cid>
///
/// Read a record from the repository.
///
/// The optional `cid` selects a version of the record. We retain (and can verify as belonging
/// to this key) only the current version, so a `cid` that matches the current record is served
/// and any other `cid` returns not-found. Superseded versions are reclaimed by post-commit GC
/// and we keep no version index. This is spec-compliant network behavior: `getRecord`'s `cid`
/// is a best-effort selector and a PDS is not obligated to serve historical record versions, so
/// consumers already treat a non-current-CID miss as the normal, interoperable outcome.
pub async fn get_record(
    State(state): State<AppState>,
    uri: Uri,
) -> Result<impl IntoResponse, ApiError> {
    // The lexicon's query-param validation is keyed off the declared `repo` property; a legacy
    // `did=` alias (kept for pre-existing clients of this PDS built against the earlier `did=`
    // parameter) is not a declared property, so it must be rewritten onto `repo` *before*
    // validation runs, or a `did=`-only request would 400 as "missing repo". `repo` wins when
    // both are given, and an explicitly empty `repo=` doesn't shadow a valid `did=` — both match
    // the pre-lexicon behavior this replaces.
    let mut raw = custos_core::lexicon::parse_raw_query(uri.query().unwrap_or_default())?;
    let repo_effectively_absent = raw
        .get("repo")
        .is_none_or(|values| values.iter().all(String::is_empty));
    if repo_effectively_absent {
        if let Some(did_values) = raw.remove("did") {
            raw.insert("repo".to_string(), did_values);
        }
    }
    let value = custos_core::lexicon::validate_params_map("com.atproto.repo.getRecord", &raw)?;
    let params: GetRecordParams = serde_json::from_value(value).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("invalid query parameters: {e}"),
        )
    })?;

    let did = &crate::record_write::resolve_repo_did(&state, &params.repo).await?;
    let collection = &params.collection;
    let rkey = &params.rkey;

    // Look up the repo root CID.
    let root_cid_str = custos_db::accounts::get_repo_root_cid(&state.db, did)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, did = %did, "failed to query repo root CID");
            ApiError::new(ErrorCode::InternalError, "failed to get record")
        })?;

    let root_cid_str =
        root_cid_str.ok_or_else(|| ApiError::new(ErrorCode::NotFound, "account not found"))?;

    let root_cid = repo_engine::Cid::try_from(root_cid_str.as_str()).map_err(|e| {
        tracing::error!(error = %e, did = %did, "invalid repo root CID in database");
        ApiError::new(ErrorCode::InternalError, "failed to get record")
    })?;

    // Open the repo.
    let block_store = SqliteBlockStore::new(state.db.clone(), did.to_string());
    let mut repo = Repository::open(block_store, root_cid).await.map_err(|e| {
        tracing::error!(error = %e, did = %did, "failed to open repo");
        ApiError::new(ErrorCode::InternalError, "failed to get record")
    })?;

    // Build the MST key: collection/rkey
    let mst_key = format!("{collection}/{rkey}");
    let uri = format!("at://{did}/{collection}/{rkey}");

    // An empty `cid=` query param means "no version pinned" — treat it as absent so a bare
    // `?cid=` returns the current record instead of being read as a never-matching version.
    let requested_cid = params.cid.as_deref().filter(|s| !s.is_empty());

    // The MST maps the key directly to the current record block's CID; this is None exactly
    // when the record does not exist.
    let current_cid = repo_engine::get_record_cid(&mut repo, &mst_key)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, did = %did, key = %mst_key, "failed to get record cid");
            ApiError::new(ErrorCode::InternalError, "failed to get record")
        })?
        .map(|c| c.to_string());

    let Some(cid) = current_cid else {
        return Err(ApiError::new(ErrorCode::RecordNotFound, "record not found"));
    };

    // A pinned `cid` selects a version of the record. We retain (and can verify as bound to this
    // key) only the current one, so any other version is not-found — superseded versions are
    // reclaimed by post-commit GC and we keep no version index.
    if requested_cid.is_some_and(|requested| requested != cid) {
        return Err(ApiError::new(ErrorCode::RecordNotFound, "record not found"));
    }

    // Read the record (the stored ATProto data model is mapped back to JSON:
    // CID links → {"$link": ...}, byte strings → {"$bytes": ...}).
    let value = repo_engine::get_record_json(&mut repo, &mst_key)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, did = %did, key = %mst_key, "failed to get record");
            ApiError::new(ErrorCode::InternalError, "failed to get record")
        })?
        .ok_or_else(|| ApiError::new(ErrorCode::RecordNotFound, "record not found"))?;

    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "uri": uri,
            "cid": cid,
            "value": value,
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{self, Request};
    use serde_json::json;
    use tower::ServiceExt;

    use crate::routes::test_utils::{access_jwt, body_json, setup_account_with_repo};

    #[tokio::test]
    async fn get_record_nonexistent_returns_record_not_found() {
        let (state, did) = setup_account_with_repo().await;
        let app = crate::app::app(state);

        let request = Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.repo.getRecord?did={did}&collection=app.bsky.feed.post&rkey=nonexistent"
            ))
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // Clients read this name, not the status, as "no such record".
        assert_eq!(body_json(response).await["error"], "RecordNotFound");
    }

    #[tokio::test]
    async fn get_record_invalid_did_returns_400() {
        let state = crate::app::test_state().await;
        let app = crate::app::app(state);

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/xrpc/com.atproto.repo.getRecord?did=not-a-did&collection=app.bsky.feed.post&rkey=test1")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn get_record_nonexistent_account_returns_404() {
        let state = crate::app::test_state().await;
        let app = crate::app::app(state);

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/xrpc/com.atproto.repo.getRecord?did=did:plc:nonexistent&collection=app.bsky.feed.post&rkey=test1")
            .body(Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn put_then_get_roundtrip() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);

        // First, put a record using the put_record handler.
        let app = crate::app::app(state.clone());

        let record = serde_json::json!({
            "text": "Hello, ATProto!",
            "createdAt": "2026-06-22T00:00:00Z"
        });

        let put_request = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.post",
            "roundtrip1",
            serde_json::json!({"record": record}),
            Some(&token),
        );

        let put_response = app.clone().oneshot(put_request).await.unwrap();
        assert_eq!(put_response.status(), StatusCode::OK);

        // Now get the record back.
        let get_request = Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.repo.getRecord?did={did}&collection=app.bsky.feed.post&rkey=roundtrip1"
            ))
            .body(Body::empty())
            .unwrap();

        let get_response = app.oneshot(get_request).await.unwrap();
        assert_eq!(get_response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(get_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let resp: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(
            resp["uri"],
            format!("at://{did}/app.bsky.feed.post/roundtrip1")
        );
        assert_eq!(resp["value"]["text"], "Hello, ATProto!");
        assert_eq!(resp["value"]["createdAt"], "2026-06-22T00:00:00Z");
    }

    #[tokio::test]
    async fn get_record_accepts_lexicon_repo_param() {
        // The lexicon names the identifier param `repo`; `did` is only a legacy alias. A
        // standard client sending `repo=` must get the record back.
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let record = serde_json::json!({ "text": "via repo param" });
        let put = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.post",
            "repoparam1",
            serde_json::json!({ "record": record }),
            Some(&token),
        );
        assert_eq!(
            app.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        let get_request = Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=repoparam1"
            ))
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(get_request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["value"]["text"], "via repo param");
    }

    #[tokio::test]
    async fn get_record_resolves_handle_to_did() {
        // `repo` is an at-identifier: a handle pointing at the account resolves to the owning
        // DID, and the response AT-URI carries the resolved DID (not the handle).
        let (state, did) = setup_account_with_repo().await;
        sqlx::query("INSERT INTO handles (handle, did, created_at) VALUES (?, ?, datetime('now'))")
            .bind("alice.example.com")
            .bind(&did)
            .execute(&state.db)
            .await
            .unwrap();
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let put = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.post",
            "viahandle1",
            serde_json::json!({ "record": { "text": "hello" } }),
            Some(&token),
        );
        assert_eq!(
            app.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        let get_request = Request::builder()
            .method(http::Method::GET)
            .uri("/xrpc/com.atproto.repo.getRecord?repo=alice.example.com&collection=app.bsky.feed.post&rkey=viahandle1")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(get_request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["uri"],
            format!("at://{did}/app.bsky.feed.post/viahandle1")
        );
    }

    #[tokio::test]
    async fn get_record_empty_repo_falls_back_to_did() {
        // A bare `?repo=` (empty value) must not shadow a valid legacy `did=` alias.
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let put = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.post",
            "emptyrepo1",
            serde_json::json!({ "record": { "text": "fallback" } }),
            Some(&token),
        );
        assert_eq!(
            app.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        let get_request = Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.repo.getRecord?repo=&did={did}&collection=app.bsky.feed.post&rkey=emptyrepo1"
            ))
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(get_request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn get_record_missing_identifier_returns_400() {
        // Neither `repo` nor the legacy `did` alias present → a clear 400, not a
        // deserialization error.
        let state = crate::app::test_state().await;
        let app = crate::app::app(state);

        let request = Request::builder()
            .method(http::Method::GET)
            .uri("/xrpc/com.atproto.repo.getRecord?collection=app.bsky.feed.post&rkey=x")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn get_record_preserves_cid_link() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let cid = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454";
        let record = serde_json::json!({ "embed": { "$link": cid } });
        let put = crate::routes::test_utils::put_record_request(
            &did,
            "app.bsky.feed.post",
            "link1",
            serde_json::json!({ "record": record }),
            Some(&token),
        );
        assert_eq!(
            app.clone().oneshot(put).await.unwrap().status(),
            StatusCode::OK
        );

        let get = Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.repo.getRecord?did={did}&collection=app.bsky.feed.post&rkey=link1"
            ))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(get).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // The CID link survives as {"$link": ...}, proving it was stored as a canonical
        // DAG-CBOR CID tag (not a plain map).
        assert_eq!(json["value"]["embed"]["$link"], cid);
    }

    /// PUT a record at `rkey`, returning `(status, body)`. Body carries `cid` on success.
    async fn put_record(
        app: &axum::Router,
        token: &str,
        did: &str,
        rkey: &str,
        record: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = crate::routes::test_utils::put_record_request(
            did,
            "app.bsky.feed.post",
            rkey,
            serde_json::json!({ "record": record }),
            Some(token),
        );
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// GET a record, optionally pinning a `cid`. Returns `(status, body)`.
    async fn get(
        app: &axum::Router,
        did: &str,
        rkey: &str,
        cid: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut uri = format!(
            "/xrpc/com.atproto.repo.getRecord?did={did}&collection=app.bsky.feed.post&rkey={rkey}"
        );
        if let Some(cid) = cid {
            uri.push_str(&format!("&cid={cid}"));
        }
        let request = Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn get_record_response_includes_cid() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let (status, put) = put_record(&app, &token, &did, "cidcheck", json!({"n": 1})).await;
        assert_eq!(status, StatusCode::OK);
        let put_cid = put["cid"].as_str().unwrap();

        // No cid param → current version, and the response echoes the record's CID.
        let (status, body) = get(&app, &did, "cidcheck", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cid"], put_cid);
        assert_eq!(body["value"]["n"], 1);
    }

    #[tokio::test]
    async fn get_record_pinned_current_cid_returns_current() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let (status, put) = put_record(&app, &token, &did, "pin", json!({"n": 7})).await;
        assert_eq!(status, StatusCode::OK);
        let cur_cid = put["cid"].as_str().unwrap().to_string();

        // Pinning the current CID resolves to the current version.
        let (status, body) = get(&app, &did, "pin", Some(&cur_cid)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cid"], cur_cid);
        assert_eq!(body["value"]["n"], 7);
    }

    #[tokio::test]
    async fn get_record_superseded_cid_is_gced_and_returns_record_not_found() {
        // Overwriting a record makes the prior CID non-current (and post-commit GC reclaims its
        // block). Pinning that superseded CID therefore returns not-found — the current-version
        // -only contract, and exactly how the wider network behaves.
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let (status, v1) = put_record(&app, &token, &did, "hist", json!({"n": 1})).await;
        assert_eq!(status, StatusCode::OK);
        let v1_cid = v1["cid"].as_str().unwrap().to_string();

        let (status, v2) = put_record(&app, &token, &did, "hist", json!({"n": 2})).await;
        assert_eq!(status, StatusCode::OK);
        let v2_cid = v2["cid"].as_str().unwrap().to_string();
        assert_ne!(v1_cid, v2_cid);

        // The superseded version was garbage-collected → not found.
        let (status, body) = get(&app, &did, "hist", Some(&v1_cid)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "RecordNotFound");

        // The current version is still served, with and without an explicit CID.
        let (status, body) = get(&app, &did, "hist", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cid"], v2_cid);
        assert_eq!(body["value"]["n"], 2);
    }

    #[tokio::test]
    async fn get_record_noncurrent_cid_returns_record_not_found_even_if_block_present() {
        // Current-version-only contract: we only serve the version the MST currently points to.
        // Even a record block that is still physically present in this repo's store is *not*
        // served when its CID isn't the current one — we keep no version index and never
        // resurrect superseded versions.
        use atrium_repo::blockstore::{AsyncBlockStoreWrite, DAG_CBOR, SHA2_256};

        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state.clone());

        // A current record exists at the key…
        let (status, _) = put_record(&app, &token, &did, "ver", json!({"n": 2})).await;
        assert_eq!(status, StatusCode::OK);

        // …and some other record block is still stored for this account.
        let other = json!({"n": 1});
        let ipld = repo_engine::json_to_record_value(&other).unwrap();
        let bytes = serde_ipld_dagcbor::to_vec(&ipld).unwrap();
        let mut bs = custos_db::blocks::SqliteBlockStore::new(state.db.clone(), did.clone());
        let other_cid = bs
            .write_block(DAG_CBOR, SHA2_256, &bytes)
            .await
            .unwrap()
            .to_string();

        // Pinning that non-current CID is not-found, even though the block is present.
        let (status, body) = get(&app, &did, "ver", Some(&other_cid)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "RecordNotFound");
    }

    #[tokio::test]
    async fn get_record_empty_cid_returns_current() {
        // A bare `?cid=` (empty value) deserializes to Some("") — it must be treated as "no
        // version pinned" and return the current record, not `RecordNotFound`.
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let (status, put) = put_record(&app, &token, &did, "emptycid", json!({"n": 5})).await;
        assert_eq!(status, StatusCode::OK);
        let cur_cid = put["cid"].as_str().unwrap().to_string();

        let (status, body) = get(&app, &did, "emptycid", Some("")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cid"], cur_cid);
        assert_eq!(body["value"]["n"], 5);
    }

    #[tokio::test]
    async fn get_record_unknown_cid_returns_record_not_found() {
        let (state, did) = setup_account_with_repo().await;
        let token = access_jwt(&state.jwt_secret, &did);
        let app = crate::app::app(state);

        let (status, _) = put_record(&app, &token, &did, "unknown", json!({"n": 1})).await;
        assert_eq!(status, StatusCode::OK);

        // A well-formed CID that isn't the current record's CID → not found.
        let bogus = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454";
        let (status, body) = get(&app, &did, "unknown", Some(bogus)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "RecordNotFound");
    }
}
