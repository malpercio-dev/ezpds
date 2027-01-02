// pattern: Imperative Shell
//
// End-to-end coverage of the `com.atproto.space.*` record surface, driven through the real
// router so the lexicon layer, the auth seam and the write choke point are all in the path.
//
// Routes may not import one another, so the cross-route journeys — write here, read it back
// there — live in this one test-only module rather than being split across eight files. Each
// route keeps only what is genuinely local to it.
//
// COVERAGE BOUNDARY. The `space:` grants exercised here all name their own `collection`, so the
// scope matcher decides them without resolving anything. The *other* branch — a bare grant
// falling back to the space type declaration's `collections` — is a live DNS-and-HTTP lookup and
// is covered where that resolver already is, in `consent.rs`'s tests; what is proved
// here is that the routes reach the gate at all, and fail closed when it says no.

use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use custos_core::CoreState;
use tower::ServiceExt;

use crate::test_support::{
    access_jwt, app_pass_jwt, body_json, scoped_access_jwt, seed_account_with_repo,
    state_with_master_key,
};
use crate::test_support::{space_record_body, xrpc_get as get, xrpc_post as post};

const DID: &str = "did:plc:spaceroutesaaaaaaaaaaaaa";
const SPACE: &str = "at:space/did:plc:authorityaaaaaaaaaaaaaaa/org.example.bucket/main";
const COLLECTION: &str = "org.example.note";

/// A grant covering exactly this space and collection, for every record verb plus `read_self`.
/// Carries the mandatory `atproto` base token, as every real OAuth scope string does.
const GRANT: &str =
    "atproto space:org.example.bucket?authority=did:plc:authorityaaaaaaaaaaaaaaa&skey=main\
&collection=org.example.note&action=create&action=update&action=delete&action=read_self";

async fn setup() -> CoreState {
    let state = state_with_master_key().await;
    seed_account_with_repo(&state.db, DID).await;
    state
}

fn create_body(rkey: &str, text: &str) -> serde_json::Value {
    space_record_body(SPACE, DID, COLLECTION, rkey, text)
}

/// The journey a client actually takes: create a record, read it back, see it in the listing,
/// and see the space itself appear in `listSpaces` — which reports spaces *written to*, so it is
/// the write that puts it there.
#[tokio::test]
async fn create_read_and_list_round_trip() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);

    let response = crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("aaa", "hello"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let created = body_json(response).await;
    assert_eq!(
        created["uri"],
        format!("{SPACE}/{DID}/{COLLECTION}/aaa"),
        "a space record's uri is the space ref, then author, collection and rkey"
    );
    let cid = created["cid"].as_str().unwrap().to_string();

    let response = crate::test_support::test_app(state.clone())
        .oneshot(get(
            &format!(
                "com.atproto.space.getRecord?space={SPACE}&repo={DID}&collection={COLLECTION}&rkey=aaa"
            ),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let fetched = body_json(response).await;
    assert_eq!(fetched["cid"], cid);
    assert_eq!(fetched["value"]["text"], "hello");

    let response = crate::test_support::test_app(state.clone())
        .oneshot(get(
            &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}"),
            &token,
        ))
        .await
        .unwrap();
    let listed = body_json(response).await;
    assert_eq!(listed["records"].as_array().unwrap().len(), 1);
    assert_eq!(listed["records"][0]["rkey"], "aaa");
    assert_eq!(
        listed["records"][0]["value"]["text"], "hello",
        "values are inlined unless excludeValues asks otherwise"
    );

    let response = crate::test_support::test_app(state)
        .oneshot(get("com.atproto.space.listSpaces", &token))
        .await
        .unwrap();
    let spaces = body_json(response).await;
    assert_eq!(spaces["spaces"][0]["space"], SPACE);
}

/// `excludeValues` drops the record bodies but keeps the metadata a healing syncer diffs on, and
/// paging walks `(collection, rkey)` order with a cursor that survives the round trip.
#[tokio::test]
async fn list_records_pages_and_can_omit_values() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    for rkey in ["aaa", "bbb", "ccc"] {
        let response = crate::test_support::test_app(state.clone())
            .oneshot(post(
                "com.atproto.space.createRecord",
                &token,
                create_body(rkey, rkey),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    let page = body_json(
        crate::test_support::test_app(state.clone())
            .oneshot(get(
                &format!(
                    "com.atproto.space.listRecords?space={SPACE}&repo={DID}&limit=2&excludeValues=true"
                ),
                &token,
            ))
            .await
            .unwrap(),
    )
    .await;
    // Default order is descending by rkey, so the newest key leads.
    assert_eq!(page["records"][0]["rkey"], "ccc");
    assert_eq!(page["records"][1]["rkey"], "bbb");
    assert!(
        page["records"][0].get("value").is_none(),
        "excludeValues must omit the body, not send a null one"
    );
    assert!(page["records"][0]["cid"].is_string());

    let cursor = page["cursor"]
        .as_str()
        .expect("a full page carries a cursor");
    let rest = body_json(
        crate::test_support::test_app(state)
            .oneshot(get(
                &format!(
                    "com.atproto.space.listRecords?space={SPACE}&repo={DID}&limit=2&cursor={cursor}"
                ),
                &token,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(rest["records"].as_array().unwrap().len(), 1);
    assert_eq!(rest["records"][0]["rkey"], "aaa");
    assert!(
        rest.get("cursor").is_none(),
        "a short page is the last one and ends the walk"
    );
}

/// A repo holding one record at each `(collection, rkey)`, and a token for its owner.
async fn setup_with_records(paths: &[(&str, &str)]) -> (CoreState, String) {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    for (collection, rkey) in paths {
        let response = crate::test_support::test_app(state.clone())
            .oneshot(post(
                "com.atproto.space.createRecord",
                &token,
                space_record_body(SPACE, DID, collection, rkey, rkey),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    (state, token)
}

/// `listRecords` with `query` appended: the status and the body.
async fn list_records(
    state: &CoreState,
    token: &str,
    query: &str,
) -> (StatusCode, serde_json::Value) {
    let response = crate::test_support::test_app(state.clone())
        .oneshot(get(
            &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}{query}"),
            token,
        ))
        .await
        .unwrap();
    (response.status(), body_json(response).await)
}

fn listed_paths(page: &serde_json::Value) -> Vec<String> {
    page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            format!(
                "{}/{}",
                record["collection"].as_str().unwrap(),
                record["rkey"].as_str().unwrap()
            )
        })
        .collect()
}

/// A client that keys many things as `<prefix>.<suffix>` in one collection starts its scan from a
/// record URI it built itself, ending `<prefix>/`: `/` sorts just after `.`, so the page opens at
/// that prefix's highest key.
#[tokio::test]
async fn list_records_starts_from_a_client_built_record_uri() {
    let (state, token) = setup_with_records(&[
        (COLLECTION, "aaa.1"),
        (COLLECTION, "bbb.1"),
        (COLLECTION, "bbb.2"),
        (COLLECTION, "ccc.1"),
    ])
    .await;

    for cursor in [
        format!("{SPACE}/{DID}/{COLLECTION}/bbb/"),
        format!("{COLLECTION}/bbb/"),
    ] {
        let query = format!("&collection={COLLECTION}&cursor={cursor}");
        let (status, page) = list_records(&state, &token, &query).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            listed_paths(&page),
            ["bbb.2", "bbb.1", "aaa.1"].map(|rkey| format!("{COLLECTION}/{rkey}")),
            "cursor {cursor}"
        );
    }
}

/// The issued cursor is the last record's URI, and following it covers every collection once in
/// both directions.
#[tokio::test]
async fn list_records_pages_across_collections_by_record_uri() {
    let (state, token) = setup_with_records(&[
        ("org.example.alpha", "1"),
        ("org.example.alpha", "2"),
        ("org.example.beta", "1"),
        ("org.example.beta", "2"),
        ("org.example.gamma", "1"),
    ])
    .await;
    let ascending = [
        "org.example.alpha/1",
        "org.example.alpha/2",
        "org.example.beta/1",
        "org.example.beta/2",
        "org.example.gamma/1",
    ];

    for reverse in [false, true] {
        let mut seen = Vec::new();
        let mut cursor = String::new();
        loop {
            let query = format!("&limit=2&reverse={reverse}{cursor}");
            let (status, page) = list_records(&state, &token, &query).await;
            assert_eq!(status, StatusCode::OK);
            seen.extend(listed_paths(&page));
            let Some(next) = page["cursor"].as_str() else {
                break;
            };
            assert_eq!(next, format!("{SPACE}/{DID}/{}", seen.last().unwrap()));
            cursor = format!("&cursor={next}");
        }
        let mut expected = ascending.to_vec();
        if !reverse {
            expected.reverse();
        }
        assert_eq!(seen, expected, "reverse {reverse}");
    }
}

/// A cursor that names no position in this repo is refused, never answered with an empty page
/// that reads as "no records".
#[tokio::test]
async fn list_records_refuses_a_cursor_from_elsewhere() {
    let (state, token) = setup_with_records(&[(COLLECTION, "aaa")]).await;

    for cursor in [
        "nonsense".to_string(),
        "aaa/".to_string(),
        format!("/{COLLECTION}/aaa"),
        format!("{SPACE}/{DID}"),
        format!("{SPACE}/{DID}/{COLLECTION}"),
        format!("{SPACE}2/{DID}/{COLLECTION}/aaa"),
        format!("{SPACE}/did:plc:someoneelseaaaaaaaaaaaa/{COLLECTION}/aaa"),
        format!("at://{DID}/{COLLECTION}/aaa"),
    ] {
        let (status, body) = list_records(&state, &token, &format!("&cursor={cursor}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "cursor {cursor}");
        assert_eq!(body["error"], "InvalidCursor", "cursor {cursor}");
    }
}

/// `getLatestCommit` serves the repo's unsigned commit: `{ver, repo, space, rev, data}`, with
/// `data` the digest of the records' set hash. An owner reading without `Accept-Signature` gets
/// no MAC headers, and the response varies on that header either way.
#[tokio::test]
async fn get_latest_commit_serves_the_unsigned_commit() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);

    let response = crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("aaa", "hello"),
        ))
        .await
        .unwrap();
    let cid = body_json(response).await["cid"]
        .as_str()
        .unwrap()
        .to_string();

    let response = crate::test_support::test_app(state)
        .oneshot(get(
            &format!("com.atproto.space.getLatestCommit?space={SPACE}&repo={DID}"),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["vary"], "Accept-Signature");
    for name in ["atproto-space-commit", "signature-input", "signature"] {
        assert!(
            response.headers().get(name).is_none(),
            "{name} without a request"
        );
    }
    let commit = body_json(response).await["commit"].clone();

    let mut set = crypto::LtHash::new();
    set.add(&crypto::format_set_hash_element(COLLECTION, "aaa", &cid));
    assert_eq!(commit["ver"], 1);
    assert_eq!(commit["repo"], DID);
    assert_eq!(commit["space"], SPACE);
    assert!(commit["rev"].is_string());
    assert_eq!(commit["data"], crate::views::lex_bytes(&set.digest()));
    assert_eq!(
        commit.as_object().unwrap().len(),
        5,
        "nothing but the five commit fields: {commit}"
    );
}

/// A batch commits or it does not: an `#update` naming a record that does not exist fails the
/// whole request with `RecordNotFound`, and the sibling create in the same batch does not land.
#[tokio::test]
async fn apply_writes_is_atomic_and_enforces_per_op_preconditions() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);

    let response = crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.applyWrites",
            &token,
            serde_json::json!({
                "space": SPACE,
                "repo": DID,
                "writes": [
                    {"$type": "com.atproto.space.applyWrites#create",
                     "collection": COLLECTION, "rkey": "landed", "value": {"text": "one"}},
                    {"$type": "com.atproto.space.applyWrites#update",
                     "collection": COLLECTION, "rkey": "missing", "value": {"text": "two"}},
                ],
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"], "RecordNotFound");

    let listed = body_json(
        crate::test_support::test_app(state.clone())
            .oneshot(get(
                &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}"),
                &token,
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(listed["records"], serde_json::json!([]), "{listed}");
    assert!(
        crate::db::space_repos::get_repo(&state.db, SPACE, DID)
            .await
            .unwrap()
            .is_none(),
        "the failed batch created no repo at all"
    );

    // The same batch without the impossible op lands whole, reporting one result per write in
    // request order and labelling each by the verb that was asked for.
    let response = crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.applyWrites",
            &token,
            serde_json::json!({
                "space": SPACE,
                "repo": DID,
                "writes": [
                    {"$type": "com.atproto.space.applyWrites#create",
                     "collection": COLLECTION, "rkey": "landed", "value": {"text": "one"}},
                    {"$type": "com.atproto.space.applyWrites#create",
                     "collection": COLLECTION, "rkey": "gone", "value": {"text": "two"}},
                ],
            }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let results = body_json(response).await;
    assert_eq!(
        results["results"][0]["$type"],
        "com.atproto.space.applyWrites#createResult"
    );
    assert_eq!(
        results["results"][0]["uri"],
        format!("{SPACE}/{DID}/{COLLECTION}/landed")
    );

    let response = crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.applyWrites",
            &token,
            serde_json::json!({
                "space": SPACE,
                "repo": DID,
                "writes": [
                    {"$type": "com.atproto.space.applyWrites#update",
                     "collection": COLLECTION, "rkey": "landed", "value": {"text": "revised"}},
                    {"$type": "com.atproto.space.applyWrites#delete",
                     "collection": COLLECTION, "rkey": "gone"},
                ],
            }),
        ))
        .await
        .unwrap();
    let results = body_json(response).await;
    assert_eq!(
        results["results"][0]["$type"],
        "com.atproto.space.applyWrites#updateResult"
    );
    assert_eq!(
        results["results"][1]["$type"],
        "com.atproto.space.applyWrites#deleteResult"
    );
}

/// `deleteRecord` succeeds whether or not the record was there, as its lexicon promises — and
/// the absent case burns no revision, because nothing is committed for a write that changed
/// nothing.
#[tokio::test]
async fn delete_record_is_idempotent_without_burning_a_revision() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("aaa", "hello"),
        ))
        .await
        .unwrap();
    // A second record, so the repo still holds one once `aaa` is gone.
    crate::test_support::test_app(state.clone())
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("bbb", "kept"),
        ))
        .await
        .unwrap();
    let rev_before = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .unwrap()
        .rev;

    let delete = || {
        post(
            "com.atproto.space.deleteRecord",
            &token,
            serde_json::json!({
                "space": SPACE, "repo": DID, "collection": COLLECTION, "rkey": "aaa",
            }),
        )
    };
    assert_eq!(
        crate::test_support::test_app(state.clone())
            .oneshot(delete())
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let rev_after_delete = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .unwrap()
        .rev;
    assert!(rev_after_delete > rev_before, "the real delete committed");

    assert_eq!(
        crate::test_support::test_app(state.clone())
            .oneshot(delete())
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
        "deleting an absent record still succeeds"
    );
    assert_eq!(
        crate::db::space_repos::get_repo(&state.db, SPACE, DID)
            .await
            .unwrap()
            .unwrap()
            .rev,
        rev_after_delete,
        "but commits nothing"
    );
}

/// Every space route refuses an unauthenticated caller.
#[tokio::test]
async fn unauthenticated_callers_are_refused_everywhere() {
    let state = setup().await;
    for request in [
        Request::builder()
            .method(http::Method::POST)
            .uri("/xrpc/com.atproto.space.createRecord")
            .header("Content-Type", "application/json")
            .body(Body::from(create_body("aaa", "x").to_string()))
            .unwrap(),
        Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "/xrpc/com.atproto.space.getRecord?space={SPACE}&repo={DID}&collection={COLLECTION}&rkey=aaa"
            ))
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(http::Method::GET)
            .uri("/xrpc/com.atproto.space.listSpaces")
            .body(Body::empty())
            .unwrap(),
    ] {
        let response = crate::test_support::test_app(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

/// A caller naming someone else's repo is told the same thing an absent repo says. Writes, which
/// disclose nothing by refusing, say so plainly instead.
#[tokio::test]
async fn another_accounts_repo_is_not_found_on_reads_and_forbidden_on_writes() {
    let state = setup().await;
    let other = "did:plc:someoneelseaaaaaaaaaaaaa";
    seed_account_with_repo(&state.db, other).await;
    let token = access_jwt(&state.jwt_secret, other);

    let response = crate::test_support::test_app(state.clone())
        .oneshot(get(
            &format!("com.atproto.space.getLatestCommit?space={SPACE}&repo={DID}"),
            &token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error"],
        "RepoNotFound",
        "whether another account holds a repo here is not the caller's to learn"
    );

    let response = crate::test_support::test_app(state)
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("aaa", "x"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The `space:` scope gate: a granular OAuth grant covering this space passes, one covering a
/// different collection does not, and no space grant at all does not.
#[tokio::test]
async fn granular_oauth_grants_are_matched_against_the_operation() {
    let state = setup().await;

    let granted = scoped_access_jwt(&state.jwt_secret, DID, GRANT);
    assert_eq!(
        crate::test_support::test_app(state.clone())
            .oneshot(post(
                "com.atproto.space.createRecord",
                &granted,
                create_body("aaa", "x")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        crate::test_support::test_app(state.clone())
            .oneshot(get(
                &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}"),
                &granted
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK,
        "the same grant's read_self action covers reading the holder's own repo"
    );

    for scope in [
        // Right space, wrong collection.
        "atproto space:org.example.bucket?authority=did:plc:authorityaaaaaaaaaaaaaaa&skey=main&collection=org.example.other&action=create",
        // A repo grant is not a space grant.
        "atproto repo:org.example.note",
        // `transition:generic` is app-password-equivalent and predates spaces entirely.
        "atproto transition:generic",
    ] {
        let token = scoped_access_jwt(&state.jwt_secret, DID, scope);
        let response = crate::test_support::test_app(state.clone())
            .oneshot(post(
                "com.atproto.space.createRecord",
                &token,
                create_body("bbb", "x"),
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "scope must not admit this write: {scope}"
        );
        assert_eq!(body_json(response).await["error"], "InsufficientScope");
    }
}

/// A client that tracks the DPoP nonce reads it off every DPoP-authenticated response, the 4xx
/// ones included: `getSpace` for a space that does not exist yet is the first call of a client
/// that is about to create it.
#[tokio::test]
async fn a_dpop_authenticated_error_still_carries_the_nonce() {
    let state = setup().await;
    let key = crate::test_support::DpopProofKey::generate();
    let token =
        crate::test_support::cnf_bound_access_jwt(&state.jwt_secret, DID, &key.thumbprint());
    let path = "/xrpc/com.atproto.space.getSpace";
    let proof = key.proof("GET", &format!("{}{path}", state.config.public_url), &token);

    let response = crate::test_support::test_app(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{path}?space=at:space/{DID}/org.example.bucket/missing"
                ))
                .header(http::header::AUTHORIZATION, format!("DPoP {token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let nonce = response.headers()["dpop-nonce"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(state.dpop_nonces.validate(&nonce));
    assert_eq!(body_json(response).await["error"], "SpaceNotFound");
}

/// An app-password session, privileged or not, is refused on every account-session space and
/// memberspace method, as the reference refuses it (`scopes: ACCESS_FULL`). One route per seam:
/// write, read, the bare caller, the authority, the space-host access arm, and memberspace.
#[tokio::test]
async fn app_password_sessions_are_refused_at_every_account_seam() {
    let state = setup().await;
    for privileged in [false, true] {
        let token = app_pass_jwt(&state.jwt_secret, DID, privileged);
        for request in [
            post("com.atproto.space.createRecord", &token, create_body("aaa", "x")),
            get(
                &format!(
                    "com.atproto.space.getRecord?space={SPACE}&repo={DID}&collection={COLLECTION}&rkey=aaa"
                ),
                &token,
            ),
            get("com.atproto.space.listSpaces", &token),
            get(&format!("com.atproto.space.getSpace?space={SPACE}"), &token),
            get(&format!("com.atproto.space.listWriters?space={SPACE}"), &token),
            get(&format!("com.atproto.memberspace.listMembers?space={SPACE}"), &token),
        ] {
            let uri = request.uri().to_string();
            let response = crate::test_support::test_app(state.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = body_json(response).await;
            assert_eq!(body["error"], "InvalidToken", "{uri}");
            assert_eq!(body["message"], "Bad token scope", "{uri}");
        }
    }
}

/// A space record may reference another space record: the write-time record-format gate admits
/// a space URI beside the public form.
#[tokio::test]
async fn a_record_may_reference_another_space_record() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    let mut body = create_body("aaa", "x");
    body["record"] = serde_json::json!({
        "text": "see also",
        "subject": format!("{SPACE}/{DID}/{COLLECTION}/other"),
        "space": SPACE,
    });
    let response = crate::test_support::test_app(state)
        .oneshot(post("com.atproto.space.createRecord", &token, body))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// A malformed `space` never reaches a handler: the lexicon's `space-ref` format rejects it, so
/// no store row can be keyed on a URI that was never checked.
#[tokio::test]
async fn a_malformed_space_ref_is_rejected_by_the_lexicon_layer() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    for space in [
        // A record within a space, not the space itself.
        "at:space/did:plc:authorityaaaaaaaaaaaaaaa/org.example.bucket/main/did:plc:memberaaaaaaaaaaaaaaaaaa/org.example.note/a",
        // A public repo URI.
        "at://did:plc:authorityaaaaaaaaaaaaaaa/org.example.note/aaa",
        // Authority must be a DID.
        "at:space/authority.example.com/org.example.bucket/main",
        // The form before the 2026-11-24 alpha.
        "at://did:plc:authorityaaaaaaaaaaaaaaa/space/org.example.bucket/main",
    ] {
        let mut body = create_body("aaa", "x");
        body["space"] = serde_json::Value::String(space.to_string());
        let response = crate::test_support::test_app(state.clone())
            .oneshot(post("com.atproto.space.createRecord", &token, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "should reject space: {space}"
        );
    }
}

/// Every space write route refuses with `KemKeyNotPublished` until the writer's cached DID
/// document publishes its active KEM key: first with no key at all (an account from before KEM
/// keys), then with a key held but not yet published. Publishing opens writes.
#[tokio::test]
async fn space_writes_wait_for_a_published_kem_key() {
    let state = state_with_master_key().await;
    custos_core::test_support::seed_account_with_repo(&state.db, DID).await;
    let token = access_jwt(&state.jwt_secret, DID);
    let record =
        serde_json::json!({"space": SPACE, "repo": DID, "collection": COLLECTION, "rkey": "aaa"});
    let mut put = record.clone();
    put["record"] = serde_json::json!({"text": "hi"});
    let writes = [
        ("com.atproto.space.createRecord", create_body("aaa", "hi")),
        ("com.atproto.space.putRecord", put),
        ("com.atproto.space.deleteRecord", record),
        (
            "com.atproto.space.clearRecords",
            serde_json::json!({"space": SPACE, "repo": DID}),
        ),
        (
            "com.atproto.space.applyWrites",
            serde_json::json!({"space": SPACE, "repo": DID, "writes": [
                {"$type": "com.atproto.space.applyWrites#create",
                 "collection": COLLECTION, "rkey": "bbb", "value": {"text": "hi"}}
            ]}),
        ),
    ];
    let refused = |state: CoreState| {
        let writes = writes.clone();
        let token = token.clone();
        async move {
            for (method, body) in writes {
                let response = crate::test_support::test_app(state.clone())
                    .oneshot(post(method, &token, body))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method}");
                let body = body_json(response).await;
                assert_eq!(body["error"], "KemKeyNotPublished", "{method}");
                // The message carries the wallet link that opens the fix for this DID.
                assert!(
                    body["message"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("obsign:/spaces?did=did%3Aplc%3Aspaceroutesaaaaaaaaaaaaa"),
                    "{method}: {body}"
                );
            }
        }
    };

    refused(state.clone()).await;
    custos_core::test_support::seed_kem_key(&state.db, DID).await;
    refused(state.clone()).await;

    // Publishing the key (what POST /v1/kem-key/complete leaves behind) opens writes.
    let key = custos_db::kem_keys::get_active_kem_key(&state.db, DID)
        .await
        .unwrap()
        .unwrap();
    let mut doc = serde_json::json!({ "id": DID });
    custos_core::test_support::with_kem_method(&mut doc, DID, &key.key_id);
    custos_db::dids::upsert_did_document(&state.db, DID, &doc)
        .await
        .unwrap();
    let response = crate::test_support::test_app(state)
        .oneshot(post(
            "com.atproto.space.createRecord",
            &token,
            create_body("aaa", "hi"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

fn clear_body(repo: &str) -> serde_json::Value {
    serde_json::json!({ "space": SPACE, "repo": repo })
}

/// `clearRecords` empties the caller's repo in one commit: every record goes, the oplog is
/// cleared, and the repo stays at the empty-set digest at a new rev. It needs a `delete` grant on
/// each collection the repo holds, works only on the caller's own repo, and with nothing to
/// delete commits nothing.
#[tokio::test]
async fn clear_records_empties_the_callers_repo() {
    let state = setup().await;
    let token = scoped_access_jwt(&state.jwt_secret, DID, GRANT);
    let send = |request| crate::test_support::send(&state, request);

    // No repo yet: nothing to clear, and nothing is created.
    let (status, body) = send(post(
        "com.atproto.space.clearRecords",
        &token,
        clear_body(DID),
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .is_none());

    for rkey in ["aaa", "bbb"] {
        let (status, body) = send(post(
            "com.atproto.space.createRecord",
            &token,
            create_body(rkey, "x"),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let before = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .unwrap()
        .rev;

    // Someone else's repo, and a grant without `delete`, are refused.
    let (status, body) = send(post(
        "com.atproto.space.clearRecords",
        &token,
        clear_body("did:plc:someoneelseaaaaaaaaaaaa"),
    ))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let no_delete = GRANT.replace("&action=delete", "");
    let (status, body) = send(post(
        "com.atproto.space.clearRecords",
        &scoped_access_jwt(&state.jwt_secret, DID, &no_delete),
        clear_body(DID),
    ))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "InsufficientScope");

    let (status, body) = send(post(
        "com.atproto.space.clearRecords",
        &token,
        clear_body(DID),
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!({}));
    let repo = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .expect("the repo stays, empty");
    assert!(repo.rev > before);
    let lthash = crypto::LtHash::from_state(&repo.lthash_state).unwrap();
    assert_eq!(lthash.digest(), crypto::LtHash::new().digest());
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM space_records WHERE account_did = ?1) \
              + (SELECT COUNT(*) FROM space_repo_ops WHERE account_did = ?1)",
    )
    .bind(DID)
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!(left, 0, "records and oplog are both cleared");

    // Already empty: no new commit.
    let (status, body) = send(post(
        "com.atproto.space.clearRecords",
        &token,
        clear_body(DID),
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .unwrap()
        .rev;
    assert_eq!(after, repo.rev);
}
