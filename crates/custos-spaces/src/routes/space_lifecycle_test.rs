// pattern: Imperative Shell
//
// Account-lifecycle and migration coverage for the permissioned-space surface, driven through
// the real router. Two halves that share one fixture set, because they share one question —
// which account states may touch a space repo:
//
//   * lifecycle — a moderation state (suspension/takedown) closes the whole space surface;
//     self-service deactivation closes only writes, keeping the migration window open;
//     the space *host* stops answering a syncer's credential the moment its authority stops
//     being an active account.
//   * migration — `exportSpaceMeta` and `getRepo` on the source feed `importSpaceMeta` and
//     `importRepo` on the destination, and the imported repo has to hash to the digest the
//     source published.
//
// Routes may not import one another, so these cross-route journeys live here.

use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use custos_core::CoreState;
use tower::ServiceExt;

use crate::auth::space::{mint_space_credential, unix_now};
use crate::policy::{MEMBER_COLLECTION, POLICY_COLLECTION};
use crate::test_support::{
    access_jwt, body_json, scoped_access_jwt, seed_account_with_repo, state_with_master_key,
    SpaceSigKey,
};
use crate::test_support::{
    send_status as send, space_record_body, xrpc_get as get, xrpc_post as post,
};
use custos_core::space_uri::parse_space_ref;
use custos_db::dids::seed_did_document;

const DID: &str = "did:plc:spacelifecycleaaaaaaaaa";
const SPACE: &str = "at:space/did:plc:authorityaaaaaaaaaaaaaaa/org.example.bucket/main";
const COLLECTION: &str = "org.example.note";

/// A grant covering exactly this space and collection, for every record verb plus `read_self`.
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

/// `createSpace` for `at:space/{DID}/org.example.bucket/main`, open to everyone.
async fn create_own_space(state: &CoreState, token: &str) {
    assert_eq!(
        send(
            state,
            post(
                "com.atproto.space.createSpace",
                token,
                serde_json::json!({
                    "spaceType": "org.example.bucket",
                    "skey": "main",
                    "policy": {
                        "$type": "com.atproto.memberspace.policy",
                        "publicRead": true,
                        "publicWrite": true,
                    },
                }),
            ),
        )
        .await,
        StatusCode::OK
    );
}

/// Put `did` into one lifecycle state by setting the column that derives it.
async fn set_lifecycle(state: &CoreState, did: &str, column: &str) {
    sqlx::query(&format!(
        "UPDATE accounts SET {column} = datetime('now') WHERE did = ?"
    ))
    .bind(did)
    .execute(&state.db)
    .await
    .unwrap();
}

// ── lifecycle ────────────────────────────────────────────────────────────────

/// A moderation state closes the whole space surface — reads and writes alike — for the
/// account's own credential, exactly as it closes the public one. Every account-credential
/// space route funnels through one seam, so a write, a repo read, and the delegation-token mint
/// stand for the rest — the last of which reaches the gate by its own call, not through the seam.
#[tokio::test]
async fn a_moderation_state_closes_the_account_credential_space_surface() {
    for column in ["taken_down_at", "suspended_at"] {
        let state = setup().await;
        let token = scoped_access_jwt(&state.jwt_secret, DID, GRANT);

        // Baseline: the surface works before the flag lands.
        assert_eq!(
            send(
                &state,
                post(
                    "com.atproto.space.createRecord",
                    &token,
                    create_body("a", "x")
                )
            )
            .await,
            StatusCode::OK,
            "{column}: precondition"
        );

        set_lifecycle(&state, DID, column).await;

        let response = crate::test_support::test_app(state.clone())
            .oneshot(post(
                "com.atproto.space.createRecord",
                &token,
                create_body("b", "y"),
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{column}: write"
        );
        assert_eq!(
            body_json(response).await["error"],
            "AccountTakedown",
            "{column}: write"
        );
        assert_eq!(
            send(
                &state,
                get(
                    &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}&collection={COLLECTION}"),
                    &token,
                ),
            )
            .await,
            StatusCode::UNAUTHORIZED,
            "{column}: repo read"
        );
        assert_eq!(
            send(
                &state,
                get(
                    &format!("com.atproto.space.getDelegationToken?space={SPACE}"),
                    &token
                ),
            )
            .await,
            StatusCode::UNAUTHORIZED,
            "{column}: delegation token"
        );
    }
}

/// Self-service deactivation is the migration window, not a moderation state: the account keeps
/// reading its own space repos (migration tooling enumerates them with `listSpaces`) and loses
/// only the ability to write new records through the ordinary routes.
#[tokio::test]
async fn deactivation_keeps_reads_open_and_closes_ordinary_writes() {
    let state = setup().await;
    // A legacy full session, so every assertion below is about lifecycle alone — an OAuth grant
    // narrow enough to name one space cannot satisfy an unfiltered `listSpaces` anyway, and that
    // is a scope question with its own coverage.
    let token = access_jwt(&state.jwt_secret, DID);
    assert_eq!(
        send(
            &state,
            post(
                "com.atproto.space.createRecord",
                &token,
                create_body("a", "x")
            )
        )
        .await,
        StatusCode::OK
    );

    set_lifecycle(&state, DID, "deactivated_at").await;

    assert_eq!(
        send(&state, get("com.atproto.space.listSpaces", &token)).await,
        StatusCode::OK,
        "a deactivated account must still be able to enumerate what it has to migrate"
    );
    assert_eq!(
        send(
            &state,
            get(
                &format!("com.atproto.space.listRecords?space={SPACE}&repo={DID}&collection={COLLECTION}"),
                &token,
            ),
        )
        .await,
        StatusCode::OK,
        "and to read the records it is migrating"
    );
    assert_eq!(
        send(
            &state,
            post(
                "com.atproto.space.createRecord",
                &token,
                create_body("b", "y")
            )
        )
        .await,
        StatusCode::UNAUTHORIZED,
        "but an ordinary write must still be refused (AccountDeactivated)"
    );
}

/// The writer listing is gated on its authority's status: a syncer holding a valid,
/// correctly-proofed credential is answered `RepoTakendown` once the authority is taken down —
/// never `SpaceDeleted`, since the deletion signal is durable and a takedown is not.
#[tokio::test]
async fn the_writer_listing_answers_the_authoritys_status() {
    let state = state_with_master_key().await;
    let kp = seed_account_with_repo(&state.db, DID).await;
    let multibase = kp.key_id.0.strip_prefix("did:key:").unwrap().to_string();
    seed_did_document(
        &state.db,
        DID,
        serde_json::json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#atproto"), "type": "Multikey", "controller": DID, "publicKeyMultibase": multibase },
            ],
        }),
    )
    .await;
    let signer = repo_engine::CommitSigner::from_bytes(&kp.private_key_bytes).unwrap();
    let own_space = format!("at:space/{DID}/org.example.bucket/main");
    let owner = access_jwt(&state.jwt_secret, DID);
    create_own_space(&state, &owner).await;

    let key = SpaceSigKey::generate();
    let credential = mint_space_credential(
        |b| signer.sign(b),
        DID,
        &parse_space_ref(&own_space).unwrap(),
        key.key_id(),
        unix_now().unwrap(),
    );
    let request = || get_space_signed(&own_space, &key, &credential);
    assert_eq!(
        send(&state, request()).await,
        StatusCode::OK,
        "precondition"
    );

    set_lifecycle(&state, DID, "taken_down_at").await;

    let response = crate::test_support::test_app(state.clone())
        .oneshot(request())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"], "RepoTakendown");
}

/// Credential-authed requests draw from a per-holder budget keyed by the credential's *verified*
/// `cnf.kid` — so re-minting a fresh credential (new `jti`, same bound key) does not reset it,
/// and only a fully authenticated request spends from it.
#[tokio::test]
async fn credential_requests_are_rate_limited_per_bound_key() {
    let mut state = state_with_master_key().await;
    state.rate_limiter = std::sync::Arc::new(custos_core::rate_limit::RateLimiterState::new(
        &common::RateLimitConfig {
            space_credential_per_5min: 1,
            ..common::RateLimitConfig::default()
        },
    ));
    let kp = seed_account_with_repo(&state.db, DID).await;
    let multibase = kp.key_id.0.strip_prefix("did:key:").unwrap().to_string();
    seed_did_document(
        &state.db,
        DID,
        serde_json::json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#atproto"), "type": "Multikey", "controller": DID, "publicKeyMultibase": multibase },
            ],
        }),
    )
    .await;
    let signer = repo_engine::CommitSigner::from_bytes(&kp.private_key_bytes).unwrap();
    let own_space = format!("at:space/{DID}/org.example.bucket/main");
    let owner = access_jwt(&state.jwt_secret, DID);
    create_own_space(&state, &owner).await;

    let key = SpaceSigKey::generate();
    let request = |credential: &str| get_space_signed(&own_space, &key, credential);
    let mint = || {
        mint_space_credential(
            |b| signer.sign(b),
            DID,
            &parse_space_ref(&own_space).unwrap(),
            key.key_id(),
            unix_now().unwrap(),
        )
    };

    let credential = mint();
    assert_eq!(send(&state, request(&credential)).await, StatusCode::OK);

    // The budget is spent: even a freshly minted credential still 429s, because the limiter
    // keys on the credential's bound key, not its jti.
    let response = crate::test_support::test_app(state.clone())
        .oneshot(request(&mint()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key("retry-after"));
    assert_eq!(body_json(response).await["error"], "RateLimitExceeded");
}

/// `space.listWriters` (a space-level space-host read) for `space` under `credential`, signed by
/// `key` and addressed to the space's authority.
fn get_space_signed(space: &str, key: &SpaceSigKey, credential: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method(http::Method::GET)
        .uri(format!("/xrpc/com.atproto.space.listWriters?space={space}"));
    b.headers_mut()
        .unwrap()
        .extend(key.credential_headers(credential, DID));
    b.body(Body::empty()).unwrap()
}

// ── migration ────────────────────────────────────────────────────────────────

/// `getRepo` on `source` for `did`'s repo in `space`, as raw archive bytes.
async fn export_repo(source: &CoreState, space: &str, did: &str, token: &str) -> Vec<u8> {
    let export = crate::test_support::test_app(source.clone())
        .oneshot(get(
            &format!("com.atproto.space.getRepo?space={space}&repo={did}"),
            token,
        ))
        .await
        .unwrap();
    assert_eq!(export.status(), StatusCode::OK, "export");
    axum::body::to_bytes(export.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

/// POST a STAR archive to one of the two import methods on `destination`.
async fn import(
    destination: &CoreState,
    method: &str,
    token: &str,
    archive: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let response = crate::test_support::test_app(destination.clone())
        .oneshot(
            Request::builder()
                .method(http::Method::POST)
                .uri(format!("/xrpc/com.atproto.space.{method}"))
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/vnd.dasl.star")
                .body(Body::from(archive))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (status, body_json(response).await)
}

/// Export `DID`'s repo in `SPACE` from `source` and import it into `destination`.
async fn migrate(
    source: &CoreState,
    destination: &CoreState,
    token: &str,
) -> (StatusCode, serde_json::Value) {
    let archive = export_repo(source, SPACE, DID, token).await;
    import(destination, "importRepo", token, archive).await
}

fn digest(head: &crate::db::space_repos::SpaceRepoRow) -> [u8; 32] {
    crypto::LtHash::from_state(&head.lthash_state)
        .unwrap()
        .digest()
}

async fn head(state: &CoreState, space: &str, did: &str) -> crate::db::space_repos::SpaceRepoRow {
    crate::db::space_repos::get_repo(&state.db, space, did)
        .await
        .unwrap()
        .unwrap()
}

/// `exportSpaceMeta` on `source` for `space`, as raw archive bytes.
async fn export_meta(source: &CoreState, space: &str, token: &str) -> Vec<u8> {
    let response = crate::test_support::test_app(source.clone())
        .oneshot(get(
            &format!("com.atproto.space.exportSpaceMeta?space={space}"),
            token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/vnd.dasl.star"
    );
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

/// A stored record's value, or `None` when the repo does not hold it.
async fn stored_record(
    state: &CoreState,
    space: &str,
    collection: &str,
    rkey: &str,
) -> Option<serde_json::Value> {
    let row = crate::db::space_repos::get_record(&state.db, space, DID, collection, rkey)
        .await
        .unwrap()?;
    let ipld = repo_engine::decode_record_block(&row.value).unwrap();
    Some(repo_engine::record_value_to_json(&ipld).unwrap())
}

async fn oplog_len(state: &CoreState, space: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM space_repo_ops WHERE space_uri = ? AND account_did = ?",
    )
    .bind(space)
    .bind(DID)
    .fetch_one(&state.db)
    .await
    .unwrap()
}

/// The set hash of the records `DID`'s repo holds, folded from scratch: what the head's stored
/// state has to equal.
async fn records_digest(state: &CoreState, space: &str) -> [u8; 32] {
    let mut lthash = crypto::LtHash::new();
    for (collection, rkey, cid) in crate::db::space_repos::list_record_index(&state.db, space, DID)
        .await
        .unwrap()
    {
        lthash.add(&crypto::format_set_hash_element(&collection, &rkey, &cid));
    }
    lthash.digest()
}

/// The policy record `space`'s stored configuration publishes.
async fn configured_policy_record(state: &CoreState, space: &str) -> serde_json::Value {
    let space = parse_space_ref(space).unwrap();
    let (_, policy) = crate::views::load_active_space(&state.db, &space)
        .await
        .unwrap();
    serde_json::json!({ "$type": POLICY_COLLECTION, "policy": policy.to_json() })
}

/// A destination host with `DID` seeded and deactivated, as `createAccount` leaves a migration
/// target.
async fn deactivated_destination() -> CoreState {
    let destination = state_with_master_key().await;
    seed_account_with_repo(&destination.db, DID).await;
    set_lifecycle(&destination, DID, "deactivated_at").await;
    destination
}

/// The repo leg: three records written on the source host, exported as a STAR archive, imported
/// into a deactivated account on a second host. The destination's head must carry the *same set
/// hash* as the source's, because that digest is what every syncer folds its own copy against.
#[tokio::test]
async fn a_space_repo_survives_get_repo_and_import_repo_with_the_same_set_hash() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    for (rkey, text) in [("one", "first"), ("two", "second"), ("three", "third")] {
        assert_eq!(
            send(
                &source,
                post(
                    "com.atproto.space.createRecord",
                    &token,
                    create_body(rkey, text)
                )
            )
            .await,
            StatusCode::OK
        );
    }

    let destination = deactivated_destination().await;
    let full = access_jwt(&destination.jwt_secret, DID);
    let (status, body) = migrate(&source, &destination, &full).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        digest(&head(&destination, SPACE, DID).await),
        digest(&head(&source, SPACE, DID).await),
        "the imported repo must hash to the digest the source published"
    );

    // And the records themselves read back through the ordinary surface once activated.
    sqlx::query("UPDATE accounts SET deactivated_at = NULL WHERE did = ?")
        .bind(DID)
        .execute(&destination.db)
        .await
        .unwrap();
    let dest_token = scoped_access_jwt(&destination.jwt_secret, DID, GRANT);
    let response = crate::test_support::test_app(destination.clone())
        .oneshot(get(
            &format!("com.atproto.space.getRecord?space={SPACE}&repo={DID}&collection={COLLECTION}&rkey=two"),
            &dest_token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["value"]["text"], "second");
}

/// An import replaces the whole repo, so it takes a grant over the whole space, not just the
/// collections the archive happens to hold.
#[tokio::test]
async fn import_takes_a_grant_over_the_whole_space() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    send(
        &source,
        post(
            "com.atproto.space.createRecord",
            &token,
            create_body("one", "x"),
        ),
    )
    .await;
    let destination = deactivated_destination().await;
    let narrow = scoped_access_jwt(&destination.jwt_secret, DID, GRANT);
    let (status, body) = migrate(&source, &destination, &narrow).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let whole = scoped_access_jwt(
        &destination.jwt_secret,
        DID,
        "atproto space:org.example.bucket?authority=did:plc:authorityaaaaaaaaaaaaaaa&skey=main\
&collection=*&action=create&action=update&action=delete&action=read",
    );
    let (status, body) = migrate(&source, &destination, &whole).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A return migration lands on a repo that still holds the previous residency. Import replaces
/// records *and* oplog: a record the archive does not name is gone, the oplog starts empty, and
/// the repo takes a fresh rev after the one this host held, so a syncer with an old `since`
/// heals with `getRepo`.
#[tokio::test]
async fn import_replaces_the_records_and_the_oplog_under_a_fresh_rev() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    send(
        &source,
        post(
            "com.atproto.space.createRecord",
            &token,
            create_body("kept", "x"),
        ),
    )
    .await;

    // The destination already carries a stale record from a prior residency.
    let destination = setup().await;
    let dest_token = scoped_access_jwt(&destination.jwt_secret, DID, GRANT);
    for rkey in ["kept", "stale"] {
        assert_eq!(
            send(
                &destination,
                post(
                    "com.atproto.space.createRecord",
                    &dest_token,
                    create_body(rkey, "old")
                )
            )
            .await,
            StatusCode::OK
        );
    }
    let before = head(&destination, SPACE, DID).await;
    set_lifecycle(&destination, DID, "deactivated_at").await;

    let full = access_jwt(&destination.jwt_secret, DID);
    let (status, body) = migrate(&source, &destination, &full).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let after = head(&destination, SPACE, DID).await;
    assert_eq!(digest(&after), digest(&head(&source, SPACE, DID).await));
    assert!(
        after.rev > before.rev,
        "the imported repo takes a fresh rev"
    );
    let index = crate::db::space_repos::list_record_index(&destination.db, SPACE, DID)
        .await
        .unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].1, "kept");
    assert_eq!(
        oplog_len(&destination, SPACE).await,
        0,
        "the imported repo starts with an empty oplog"
    );
}

/// The import window is the deactivated state and nothing else: an active account must go
/// through the ordinary write routes, and a taken-down one has no space surface at all.
#[tokio::test]
async fn import_is_refused_outside_the_migration_window() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    send(
        &source,
        post(
            "com.atproto.space.createRecord",
            &token,
            create_body("one", "x"),
        ),
    )
    .await;

    let destination = setup().await;
    let full = access_jwt(&destination.jwt_secret, DID);
    let (status, _) = migrate(&source, &destination, &full).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "active account");

    set_lifecycle(&destination, DID, "taken_down_at").await;
    let (status, _) = migrate(&source, &destination, &full).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "taken-down account");
}

/// An archive that does not verify against its own commit, or that is another account's repo,
/// is refused before anything is written.
#[tokio::test]
async fn import_refuses_an_archive_that_does_not_verify_or_is_not_the_callers() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    send(
        &source,
        post(
            "com.atproto.space.createRecord",
            &token,
            create_body("one", "x"),
        ),
    )
    .await;
    let mut archive = export_repo(&source, SPACE, DID, &token).await;
    let destination = deactivated_destination().await;

    // Flip a byte inside the record's value, just before the end byte.
    let at = archive.len() - 2;
    archive[at] ^= 0xff;
    let full = access_jwt(&destination.jwt_secret, DID);
    let (status, body) = import(&destination, "importRepo", &full, archive).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidRepoFile");

    const OTHER: &str = "did:plc:spacelifecycleotheraaaa";
    seed_account_with_repo(&destination.db, OTHER).await;
    set_lifecycle(&destination, OTHER, "deactivated_at").await;
    let archive = export_repo(&source, SPACE, DID, &token).await;
    let other = access_jwt(&destination.jwt_secret, OTHER);
    let (status, body) = import(&destination, "importRepo", &other, archive).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "RepoMismatch");

    assert!(
        crate::db::space_repos::get_repo(&destination.db, SPACE, DID)
            .await
            .unwrap()
            .is_none(),
        "a refused archive must leave no repo behind"
    );
}

/// A space round-trips between two hosts the way an authority's account migration carries it:
/// `exportSpaceMeta` → `importSpaceMeta` → `getRepo` → `importRepo`. The destination answers
/// for the space with the same policy, members and writers. The authority's repo hashes to the
/// same `data`, because the member record the destination publishes from the imported
/// configuration equals the one the archive carried and the import left out.
#[tokio::test]
async fn an_authoritys_space_round_trips_through_meta_and_repo_with_equal_data() {
    let own = format!("at:space/{DID}/org.example.bucket/main");
    let source = setup().await;
    let token = access_jwt(&source.jwt_secret, DID);
    assert_eq!(
        send(
            &source,
            post(
                "com.atproto.space.createSpace",
                &token,
                serde_json::json!({
                    "spaceType": "org.example.bucket",
                    "skey": "main",
                    "policy": {
                        "$type": "com.atproto.memberspace.policy",
                        "publishMembers": true,
                    },
                }),
            ),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &source,
            post(
                "com.atproto.memberspace.putMembers",
                &token,
                serde_json::json!({
                    "space": own,
                    "members": [{ "did": MEMBER, "read": true, "write": false }],
                }),
            ),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &source,
            post(
                "com.atproto.space.createRecord",
                &token,
                space_record_body(&own, DID, COLLECTION, "note", "hello"),
            ),
        )
        .await,
        StatusCode::OK
    );

    let destination = deactivated_destination().await;
    let dest_token = access_jwt(&destination.jwt_secret, DID);
    let repo = export_repo(&source, &own, DID, &token).await;

    // The authority's repo cannot land before its space does.
    let (status, body) = import(&destination, "importRepo", &dest_token, repo.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "SpaceNotFound");

    let meta = export_meta(&source, &own, &token).await;
    let (status, body) = import(&destination, "importSpaceMeta", &dest_token, meta).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = import(&destination, "importRepo", &dest_token, repo).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(
        digest(&head(&destination, &own, DID).await),
        digest(&head(&source, &own, DID).await),
        "the authority's repo must arrive with the data the source published"
    );
    assert_eq!(
        stored_record(&destination, &own, MEMBER_COLLECTION, MEMBER).await,
        stored_record(&source, &own, MEMBER_COLLECTION, MEMBER).await,
    );
    assert_eq!(
        oplog_len(&destination, &own).await,
        1,
        "the member record is published by a commit of its own, not taken from the archive"
    );
    let space_of = |state: &CoreState| {
        let state = state.clone();
        let own = own.clone();
        async move {
            let row = crate::db::spaces::get_space(&state.db, &own)
                .await
                .unwrap()
                .unwrap();
            let members = crate::db::spaces::all_members(&state.db, &own)
                .await
                .unwrap()
                .into_iter()
                .map(|m| (m.member_did, m.can_read, m.can_write))
                .collect::<Vec<_>>();
            let writers = crate::db::space_meta::all_writers(&state.db, &own)
                .await
                .unwrap();
            (row.policy, members, writers)
        }
    };
    let (source_space, dest_space) = (space_of(&source).await, space_of(&destination).await);
    assert_eq!(dest_space, source_space);
    assert_eq!(dest_space.1.len(), 1, "the member list came across");
    assert_eq!(
        dest_space.2.len(),
        1,
        "the authority's writer entry came across"
    );
}

/// `createSpace` on `source` for the authority's own memberspace under `policy`, with `MEMBER`
/// on its list as `access`, and one ordinary record.
async fn seed_own_memberspace(
    source: &CoreState,
    token: &str,
    policy: serde_json::Value,
    access: serde_json::Value,
) -> String {
    let own = format!("at:space/{DID}/org.example.bucket/main");
    let create = serde_json::json!({
        "spaceType": "org.example.bucket",
        "skey": "main",
        "policy": policy,
    });
    let calls = [
        ("com.atproto.space.createSpace", create),
        (
            "com.atproto.memberspace.putMembers",
            members_body(&own, access),
        ),
        (
            "com.atproto.space.createRecord",
            space_record_body(&own, DID, COLLECTION, "note", "hello"),
        ),
    ];
    for (method, body) in calls {
        assert_eq!(
            send(source, post(method, token, body)).await,
            StatusCode::OK
        );
    }
    own
}

const MEMBER: &str = "did:plc:spacelifecyclememberaaa";

fn members_body(space: &str, access: serde_json::Value) -> serde_json::Value {
    let mut member = access;
    member["did"] = MEMBER.into();
    serde_json::json!({ "space": space, "members": [member] })
}

fn member_policy(public_read: bool, publish: bool) -> serde_json::Value {
    serde_json::json!({
        "$type": "com.atproto.memberspace.policy",
        "publicRead": public_read,
        "publishPolicy": publish,
        "publishMembers": publish,
    })
}

/// The archive's policy and member records are not taken. The authority's repo gets them from
/// the configuration `importSpaceMeta` stored, so an archive exported after the configuration
/// changed on the source cannot leave the published records disagreeing with it.
#[tokio::test]
async fn import_publishes_the_imported_configuration_over_the_archives_records() {
    let source = setup().await;
    let token = access_jwt(&source.jwt_secret, DID);
    let before = serde_json::json!({ "read": true, "write": false });
    let own = seed_own_memberspace(&source, &token, member_policy(false, true), before).await;
    let meta = export_meta(&source, &own, &token).await;

    // The source's configuration moves on before its repo is exported.
    let update = serde_json::json!({ "space": own, "policy": member_policy(true, true) });
    let after = members_body(&own, serde_json::json!({ "read": true, "write": true }));
    for (method, body) in [
        ("com.atproto.space.updateSpace", update),
        ("com.atproto.memberspace.putMembers", after),
    ] {
        assert_eq!(
            send(&source, post(method, &token, body)).await,
            StatusCode::OK
        );
    }
    let repo = export_repo(&source, &own, DID, &token).await;
    let archived_policy = stored_record(&source, &own, POLICY_COLLECTION, "self").await;
    assert_eq!(archived_policy.unwrap()["policy"]["publicRead"], true);

    let destination = deactivated_destination().await;
    let dest_token = access_jwt(&destination.jwt_secret, DID);
    for (method, archive) in [("importSpaceMeta", meta), ("importRepo", repo)] {
        let (status, body) = import(&destination, method, &dest_token, archive).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
    }

    let policy = stored_record(&destination, &own, POLICY_COLLECTION, "self")
        .await
        .unwrap();
    assert_eq!(policy["policy"]["publicRead"], false);
    assert_eq!(policy, configured_policy_record(&destination, &own).await);
    assert_eq!(
        stored_record(&destination, &own, MEMBER_COLLECTION, MEMBER).await,
        Some(serde_json::json!({ "$type": MEMBER_COLLECTION, "read": true, "write": false })),
    );
    assert_eq!(
        stored_record(&destination, &own, COLLECTION, "note").await,
        stored_record(&source, &own, COLLECTION, "note").await,
        "an ordinary record arrives unchanged"
    );

    let (imported, exported) = (
        head(&destination, &own, DID).await,
        head(&source, &own, DID).await,
    );
    assert_eq!(
        digest(&imported),
        records_digest(&destination, &own).await,
        "the head covers the records the repo holds"
    );
    assert_ne!(digest(&imported), digest(&exported));
    assert_eq!(
        oplog_len(&destination, &own).await,
        2,
        "the oplog holds the two published records and nothing from the archive"
    );
}

/// An archive that carries no policy or member record still imports, and the configuration's
/// records are published into the repo.
#[tokio::test]
async fn import_publishes_configuration_records_the_archive_does_not_carry() {
    let source = setup().await;
    let token = access_jwt(&source.jwt_secret, DID);
    let access = serde_json::json!({ "read": true, "write": false });
    let own = seed_own_memberspace(&source, &token, member_policy(false, false), access).await;
    let repo = export_repo(&source, &own, DID, &token).await;
    assert_eq!(records_digest(&source, &own).await, {
        let mut note = crypto::LtHash::new();
        let index = crate::db::space_repos::list_record_index(&source.db, &own, DID)
            .await
            .unwrap();
        assert_eq!(
            index.len(),
            1,
            "the archive holds the ordinary record alone"
        );
        note.add(&crypto::format_set_hash_element(
            COLLECTION,
            "note",
            &index[0].2,
        ));
        note.digest()
    });

    // Publishing turns on after the repo was exported, before the meta is.
    let update = serde_json::json!({ "space": own, "policy": member_policy(false, true) });
    assert_eq!(
        send(
            &source,
            post("com.atproto.space.updateSpace", &token, update)
        )
        .await,
        StatusCode::OK
    );
    let meta = export_meta(&source, &own, &token).await;

    let destination = deactivated_destination().await;
    let dest_token = access_jwt(&destination.jwt_secret, DID);
    for (method, archive) in [("importSpaceMeta", meta), ("importRepo", repo)] {
        let (status, body) = import(&destination, method, &dest_token, archive).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
    }

    assert_eq!(
        stored_record(&destination, &own, POLICY_COLLECTION, "self").await,
        Some(configured_policy_record(&destination, &own).await),
    );
    assert!(stored_record(&destination, &own, MEMBER_COLLECTION, MEMBER)
        .await
        .is_some());
    assert_eq!(
        digest(&head(&destination, &own, DID).await),
        digest(&head(&source, &own, DID).await),
        "the import publishes the records an ordinary policy write does"
    );
    assert_eq!(oplog_len(&destination, &own).await, 2);
}

/// Only a space's host writes the published collections, so a member's archive that carries
/// one loses it on import, and nothing is published in its place.
#[tokio::test]
async fn import_leaves_published_collections_out_of_a_members_repo() {
    let source = setup().await;
    let token = scoped_access_jwt(&source.jwt_secret, DID, GRANT);
    assert_eq!(
        send(
            &source,
            post(
                "com.atproto.space.createRecord",
                &token,
                create_body("kept", "x")
            )
        )
        .await,
        StatusCode::OK
    );
    // No route writes this collection, so it is planted through the policy module's entry.
    let space = parse_space_ref(SPACE).unwrap();
    let planted = crate::space_record_write::SpaceWriteOp {
        action: crate::space_record_write::SpaceWriteAction::Put,
        collection: POLICY_COLLECTION.to_string(),
        rkey: "self".to_string(),
        value: Some(serde_json::json!({ "$type": POLICY_COLLECTION, "policy": {} })),
    };
    let mut tx = source.db.begin().await.unwrap();
    crate::space_record_write::apply_space_writes_in_tx(&source, &mut tx, &space, DID, &[planted])
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let destination = deactivated_destination().await;
    let full = access_jwt(&destination.jwt_secret, DID);
    let (status, body) = migrate(&source, &destination, &full).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let index = crate::db::space_repos::list_record_index(&destination.db, SPACE, DID)
        .await
        .unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].1, "kept");
    let imported = head(&destination, SPACE, DID).await;
    assert_eq!(digest(&imported), records_digest(&destination, SPACE).await);
    assert_ne!(digest(&imported), digest(&head(&source, SPACE, DID).await));
    assert_eq!(oplog_len(&destination, SPACE).await, 0);
}

/// An operator takedown of the space (ADR-0035) stops serving it, and an export is serving: the
/// authority's own `exportSpaceMeta` and `getRepo` answer `SpaceNotFound` until it is lifted.
#[tokio::test]
async fn a_space_takedown_blocks_the_authoritys_export() {
    let own = format!("at:space/{DID}/org.example.bucket/main");
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    create_own_space(&state, &token).await;
    send(
        &state,
        post(
            "com.atproto.space.createRecord",
            &token,
            space_record_body(&own, DID, COLLECTION, "note", "hello"),
        ),
    )
    .await;
    crate::db::spaces::set_space_takedown(&state.db, &own, true)
        .await
        .unwrap();
    for path in [
        format!("com.atproto.space.exportSpaceMeta?space={own}"),
        format!("com.atproto.space.getRepo?space={own}&repo={DID}"),
    ] {
        let response = crate::test_support::test_app(state.clone())
            .oneshot(get(&path, &token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            body_json(response).await["error"],
            "SpaceNotFound",
            "{path}"
        );
    }
}

// ── repo lifecycle ───────────────────────────────────────────────────────────

/// A space anchored on the writer's own DID must already exist: a repo is created implicitly by
/// its first write, but the space is not. Only `createSpace` makes it, after which the same
/// write lands.
#[tokio::test]
async fn writing_into_an_uncreated_own_space_is_refused() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    let own_space = format!("at:space/{DID}/org.example.bucket/main");
    let write = || {
        post(
            "com.atproto.space.createRecord",
            &token,
            space_record_body(&own_space, DID, COLLECTION, "a", "x"),
        )
    };

    let (status, body) = crate::test_support::send(&state, write()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "SpaceNotFound");
    assert!(
        crate::db::spaces::get_space(&state.db, &own_space)
            .await
            .unwrap()
            .is_none(),
        "the refused write must not record the space"
    );

    create_own_space(&state, &token).await;
    assert_eq!(send(&state, write()).await, StatusCode::OK);
}

/// Every repo read, for `space`/`DID`, paired with a label for failure messages.
fn repo_reads(space: &str) -> Vec<(&'static str, String)> {
    let q = format!("space={space}&repo={DID}");
    vec![
        ("getRepo", format!("com.atproto.space.getRepo?{q}")),
        (
            "getLatestCommit",
            format!("com.atproto.space.getLatestCommit?{q}"),
        ),
        (
            "listRecords",
            format!("com.atproto.space.listRecords?{q}&collection={COLLECTION}"),
        ),
        ("listRepoOps", format!("com.atproto.space.listRepoOps?{q}")),
    ]
}

/// Deleting the last record leaves an empty repo, not a missing one: every repo read answers
/// as for an empty repo, the commit sits at the empty-set digest, and the space stays in
/// `listSpaces`.
#[tokio::test]
async fn deleting_the_last_record_leaves_an_empty_repo() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    let write = || {
        post(
            "com.atproto.space.createRecord",
            &token,
            create_body("a", "x"),
        )
    };
    assert_eq!(send(&state, write()).await, StatusCode::OK);
    assert_eq!(
        send(
            &state,
            post(
                "com.atproto.space.deleteRecord",
                &token,
                serde_json::json!({
                    "space": SPACE, "repo": DID, "collection": COLLECTION, "rkey": "a",
                }),
            ),
        )
        .await,
        StatusCode::OK
    );

    for (label, uri) in repo_reads(SPACE) {
        // Status only: getRepo answers a STAR archive, not JSON.
        let response = crate::test_support::test_app(state.clone())
            .oneshot(get(&uri, &token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{label}");
    }
    let (_, commit) = crate::test_support::send(
        &state,
        get(
            &format!("com.atproto.space.getLatestCommit?space={SPACE}&repo={DID}"),
            &token,
        ),
    )
    .await;
    assert_eq!(
        commit["commit"]["data"],
        crate::views::lex_bytes(&crypto::LtHash::new().digest()),
        "{commit}"
    );
    let (_, records) = crate::test_support::send(
        &state,
        get(
            &format!(
                "com.atproto.space.listRecords?space={SPACE}&repo={DID}&collection={COLLECTION}"
            ),
            &token,
        ),
    )
    .await;
    assert_eq!(records["records"], serde_json::json!([]), "{records}");
    let (status, body) =
        crate::test_support::send(&state, get("com.atproto.space.listSpaces", &token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.to_string().contains(SPACE), "{body}");

    // The next write lands on the same repo, at a later rev.
    let before = commit["commit"]["rev"].as_str().unwrap().to_string();
    assert_eq!(send(&state, write()).await, StatusCode::OK);
    let rev = crate::db::space_repos::get_repo(&state.db, SPACE, DID)
        .await
        .unwrap()
        .unwrap()
        .rev;
    assert!(rev > before);
}

/// What an app does before its first read of a space it creates: `createSpace` under a private
/// memberspace policy that publishes nothing (so the authority's repo holds no record),
/// `getDelegationToken`, then `authorizeSpaceSync` for a key of its own. Returns the state, the
/// account's session token, the space, the key, and the space credential.
async fn create_space_and_authorize() -> (CoreState, String, String, SpaceSigKey, String) {
    let state = state_with_master_key().await;
    let kp = seed_account_with_repo(&state.db, DID).await;
    let token = access_jwt(&state.jwt_secret, DID);
    let (state, token) = (&state, token.as_str());
    // The delegation token and the credential are both verified against the `#atproto` key the
    // account's DID document publishes; seeding published only its KEM key.
    let mut doc = custos_db::dids::get_did_document(&state.db, DID)
        .await
        .unwrap()
        .unwrap();
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": format!("{DID}#atproto"),
            "type": "Multikey",
            "controller": DID,
            "publicKeyMultibase": kp.key_id.0.strip_prefix("did:key:").unwrap(),
        }));
    custos_db::dids::upsert_did_document(&state.db, DID, &doc)
        .await
        .unwrap();

    let space = format!("at:space/{DID}/org.example.bucket/main");
    let (status, body) = crate::test_support::send(
        state,
        post(
            "com.atproto.space.createSpace",
            token,
            serde_json::json!({
                "spaceType": "org.example.bucket",
                "skey": "main",
                "policy": { "$type": "com.atproto.memberspace.policy" },
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = crate::test_support::send(
        state,
        get(
            &format!("com.atproto.space.getDelegationToken?space={space}"),
            token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let key = SpaceSigKey::generate();
    let authorize = Request::builder()
        .method(http::Method::POST)
        .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "space": space,
                "credentialKey": key.key_id(),
                "delegationToken": body["token"],
            })
            .to_string(),
        ))
        .unwrap();
    let (status, body) = crate::test_support::send(state, authorize).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let credential = body["credential"].as_str().unwrap().to_string();
    (state.clone(), token.to_string(), space, key, credential)
}

/// A GET of `DID`'s repo under a space credential, asking for a MAC when `accept` is given.
fn credential_get(
    path: &str,
    key: &SpaceSigKey,
    credential: &str,
    accept: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(http::Method::GET)
        .uri(format!("/xrpc/{path}"));
    let headers = b.headers_mut().unwrap();
    headers.extend(key.credential_headers(credential, DID));
    if let Some(accept) = accept {
        headers.insert("accept-signature", accept.parse().unwrap());
    }
    b.body(Body::empty()).unwrap()
}

/// An app's first read of a space it has just created, before the account has written to it:
/// `listRecords` for one collection, metadata only, one row, under the space credential. The
/// reference PDS answers an empty page, and an app that gets an error here stops.
#[tokio::test]
async fn the_first_list_records_after_create_space_is_an_empty_page() {
    let (state, _, space, key, credential) = create_space_and_authorize().await;
    assert!(crate::db::space_repos::get_repo(&state.db, &space, DID)
        .await
        .unwrap()
        .is_none());

    let (status, body) = crate::test_support::send(
        &state,
        credential_get(
            &format!(
                "com.atproto.space.listRecords?collection={COLLECTION}&excludeValues=true\
&limit=1&repo={DID}&space={space}"
            ),
            &key,
            &credential,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!({ "records": [] }));
}

/// Every repo read of a repo never written to, under the account's own session and under a
/// space credential: the reference PDS's answers. A list is empty, one item is not found, and
/// a commit has no repo to describe (`views::load_repo`).
#[tokio::test]
async fn reads_of_an_unwritten_repo_answer_as_the_reference_does() {
    use crypto::http_signature::{format_mac_request, MacProfile};

    let (state, token, space, key, credential) = create_space_and_authorize().await;
    let doc = custos_db::dids::get_did_document(&state.db, DID)
        .await
        .unwrap()
        .unwrap();
    let kem_key = custos_core::kem::published_kem_key(&doc).unwrap().0;

    let q = format!("space={space}&repo={DID}");
    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let empty = |field: &str| (StatusCode::OK, serde_json::json!({ field: [] }));
    let error = |name: &'static str| (StatusCode::BAD_REQUEST, serde_json::json!(name));
    // The method, its query, the MAC profile a credential read must ask for, and the answer:
    // a whole 200 body, or a 400's error name.
    let table = [
        ("listRecords", q.clone(), None, empty("records")),
        ("listBlobs", q.clone(), None, empty("cids")),
        (
            "getBlob",
            format!("{q}&cid={CID}"),
            None,
            error("BlobNotFound"),
        ),
        (
            "getRecord",
            format!("{q}&collection={COLLECTION}&rkey=a"),
            Some(MacProfile::Record),
            error("RecordNotFound"),
        ),
        (
            "getLatestCommit",
            q.clone(),
            Some(MacProfile::Commit),
            error("RepoNotFound"),
        ),
        (
            "listRepoOps",
            q.clone(),
            Some(MacProfile::Commit),
            error("RepoNotFound"),
        ),
        (
            "getRepo",
            q.clone(),
            Some(MacProfile::Commit),
            error("RepoNotFound"),
        ),
    ];

    for (method, query, profile, (want_status, want)) in table {
        let path = format!("com.atproto.space.{method}?{query}");
        let accept = profile.map(|profile| {
            let (key_share, _) = crypto::space_mac_encapsulate(&kem_key).unwrap();
            format_mac_request(profile, &key_share).unwrap()
        });
        let requests = [
            ("session", get(&path, &token)),
            (
                "credential",
                credential_get(&path, &key, &credential, accept.as_deref()),
            ),
        ];
        for (caller, request) in requests {
            let (status, body) = crate::test_support::send(&state, request).await;
            assert_eq!(status, want_status, "{method} by {caller}: {body}");
            let got = if status == StatusCode::OK {
                &body
            } else {
                &body["error"]
            };
            assert_eq!(*got, want, "{method} by {caller}: {body}");
        }
    }
}

/// On the authority's side, an emptied repo stays in the writer set `listWriters` answers, as a
/// `repoWrite` at the empty-set digest.
#[tokio::test]
async fn an_emptied_repo_stays_in_the_authority_writer_set() {
    let state = setup().await;
    let token = access_jwt(&state.jwt_secret, DID);
    let own_space = format!("at:space/{DID}/org.example.bucket/main");
    create_own_space(&state, &token).await;
    let writers = || crate::db::space_notify::list_writers(&state.db, &own_space, None, 10);

    assert_eq!(
        send(
            &state,
            post(
                "com.atproto.space.createRecord",
                &token,
                space_record_body(&own_space, DID, COLLECTION, "a", "x"),
            ),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(writers().await.unwrap().len(), 1, "precondition");

    assert_eq!(
        send(
            &state,
            post(
                "com.atproto.space.deleteRecord",
                &token,
                serde_json::json!({
                    "space": own_space, "repo": DID, "collection": COLLECTION, "rkey": "a",
                }),
            ),
        )
        .await,
        StatusCode::OK
    );
    let writers = writers().await.unwrap();
    assert_eq!(writers.len(), 1);
    assert!(!writers[0].removed);
    assert_eq!(writers[0].hash, crypto::LtHash::new().digest());
}
