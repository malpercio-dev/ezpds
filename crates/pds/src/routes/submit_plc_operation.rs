// pattern: Imperative Shell

//! `POST /xrpc/com.atproto.identity.submitPlcOperation` — full-access-authed.
//!
//! Validates a signed PLC operation and POSTs it to plc.directory, repointing the authenticated
//! account's DID; after a successful submit the locally-cached DID document is refreshed.
//! Validation before submit: the operation must be signed by one of the DID's CURRENT rotation
//! keys (fetched from plc.directory), must chain onto the current head via `prev`, and must keep
//! publishing the account's active Spaces KEM key when it holds one (`IncorrectKemKey` otherwise;
//! ADR-0043). An omitted key is refused like a replaced one.
//!
//! Provided for interop (ADR-0002): the wallet-authorized path POSTs its own operations to
//! plc.directory directly and does not route them here. Guarded by
//! `identity::plc::ensure_did_plc` like its siblings (an explicit "not a did:plc" 400 for a
//! `did:web` account — see `request_plc_operation_signature`).

use axum::{extract::State, response::Json};
use serde::{Deserialize, Serialize};

use common::{ApiError, ApiResultExt, ErrorCode};

use crate::app::AppState;
use custos_core::auth::extractors::AuthenticatedUser;
use custos_core::auth::jwt::AuthScope;
use custos_core::auth::oauth_scopes;
use custos_core::identity::plc::{
    build_did_document_from_op, ensure_did_plc, fetch_current_plc_state,
};
use custos_core::lexicon::LexiconInput;
use custos_db::dids::upsert_did_document;

#[derive(Deserialize)]
pub struct SubmitPlcOperationRequest {
    operation: serde_json::Value,
}

#[derive(Serialize)]
pub struct SubmitPlcOperationResponse {}

pub async fn submit_plc_operation(
    user: AuthenticatedUser,
    State(state): State<AppState>,
    LexiconInput(request): LexiconInput<SubmitPlcOperationRequest>,
) -> Result<Json<SubmitPlcOperationResponse>, ApiError> {
    if user.scope != AuthScope::Access {
        return Err(ApiError::new(
            ErrorCode::InvalidToken,
            "full access token required",
        ));
    }
    oauth_scopes::require_identity(&user.scope_claim, "*")?;
    let did = &user.did;

    // PLC operations only apply to a did:plc identity — reject a did:web account explicitly here
    // rather than 404ing later on its (non-existent) plc.directory audit log.
    ensure_did_plc(did)?;

    let operation_str = serde_json::to_string(&request.operation).map_err(|e| {
        tracing::error!(error = %e, "failed to serialize submitted operation");
        ApiError::new(ErrorCode::InvalidRequest, "operation is not valid JSON")
    })?;

    // The operation must be authorized by, and chain onto, the DID's CURRENT PLC state.
    let current =
        fetch_current_plc_state(&state.http_client, &state.config.plc_directory_url, did).await?;
    let authorized_keys: Vec<crypto::DidKeyUri> = current
        .rotation_keys
        .iter()
        .cloned()
        .map(crypto::DidKeyUri)
        .collect();

    let verified = crypto::verify_plc_operation(&operation_str, &authorized_keys).map_err(|e| {
        tracing::warn!(error = %e, did = %did, "submitted PLC operation failed verification");
        ApiError::new(
            ErrorCode::InvalidRequest,
            "operation is not signed by a current rotation key",
        )
    })?;
    if verified.prev.as_deref() != Some(current.cid.as_str()) {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "operation does not chain onto the current PLC head (prev mismatch)",
        ));
    }

    // Without the held key in the DID document no syncer can verify this account's space writes.
    let held_kem_key = custos_db::kem_keys::get_active_kem_key(&state.db, did)
        .await
        .or_internal_as("failed to load KEM key", "failed to load KEM key")?;
    if let Some(held) = held_kem_key {
        let named = verified
            .verification_methods
            .get(custos_core::kem::KEM_VERIFICATION_METHOD_ID);
        if named != Some(&held.key_id) {
            return Err(ApiError::new(
                ErrorCode::IncorrectKemKey,
                "Incorrect KEM key",
            ));
        }
    }

    custos_core::identity::genesis::post_to_plc_directory(
        &state.http_client,
        &state.config.plc_directory_url,
        did,
        &operation_str,
    )
    .await?;

    // Refresh the cached DID document so local reads (e.g. getSession) reflect the new state.
    // The PLC directory is the source of truth; a cache-update failure is logged, not fatal.
    match build_did_document_from_op(
        did,
        &verified.verification_methods,
        &verified.also_known_as,
        &verified.services,
    ) {
        Ok(doc) => {
            if let Err(e) = upsert_did_document(&state.db, did, &doc).await {
                tracing::warn!(error = %e, did = %did, "failed to refresh cached DID document after submitPlcOperation (non-fatal)");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, did = %did, "submitted operation had no renderable DID document; cache left unchanged");
        }
    }

    // Announce the identity change on the firehose so relays and AppViews re-resolve this DID's
    // document — its `#atproto` signing key, handle, or PDS endpoint may all have changed. A PLC
    // operation that changes the signing key (e.g. an account migrating in) is invisible to
    // consumers without this: `#account`/`#commit` frames update repo data, but only `#identity`
    // makes a consumer re-resolve the key, so they keep verifying service auth against the old key
    // and routing to the old PDS. The handle is passed as `None` ("identity changed, re-resolve")
    // — the same signal `repo_key_rotation` emits. Best-effort: the operation is already durable at
    // the PLC directory, so an emit failure must not fail the request.
    if let Err(e) = state.firehose.emit_identity(did.to_string(), None).await {
        tracing::warn!(error = %e, did = %did, "failed to emit #identity after submitPlcOperation (non-fatal)");
    }

    Ok(Json(SubmitPlcOperationResponse {}))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::http::StatusCode;
    use tower::ServiceExt;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    use crate::app::{app, test_state_with_plc_url, AppState};
    use crate::routes::test_utils::{
        access_jwt, body_json, insert_account_with_email, post_req as shared_post_req,
        seed_kem_key, wrapped_test_key,
    };

    const URI: &str = "/xrpc/com.atproto.identity.submitPlcOperation";

    async fn state_with_plc(plc_uri: String) -> AppState {
        test_state_with_plc_url(plc_uri).await
    }

    /// Mount an audit log whose head op authorizes `rotation_key_id` and has CID `head_cid`.
    async fn mount_audit_log(
        server: &MockServer,
        did: &str,
        rotation_key_id: &str,
        head_cid: &str,
    ) {
        let log = serde_json::json!([{
            "did": did,
            "cid": head_cid,
            "createdAt": "2026-07-02T00:00:00Z",
            "nullified": false,
            "operation": {
                "type": "plc_operation",
                "prev": null,
                "rotationKeys": [rotation_key_id],
                "verificationMethods": { "atproto": rotation_key_id },
                "alsoKnownAs": ["at://alice.example.com"],
                "services": {
                    "atproto_pds": {
                        "type": "AtprotoPersonalDataServer",
                        "endpoint": "https://old.example.com"
                    }
                }
            }
        }]);
        Mock::given(method("GET"))
            .and(path(format!("/{did}/log/audit")))
            .respond_with(ResponseTemplate::new(200).set_body_json(log))
            .mount(server)
            .await;
    }

    /// Build a signed rotation op chained on `prev`, signed by `kp`, moving the PDS endpoint.
    fn build_op(kp: &crypto::P256Keypair, prev: &str, endpoint: &str) -> serde_json::Value {
        build_op_with_kem(kp, prev, endpoint, None)
    }

    /// [`build_op`], publishing `kem_key_id` as `verificationMethods.atproto_kem` when given.
    fn build_op_with_kem(
        kp: &crypto::P256Keypair,
        prev: &str,
        endpoint: &str,
        kem_key_id: Option<&str>,
    ) -> serde_json::Value {
        let key_id = kp.key_id.0.clone();
        let mut vms = BTreeMap::new();
        vms.insert("atproto".to_string(), key_id.clone());
        if let Some(kem_key_id) = kem_key_id {
            vms.insert("atproto_kem".to_string(), kem_key_id.to_string());
        }
        let mut services = BTreeMap::new();
        services.insert(
            "atproto_pds".to_string(),
            crypto::PlcService {
                service_type: "AtprotoPersonalDataServer".to_string(),
                endpoint: endpoint.to_string(),
            },
        );
        let pk: [u8; 32] = *kp.private_key_bytes;
        let signer = repo_engine::CommitSigner::from_bytes(&pk).unwrap();
        let signed = crypto::build_did_plc_rotation_op(
            prev,
            vec![key_id],
            vms,
            vec!["at://alice.example.com".to_string()],
            services,
            |bytes| Ok(signer.sign(bytes)),
        )
        .unwrap();
        serde_json::from_str(&signed.signed_op_json).unwrap()
    }

    fn post_req(
        jwt: Option<&str>,
        body: serde_json::Value,
    ) -> axum::http::Request<axum::body::Body> {
        shared_post_req(URI, jwt, Some(body))
    }

    /// The account here holds no KEM key, so the op needs no `atproto_kem`.
    #[tokio::test]
    async fn submits_valid_operation_and_refreshes_cache() {
        let plc = MockServer::start().await;
        let did = "did:plc:submitplc111111111111111";
        let kp = crypto::generate_p256_keypair().unwrap();
        mount_audit_log(&plc, did, &kp.key_id.0, "bafyCurrentHead").await;
        Mock::given(method("POST"))
            .and(path(format!("/{did}")))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&plc)
            .await;

        let state = state_with_plc(plc.uri()).await;
        let db = state.db.clone();
        let mut rx = state.firehose.subscribe();
        let op = build_op(&kp, "bafyCurrentHead", "https://new.example.com");
        let jwt = access_jwt(&[0x42u8; 32], did);

        let response = app(state)
            .oneshot(post_req(Some(&jwt), serde_json::json!({ "operation": op })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Cache reflects the submitted op's new PDS endpoint.
        let doc: Option<String> =
            sqlx::query_scalar("SELECT document FROM did_documents WHERE did = ?")
                .bind(did)
                .fetch_optional(&db)
                .await
                .unwrap();
        let doc: serde_json::Value = serde_json::from_str(&doc.expect("did doc cached")).unwrap();
        assert_eq!(
            doc["service"][0]["serviceEndpoint"],
            "https://new.example.com"
        );

        // The identity change is announced on the firehose so relays/AppViews re-resolve the new
        // key/handle/PDS — without this, a key-changing migration op stays invisible to consumers.
        let custos_core::firehose::FirehoseEvent::Identity(identity) = rx.try_recv().unwrap()
        else {
            panic!("expected an #identity firehose event after submitPlcOperation");
        };
        assert_eq!(identity.did, did);
        // plc mock's `.expect(1)` verifies the POST happened on drop.
    }

    #[tokio::test]
    async fn wrong_prev_rejected_without_submitting() {
        let plc = MockServer::start().await;
        let did = "did:plc:submitplc222222222222222";
        let kp = crypto::generate_p256_keypair().unwrap();
        mount_audit_log(&plc, did, &kp.key_id.0, "bafyCurrentHead").await;
        // No POST mock mounted: a submit attempt would 404, but we expect prev-check to reject first.

        let state = state_with_plc(plc.uri()).await;
        let op = build_op(&kp, "bafyStalePrev", "https://new.example.com");
        let jwt = access_jwt(&[0x42u8; 32], did);

        let response = app(state)
            .oneshot(post_req(Some(&jwt), serde_json::json!({ "operation": op })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn unauthorized_signer_rejected() {
        let plc = MockServer::start().await;
        let did = "did:plc:submitplc333333333333333";
        let authorized = crypto::generate_p256_keypair().unwrap();
        let attacker = crypto::generate_p256_keypair().unwrap();
        // Audit log authorizes `authorized`, but the op is signed by `attacker`.
        mount_audit_log(&plc, did, &authorized.key_id.0, "bafyCurrentHead").await;

        let state = state_with_plc(plc.uri()).await;
        let op = build_op(&attacker, "bafyCurrentHead", "https://new.example.com");
        let jwt = access_jwt(&[0x42u8; 32], did);

        let response = app(state)
            .oneshot(post_req(Some(&jwt), serde_json::json!({ "operation": op })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// A did:web account gets an explicit "not a did:plc" 400 up front, before any plc.directory
    /// round trip.
    #[tokio::test]
    async fn did_web_account_rejected() {
        let plc = MockServer::start().await;
        // No audit-log mock: any plc.directory GET would 404, proving the guard short-circuits.
        let state = state_with_plc(plc.uri()).await;
        let did = "did:web:malpercio.dev";
        let jwt = access_jwt(&[0x42u8; 32], did);

        let response = app(state)
            .oneshot(post_req(Some(&jwt), serde_json::json!({ "operation": {} })))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Submit an op for an account holding an active KEM key; `named` builds the op's
    /// `atproto_kem` from the held key id. `expect_submit` mounts the plc.directory POST mock.
    async fn submit_for_kem_account(
        did: &str,
        named: impl FnOnce(&str) -> Option<String>,
        expect_submit: bool,
    ) -> axum::response::Response {
        let plc = MockServer::start().await;
        let kp = crypto::generate_p256_keypair().unwrap();
        mount_audit_log(&plc, did, &kp.key_id.0, "bafyCurrentHead").await;
        if expect_submit {
            Mock::given(method("POST"))
                .and(path(format!("/{did}")))
                .respond_with(ResponseTemplate::new(200))
                .expect(1)
                .mount(&plc)
                .await;
        }
        // Otherwise no POST mock is mounted: an attempted submit would 404 and fail the 400 check.

        let state = state_with_plc(plc.uri()).await;
        insert_account_with_email(&state.db, did, "kem@example.com").await;
        let held = seed_kem_key(&state.db, did).await;
        let op = build_op_with_kem(
            &kp,
            "bafyCurrentHead",
            "https://new.example.com",
            named(&held.key_id).as_deref(),
        );
        let jwt = access_jwt(&[0x42u8; 32], did);

        app(state)
            .oneshot(post_req(Some(&jwt), serde_json::json!({ "operation": op })))
            .await
            .unwrap()
    }

    async fn assert_incorrect_kem_key(response: axum::response::Response) {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_json(response).await,
            serde_json::json!({ "error": "IncorrectKemKey", "message": "Incorrect KEM key" })
        );
    }

    #[tokio::test]
    async fn op_omitting_held_kem_key_rejected_without_submitting() {
        let response =
            submit_for_kem_account("did:plc:submitplc444444444444444", |_| None, false).await;
        assert_incorrect_kem_key(response).await;
    }

    #[tokio::test]
    async fn op_replacing_held_kem_key_rejected_without_submitting() {
        let (_, other) = wrapped_test_key();
        let response = submit_for_kem_account(
            "did:plc:submitplc555555555555555",
            |_| Some(other.key_id),
            false,
        )
        .await;
        assert_incorrect_kem_key(response).await;
    }

    #[tokio::test]
    async fn op_keeping_held_kem_key_submitted() {
        let response = submit_for_kem_account(
            "did:plc:submitplc666666666666666",
            |held| Some(held.to_string()),
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}
