pub mod agent_assertion;
pub mod dpop;
pub mod extractors;
pub mod guards;
pub mod issuer_trust;
pub mod jwks;
pub mod jwt;
pub mod oauth_client_resolution;
pub mod oauth_resource;
pub mod oauth_scopes;
pub mod password;
pub mod permission_sets;
pub mod rate_limit;
pub mod service_auth;
pub mod signed_proof;
pub mod signing_key;
pub use common::token;
pub mod validation;

pub mod bearer;
pub use bearer::extract_bearer_token;

// Re-export the public API so callers don't need to know the internal layout.
pub use agent_assertion::{new_claim_poll_tracker, ClaimPollTracker};
pub use dpop::{
    dpop_nonce_header, validate_dpop_for_par, validate_dpop_for_token_endpoint, DpopNonceRotator,
    DpopNonces, DpopTokenEndpointError, DPOP_NONCE_HEADER,
};
pub use extractors::{authenticate_access, AuthenticatedUser};
pub use jwt::AuthScope;
pub use permission_sets::{new_permission_set_cache, PermissionSetCache};
pub use signing_key::{
    load_or_create_iroh_secret_key, load_or_create_jwt_secret, load_or_create_oauth_signing_key,
    OAuthSigningKey,
};

// Test-only: make private helpers visible to the test module below (which uses `use super::*`).
#[cfg(test)]
pub(super) use dpop::jwk_thumbprint;

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use p256::ecdsa::{signature::Signer, Signature};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::EncodePrivateKey;
    use serde::Serialize;
    use tower::ServiceExt;

    use crate::test_support;
    use crate::test_support::test_state;
    use crate::CoreState;

    // ── Test token helpers ────────────────────────────────────────────────────

    /// Claims struct for minting test JWTs.
    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        aud: String,
        exp: u64,
        scope: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cnf: Option<serde_json::Value>,
    }

    /// Mint a valid HS256 JWT using the given secret.
    fn mint_token(
        sub: &str,
        scope: &str,
        exp_offset_secs: i64,
        secret: &[u8; 32],
        cnf: Option<serde_json::Value>,
    ) -> String {
        let exp = (crate::time::unix_now_secs() + exp_offset_secs) as u64;
        let claims = TestClaims {
            sub: sub.to_owned(),
            aud: "did:plc:test".to_owned(),
            exp,
            scope: scope.to_owned(),
            cnf,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(secret),
        )
        .unwrap()
    }

    // ── DPoP test helpers ─────────────────────────────────────────────────────

    /// A fixed access-token literal for negative-path DPoP tests that need *an* `ath` claim but
    /// fail before it is ever checked (wrong key, wrong htm/htu, wrong signature) — the request's
    /// actual `Authorization` token doesn't have to match it.
    const DUMMY_ACCESS_TOKEN: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJpc3MiOiJodHRwczovL3Rlc3QuZXhhbXBsZS5jb20iLCJqdGkiOiIxMjM0NTY3OC1hYmNkLWVmZ2gtaWprbCIsInN1YiI6ImRpZDpwbGM6YWxpY2UiLCJhdWQiOiJodHRwczovL3Rlc3QuZXhhbXBsZS5jb20iLCJpYXQiOjE2NzcwMDAwMDAsImV4cCI6MTY3NzAwMzAwMCwic2NvcGUiOiJjb20uYXRwcm90by5hY2Nlc3MiLCJjbmYiOnsianRrIjoiMTIzNDU2Nzg5MCJ9fQ.signature";

    // ── Minimal test router ───────────────────────────────────────────────────

    fn protected_app(state: CoreState) -> Router {
        Router::new()
            .route(
                "/protected",
                get(|user: AuthenticatedUser| async move {
                    format!("did={} scope={:?}", user.did, user.scope)
                }),
            )
            .with_state(state)
    }

    async fn get_protected(app: Router, token: Option<&str>) -> axum::response::Response {
        let mut builder = Request::builder().uri("/protected");
        if let Some(t) = token {
            builder = builder.header("Authorization", format!("Bearer {t}"));
        }
        app.oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn json_body(resp: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    // ── Missing / malformed Authorization header ──────────────────────────────

    #[tokio::test]
    async fn missing_auth_header_returns_401_authentication_required() {
        let state = test_state().await;
        let resp = get_protected(protected_app(state), None).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "AUTHENTICATION_REQUIRED");
    }

    #[tokio::test]
    async fn bearer_prefix_missing_returns_401_authentication_required() {
        let state = test_state().await;
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", "Token abc123")
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "AUTHENTICATION_REQUIRED");
    }

    // ── Malformed / invalid token ─────────────────────────────────────────────

    #[tokio::test]
    async fn malformed_token_returns_401_invalid_token() {
        let state = test_state().await;
        let resp = get_protected(protected_app(state), Some("not.a.jwt")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn wrong_signature_returns_401_invalid_token() {
        let state = test_state().await;
        let token = mint_token(
            "did:plc:user",
            "com.atproto.access",
            3600,
            &[0xFFu8; 32],
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── Expired token ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn expired_token_returns_401_token_expired() {
        let state = test_state().await;
        let secret = state.jwt_secret;
        let token = mint_token("did:plc:user", "com.atproto.access", -1, &secret, None);
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "TOKEN_EXPIRED");
    }

    // ── Valid access tokens ───────────────────────────────────────────────────

    #[tokio::test]
    async fn valid_access_token_extracts_did_and_scope() {
        let state = test_state().await;
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("did=did:plc:alice"));
        assert!(text.contains("scope=Access"));
    }

    /// A refresh token is a credential for `refreshSession` alone, so the access seam refuses
    /// it however well-formed and correctly signed it is.
    #[tokio::test]
    async fn refresh_scoped_token_returns_401_invalid_token() {
        let state = test_state().await;
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.refresh",
            3600,
            &state.jwt_secret,
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn valid_app_pass_token_extracts_app_pass_scope() {
        let state = test_state().await;
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.appPass",
            3600,
            &state.jwt_secret,
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("scope=AppPass"));
    }

    // ── Unknown scope ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn unknown_scope_returns_401_invalid_token() {
        let state = test_state().await;
        let token = mint_token(
            "did:plc:user",
            "com.example.unknown",
            3600,
            &state.jwt_secret,
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── Audience validation ───────────────────────────────────────────────────

    #[tokio::test]
    async fn token_with_wrong_audience_returns_401_when_server_did_configured() {
        use std::sync::Arc;
        let base = test_state().await;
        let mut config = (*base.config).clone();
        config.server_did = Some("did:plc:server".to_string());
        let state = CoreState {
            config: Arc::new(config),
            ..base
        };

        // mint_token encodes aud = "did:plc:test" — wrong for did:plc:server
        let token = mint_token(
            "did:plc:user",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            None,
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── DPoP — downgrade prevention (RFC 9449 §7.1) ──────────────────────────

    #[tokio::test]
    async fn dpop_bound_token_without_dpop_header_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();

        // Access token has cnf.jkt → DPoP-bound.
        let token = mint_token(
            "did:plc:user",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // No DPoP header sent — must be rejected.
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_header_present_but_access_token_has_no_cnf_returns_401() {
        // Access token has no cnf claim at all. DPoP header is present with a valid
        // proof — must be rejected at the "access token missing DPoP binding" guard,
        // not earlier (the old test used "dummy.dpop.value" which failed at base64
        // decode and never reached the binding check).
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let token = mint_token(
            "did:plc:user",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            None,
        );
        let dpop_proof = dpop_key.proof(
            "GET",
            &format!("{}/protected", state.config.public_url),
            DUMMY_ACCESS_TOKEN,
        );
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("Bearer {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_cnf_present_without_jkt_returns_401() {
        // Token with cnf:{} — cnf present but no jkt field. Must be rejected before
        // any DPoP proof is considered.
        let state = test_state().await;
        let token = mint_token(
            "did:plc:user",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({})), // cnf present but empty — no jkt
        );
        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── DPoP — valid proof accepted ───────────────────────────────────────────

    #[tokio::test]
    async fn valid_dpop_bound_token_is_accepted() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();

        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // htu = public_url + path (matches how the extractor builds expected_htu)
        let htu = format!("{}/protected", state.config.public_url);
        // DPoP proof needs the ath (access token hash) claim for resource endpoint verification.
        let dpop_proof = dpop_key.proof_at("GET", &htu, &token, crate::time::unix_now_secs());

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── DPoP — signature forgery rejected ────────────────────────────────────

    #[tokio::test]
    async fn dpop_proof_with_forged_signature_returns_401() {
        let state = test_state().await;
        // Attacker's key — different from the key that signed the access token.
        let attacker_key = test_support::DpopProofKey::generate();
        let legit_key = test_support::DpopProofKey::generate();
        let thumbprint = legit_key.thumbprint();

        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // Proof is signed by attacker_key but claims legit_key's thumbprint in the header JWK.
        // The JWK in the proof header is attacker_key's public key → thumbprint mismatch.
        let htu = format!("{}/protected", state.config.public_url);
        let dpop_proof = attacker_key.proof("GET", &htu, DUMMY_ACCESS_TOKEN);

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── DPoP — individual claim validation ───────────────────────────────────

    #[tokio::test]
    async fn dpop_wrong_htm_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        let htu = format!("{}/protected", state.config.public_url);
        // htm says POST but request is GET.
        let dpop_proof = dpop_key.proof("POST", &htu, DUMMY_ACCESS_TOKEN);

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_wrong_htu_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // htu points to a different endpoint.
        let dpop_proof = dpop_key.proof(
            "GET",
            &format!("{}/other-endpoint", state.config.public_url),
            DUMMY_ACCESS_TOKEN,
        );

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_wrong_typ_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );

        let jwk = dpop_key.jwk();
        // Wrong typ — should be "dpop+jwt".
        let header = serde_json::json!({ "typ": "JWT", "alg": "ES256", "jwk": jwk });
        let payload = serde_json::json!({
            "htm": "GET",
            "htu": format!("{}/protected", state.config.public_url),
            "iat": crate::time::unix_now_secs(),
            "jti": "test-jti",
        });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let sig: Signature = dpop_key
            .signing_key()
            .sign(format!("{hdr_b64}.{pay_b64}").as_bytes());
        let dpop_proof = format!(
            "{hdr_b64}.{pay_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes().as_ref() as &[u8])
        );

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_empty_jti_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );

        let jwk = dpop_key.jwk();
        let header = serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": jwk });
        // Empty jti.
        let payload = serde_json::json!({
            "htm": "GET",
            "htu": format!("{}/protected", state.config.public_url),
            "iat": crate::time::unix_now_secs(),
            "jti": "",
        });
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let sig: Signature = dpop_key
            .signing_key()
            .sign(format!("{hdr_b64}.{pay_b64}").as_bytes());
        let dpop_proof = format!(
            "{hdr_b64}.{pay_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes().as_ref() as &[u8])
        );

        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    /// `/xrpc/protected` on the public surface with a DPoP-bound token for a fresh key, so the
    /// nonce tests see the response headers and the flat XRPC error a client sees.
    fn nonce_fixture(state: &CoreState) -> (Router, test_support::DpopProofKey, String, String) {
        let dpop_key = test_support::DpopProofKey::generate();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": dpop_key.thumbprint() })),
        );
        let routes = Router::new().route(
            "/xrpc/protected",
            get(|user: AuthenticatedUser| async move { user.did.to_string() }),
        );
        let app = crate::public_surface(routes, state).with_state(state.clone());
        let htu = format!("{}/xrpc/protected", state.config.public_url);
        (app, dpop_key, token, htu)
    }

    fn dpop_get(token: &str, proof: String) -> Request<Body> {
        Request::builder()
            .uri("/xrpc/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn dpop_response_carries_a_nonce_the_next_proof_may_replay() {
        let state = test_state().await;
        let (app, dpop_key, token, htu) = nonce_fixture(&state);

        // No nonce in the proof: still accepted, and the response hands one out.
        let resp = app
            .clone()
            .oneshot(dpop_get(&token, dpop_key.proof("GET", &htu, &token)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let nonce = resp.headers()["dpop-nonce"].to_str().unwrap().to_string();
        assert!(state.dpop_nonces.validate(&nonce));

        let replay = dpop_key.proof_with_nonce("GET", &htu, &token, &nonce);
        let resp = app.oneshot(dpop_get(&token, replay)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("dpop-nonce"));
    }

    #[tokio::test]
    async fn dpop_proof_with_unknown_nonce_gets_use_dpop_nonce_challenge() {
        let state = test_state().await;
        let (app, dpop_key, token, htu) = nonce_fixture(&state);

        let proof = dpop_key.proof_with_nonce("GET", &htu, &token, "not-a-server-nonce");
        let resp = app.oneshot(dpop_get(&token, proof)).await.unwrap();

        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("DPoP "), "{challenge}");
        assert!(
            challenge.contains(r#"error="use_dpop_nonce""#),
            "{challenge}"
        );
        let fresh = resp.headers()["dpop-nonce"].to_str().unwrap().to_string();
        assert!(state.dpop_nonces.validate(&fresh));
        assert_eq!(json_body(resp).await["error"], "use_dpop_nonce");
    }

    #[tokio::test]
    async fn dpop_error_response_carries_a_nonce_and_plain_bearer_gets_none() {
        let state = test_state().await;
        let (app, dpop_key, token, htu) = nonce_fixture(&state);

        // A DPoP request that fails authentication (wrong method in the proof).
        let resp = app
            .clone()
            .oneshot(dpop_get(&token, dpop_key.proof("POST", &htu, &token)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key("dpop-nonce"));

        // No proof header on the request: no nonce on the response.
        let bearer = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            None,
        );
        let req = Request::builder()
            .uri("/xrpc/protected")
            .header("Authorization", format!("Bearer {bearer}"))
            .header("origin", "https://client.example")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("dpop-nonce"));
        // A browser client can read the header: the CORS layer exposes every header.
        assert_eq!(resp.headers()["access-control-expose-headers"], "*");
    }

    #[tokio::test]
    async fn dpop_stale_proof_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // iat = now - 120: 120 s in the past — outside the ±60 s freshness window.
        let dpop_proof = dpop_key.proof_with(
            "GET",
            &format!("{}/protected", state.config.public_url),
            None,
            Some(crate::time::unix_now_secs() - 120),
        );
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_future_dated_proof_returns_401() {
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        // iat = now + 120: 120 s in the future — also outside the ±60 s window.
        // This exercises the abs() branch (unsigned_abs() after widening).
        let dpop_proof = dpop_key.proof_with(
            "GET",
            &format!("{}/protected", state.config.public_url),
            None,
            Some(crate::time::unix_now_secs() + 120),
        );
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn dpop_iat_at_i64_min_returns_401() {
        // i64::MIN is the specific iat value that motivated the i128 widening fix:
        // `now - i64::MIN` overflows in debug (panic → DoS) and wraps in release
        // (magnitude check bypass). The widened arithmetic must reject it as stale.
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        let dpop_proof = dpop_key.proof_with(
            "GET",
            &format!("{}/protected", state.config.public_url),
            None,
            Some(i64::MIN),
        );
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", dpop_proof)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    #[tokio::test]
    async fn multiple_dpop_headers_returns_401() {
        // RFC 9449 §11.1: multiple DPoP headers must be rejected.
        // A header-prepending proxy could inject a forged proof as the first value.
        let state = test_state().await;
        let dpop_key = test_support::DpopProofKey::generate();
        let thumbprint = dpop_key.thumbprint();
        let token = mint_token(
            "did:plc:alice",
            "com.atproto.access",
            3600,
            &state.jwt_secret,
            Some(serde_json::json!({ "jkt": thumbprint })),
        );
        let htu = format!("{}/protected", state.config.public_url);
        let proof1 = dpop_key.proof("GET", &htu, DUMMY_ACCESS_TOKEN);
        let proof2 = dpop_key.proof("GET", &htu, DUMMY_ACCESS_TOKEN);
        let req = Request::builder()
            .uri("/protected")
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof1)
            .header("DPoP", proof2)
            .body(Body::empty())
            .unwrap();
        let resp = protected_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }

    // ── JWK thumbprint ────────────────────────────────────────────────────────

    #[test]
    fn rsa_jwk_thumbprint_matches_rfc7638_example() {
        // RFC 7638 §3.3 canonical example — RSA key with normative expected thumbprint.
        let jwk = serde_json::json!({
            "e": "AQAB",
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "use": "sig"  // extra member — must be excluded from canonical form
        });
        assert_eq!(
            jwk_thumbprint(&jwk).unwrap(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn ec_jwk_thumbprint_produces_correct_format() {
        // EC (P-256) key from RFC 7517 Appendix A.2.
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "use": "sig"
        });
        let thumb = jwk_thumbprint(&jwk).unwrap();
        assert_eq!(thumb.len(), 43, "thumbprint must be 43 base64url chars");
        assert!(
            thumb
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_'),
            "thumbprint must be base64url"
        );
        // Stable regression guard — verified against this implementation.
        assert_eq!(thumb, "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U");
    }

    #[test]
    fn okp_jwk_thumbprint_produces_correct_format() {
        // Ed25519 (OKP) JWK — verifies OKP branch of jwk_thumbprint.
        let jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"  // private — must be excluded
        });
        let thumb = jwk_thumbprint(&jwk).unwrap();
        assert_eq!(thumb.len(), 43);
        assert!(thumb
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_'));
        // Stable regression guard.
        assert_eq!(thumb, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    }

    // ── ES256 round-trip (F1) ─────────────────────────────────────────────────

    #[tokio::test]
    async fn es256_at_jwt_accepted_at_resource_endpoint() {
        // Verifies the full dispatch path: peek_jwt_typ → verify_es256_access_token →
        // AuthenticatedUser. A token issued by the OAuth token endpoint (ES256, typ=at+jwt)
        // must be accepted at any endpoint that uses the AuthenticatedUser extractor.
        let state = test_state().await;

        // Issue an ES256 AT+JWT using the test state's signing key — no cnf.jkt so no
        // DPoP header is required; we are testing ES256 signature verification only.
        #[derive(Serialize)]
        struct Es256Claims {
            iss: String,
            jti: String,
            sub: String,
            aud: String,
            iat: u64,
            exp: u64,
            scope: String,
        }
        let now = crate::time::unix_now_secs() as u64;
        let claims = Es256Claims {
            iss: state.config.public_url.clone(),
            jti: uuid::Uuid::new_v4().to_string(),
            sub: "did:plc:alice".to_string(),
            aud: state.config.public_url.clone(),
            iat: now,
            exp: now + 300,
            scope: "com.atproto.access".to_string(),
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("at+jwt".to_string());
        let token = encode(&header, &claims, &state.oauth_signing_keypair.encoding_key).unwrap();

        let resp = get_protected(protected_app(state), Some(&token)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("did=did:plc:alice"));
    }

    #[tokio::test]
    async fn es256_at_jwt_with_wrong_key_returns_401() {
        // A token signed by a different key (e.g. an attacker's P-256 key) must not
        // pass ES256 verification even if the typ header claims "at+jwt".
        let state = test_state().await;

        let attacker_key = p256::ecdsa::SigningKey::generate();
        let attacker_pkcs8 = attacker_key.to_pkcs8_der().unwrap();

        #[derive(Serialize)]
        struct Es256Claims {
            iss: String,
            jti: String,
            sub: String,
            aud: String,
            iat: u64,
            exp: u64,
            scope: String,
        }
        let now = crate::time::unix_now_secs() as u64;
        let claims = Es256Claims {
            iss: state.config.public_url.clone(),
            jti: uuid::Uuid::new_v4().to_string(),
            sub: "did:plc:attacker".to_string(),
            aud: state.config.public_url.clone(),
            iat: now,
            exp: now + 300,
            scope: "com.atproto.access".to_string(),
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.typ = Some("at+jwt".to_string());
        let forged_token = encode(
            &header,
            &claims,
            &EncodingKey::from_ec_der(attacker_pkcs8.as_bytes()),
        )
        .unwrap();

        let resp = get_protected(protected_app(state), Some(&forged_token)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = json_body(resp).await;
        assert_eq!(json["error"]["code"], "INVALID_TOKEN");
    }
}
