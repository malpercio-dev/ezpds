// pattern: Imperative Shell
//
// The `authorization_code` grant (RFC 6749 §4.1 + PKCE RFC 7636 + DPoP RFC 9449): validate the
// DPoP proof at the token endpoint, verify the PKCE S256 challenge and client_id/redirect_uri
// against the stored authorization code, consume the code, then mint a DPoP-bound access token +
// rotating refresh token. A code issued for a connector resource may be redeemed without a proof,
// into an unbound token on the connector terms (ADR-0042; `super::ConnectorTerms`).

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

use super::{
    cleanup_expired_state, issue_access_token, token_response_headers, TokenRequestForm,
    TokenResponse,
};
use crate::oauth_dpop::{dpop_required, optional_token_endpoint_dpop};
use crate::oauth_errors::{require, OAuthTokenError};
use custos_core::auth::token::generate_token;
use custos_core::CoreState;
use custos_db::oauth::{
    delete_authorization_code, get_authorization_code, store_initial_oauth_refresh_token,
};

/// Verify the PKCE S256 code challenge.
fn verify_pkce_s256(code_verifier: &str, stored_challenge: &str) -> bool {
    let hash = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hash);
    // Constant-time comparison to prevent timing oracle.
    subtle::ConstantTimeEq::ct_eq(computed.as_bytes(), stored_challenge.as_bytes()).into()
}

pub(super) async fn handle_authorization_code(
    state: &CoreState,
    headers: &HeaderMap,
    form: TokenRequestForm,
) -> Response {
    // Prune stale nonces and expired tokens on every request.
    cleanup_expired_state(state).await;

    // Required fields: code, redirect_uri, client_id, code_verifier.
    let code = match require(form.code.as_deref(), "code") {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let redirect_uri = match require(form.redirect_uri.as_deref(), "redirect_uri") {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let client_id = match require(form.client_id.as_deref(), "client_id") {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };

    // Enforce the client's registered token_endpoint_auth_method (private_key_jwt clients
    // must present a valid client_assertion; public clients must not).
    if let Err(e) = super::client_auth::authenticate_token_client(
        state,
        client_id,
        form.client_assertion_type.as_deref(),
        form.client_assertion.as_deref(),
    )
    .await
    {
        return e.into_response();
    }
    let code_verifier = match require(form.code_verifier.as_deref(), "code_verifier") {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };

    // RFC 7636 §4.1: 43–128 unreserved characters [A-Za-z0-9\-._~] (F7).
    {
        const CV_UNRESERVED: fn(u8) -> bool =
            |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~';
        if code_verifier.len() < 43
            || code_verifier.len() > 128
            || !code_verifier.bytes().all(CV_UNRESERVED)
        {
            return OAuthTokenError::new(
                "invalid_grant",
                "code_verifier must be 43–128 unreserved characters [A-Za-z0-9-._~]",
            )
            .into_response();
        }
    }

    let token_url = format!("{}/oauth/token", state.config.issuer());
    let jkt = match optional_token_endpoint_dpop(state, headers, &token_url) {
        Ok(jkt) => jkt,
        Err(e) => return e.into_response(),
    };

    // Hash the presented code for DB lookup.
    let code_hash = match URL_SAFE_NO_PAD.decode(code) {
        Ok(bytes) => custos_core::auth::token::sha256_hex(&bytes),
        Err(_) => {
            return OAuthTokenError::new("invalid_grant", "authorization code invalid or expired")
                .into_response();
        }
    };

    // Retrieve the authorization code (without consuming yet).
    let auth_code = match get_authorization_code(&state.db, &code_hash).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            return OAuthTokenError::new("invalid_grant", "authorization code invalid or expired")
                .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to retrieve authorization code");
            return OAuthTokenError::new("server_error", "database error").into_response();
        }
    };

    // Verify client_id matches before consuming.
    if auth_code.client_id != client_id {
        return OAuthTokenError::new("invalid_grant", "client_id mismatch").into_response();
    }

    // Verify redirect_uri matches before consuming.
    if auth_code.redirect_uri != redirect_uri {
        return OAuthTokenError::new("invalid_grant", "redirect_uri mismatch").into_response();
    }

    // Enforce S256: reject plain (or any other method) in case it ever enters the DB.
    if auth_code.code_challenge_method != "S256" {
        return OAuthTokenError::new("invalid_request", "unsupported code_challenge_method")
            .into_response();
    }

    // Verify PKCE S256 challenge before consuming.
    if !verify_pkce_s256(code_verifier, &auth_code.code_challenge) {
        return OAuthTokenError::new(
            "invalid_grant",
            "code_verifier does not match code_challenge",
        )
        .into_response();
    }

    // Enforce the DPoP key this flow was bound to at PAR time (RFC 9449 §10): a code issued
    // for a client that proved a key can only be redeemed by that key, so an intercepted
    // code is useless to anyone else. Codes carrying no binding (a PAR that proved no key,
    // or the password-consent path, which deliberately drops it) redeem as before — the
    // issued tokens still bind to whatever key presents the proof here.
    if let Some(bound_jkt) = auth_code.dpop_jkt.as_deref() {
        use subtle::ConstantTimeEq;
        if !jkt
            .as_deref()
            .is_some_and(|jkt| bound_jkt.as_bytes().ct_eq(jkt.as_bytes()).into())
        {
            return OAuthTokenError::new(
                "invalid_grant",
                "authorization code is bound to a different DPoP key",
            )
            .into_response();
        }
    }

    // What the code was issued for decides the terms, and whether the missing proof is allowed.
    let terms = match super::ConnectorTerms::for_grant(
        state,
        auth_code.resource.as_deref(),
        form.resource.as_deref(),
    ) {
        Ok(terms) => terms,
        Err(e) => {
            return e
                .into_error(OAuthTokenError::new(
                    "invalid_target",
                    "the authorization code names a resource this server does not issue for",
                ))
                .into_response()
        }
    };
    if jkt.is_none() && !terms.is_connector() {
        return dpop_required().into_response();
    }

    // All validations passed; now consume the code.
    if let Err(e) = delete_authorization_code(&state.db, &code_hash).await {
        tracing::error!(error = %e, "failed to delete authorization code");
        return OAuthTokenError::new("server_error", "database error").into_response();
    }

    // The access token carries the granular scope set granted at consent time verbatim —
    // `auth/oauth_scopes.rs` enforces it per route and `extractors.rs` reads the token's
    // scope claim on every authenticated request.
    let granted_scope = terms.scope(auth_code.scope);
    let client_scope = auth_code.client_scope;

    // The grant's agent record, the refresh token that belongs to it, and the audit event that
    // marks it used commit together: no refresh family exists that My agents cannot revoke.
    let refresh = generate_token();
    let linked = async {
        // The account DID the grant was approved for; one that does not parse is a corrupt row.
        let did = common::Did::parse(auth_code.did.as_str())?;
        let mut tx = state.db.begin().await?;
        let (registration_id, registration_type) = super::link_grant_record(
            &mut tx,
            &did,
            &auth_code.client_id,
            terms.is_connector(),
            &granted_scope,
        )
        .await?;
        store_initial_oauth_refresh_token(
            &mut *tx,
            &refresh.hash,
            &auth_code.client_id,
            did.as_str(),
            &granted_scope,
            jkt.as_deref(),
            &registration_id,
            terms.resource,
            client_scope.as_deref(),
        )
        .await?;
        super::audit_token_exchanged(
            &mut tx,
            &registration_id,
            &did,
            serde_json::json!({ "grant": "authorization_code" }),
        )
        .await?;
        tx.commit().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((registration_id, registration_type))
    }
    .await;
    let (registration_id, registration_type) = match linked {
        Ok(linked) => linked,
        Err(e) => {
            tracing::error!(error = %e, "failed to record OAuth grant and refresh token");
            return OAuthTokenError::new("server_error", "database error").into_response();
        }
    };

    let access_token = match issue_access_token(
        &state.oauth_signing_keypair,
        &auth_code.did,
        &granted_scope,
        jkt.as_deref(),
        registration_type
            .marks_oauth_tokens()
            .then_some(registration_id.as_str()),
        &state.config.public_url,
        terms.audience(),
        terms.ttl_secs(),
    ) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    // Structured trace of successful issuance, the counterpart of the rejection log in
    // `oauth_errors.rs` (and of `oauth_consent`'s approve log): which client completed an
    // exchange for which account. Never the token material itself.
    tracing::info!(
        client_id = %auth_code.client_id,
        did = %auth_code.did,
        "OAuth authorization-code exchange completed"
    );

    // Issue a fresh DPoP nonce for the next request.
    let fresh_nonce = state.dpop_nonces.issue();

    let response_headers = match token_response_headers(&fresh_nonce) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };

    // The grant's transaction above already parsed this DID, so a failure here is a corrupt row.
    let Ok(did) = common::Did::parse(auth_code.did.as_str()) else {
        return OAuthTokenError::new("server_error", "database error").into_response();
    };

    (
        StatusCode::OK,
        response_headers,
        Json(TokenResponse {
            access_token,
            token_type: super::token_type(jkt.as_deref()),
            expires_in: terms.ttl_secs(),
            refresh_token: refresh.plaintext,
            scope: super::response_scope(client_scope.as_deref(), granted_scope, &did),
            sub: auth_code.did,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    use super::super::test_support::{json_body, post_token, post_token_with_dpop};
    use crate::test_support;
    use crate::test_support::{test_app, test_state};
    use custos_core::auth::token::{generate_token, sha256_hex};
    use custos_core::CoreState;
    use custos_db::oauth::{register_oauth_client, store_authorization_code};

    /// Seed the DB with a test client + account + authorization code.
    async fn seed_auth_code(state: &CoreState, code_hash: &str, code_challenge: &str) {
        seed_auth_code_bound(state, code_hash, code_challenge, None).await
    }

    /// Seed an authorization code carrying a PAR-time DPoP key binding (V062).
    async fn seed_auth_code_bound(
        state: &CoreState,
        code_hash: &str,
        code_challenge: &str,
        dpop_jkt: Option<&str>,
    ) {
        register_oauth_client(
            &state.db,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();

        test_support::seed_handle(
            &state.db,
            "authcode.test.example.com",
            "did:plc:testaccount000000000000",
        )
        .await;

        store_authorization_code(
            &state.db,
            code_hash,
            "https://app.example.com/client-metadata.json",
            "did:plc:testaccount000000000000",
            code_challenge,
            "S256",
            "https://app.example.com/callback",
            "atproto",
            dpop_jkt,
            None,
            None,
        )
        .await
        .unwrap();
    }

    // ── DPoP proof validation ─────────────────────────────────────────────────

    #[tokio::test]
    async fn missing_dpop_header_returns_invalid_dpop_proof() {
        let resp = test_app(test_state().await)
            .oneshot(post_token(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = json_body(resp).await;
        assert_eq!(json["error"], "invalid_dpop_proof");
    }

    #[tokio::test]
    async fn dpop_wrong_htm_returns_invalid_dpop_proof() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let nonce = state.dpop_nonces.issue();
        // wrong — must be POST
        let dpop = key.proof_with(
            "GET",
            "https://test.example.com/oauth/token",
            Some(&nonce),
            None,
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_dpop_proof",
            "wrong htm must return invalid_dpop_proof"
        );
    }

    #[tokio::test]
    async fn dpop_wrong_htu_returns_invalid_dpop_proof() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let nonce = state.dpop_nonces.issue();
        let dpop = key.proof_with(
            "POST",
            "https://wrong-url.example.com/oauth/token",
            Some(&nonce),
            Some(custos_core::time::unix_now_secs()),
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(json["error"], "invalid_dpop_proof");
    }

    #[tokio::test]
    async fn dpop_stale_iat_returns_invalid_dpop_proof() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let nonce = state.dpop_nonces.issue();
        // 2 minutes ago — stale
        let dpop = key.proof_with(
            "POST",
            "https://test.example.com/oauth/token",
            Some(&nonce),
            Some(custos_core::time::unix_now_secs() - 120),
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(json["error"], "invalid_dpop_proof");
    }

    // ── DPoP nonces ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn dpop_without_nonce_returns_use_dpop_nonce_with_header() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        // no nonce
        let dpop = key.proof_with("POST", "https://test.example.com/oauth/token", None, None);

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                &dpop,
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(
            resp.headers().contains_key("DPoP-Nonce"),
            "use_dpop_nonce response must include DPoP-Nonce header"
        );
        let json = json_body(resp).await;
        assert_eq!(json["error"], "use_dpop_nonce");
    }

    #[tokio::test]
    async fn dpop_with_unknown_nonce_returns_use_dpop_nonce() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let dpop = key.proof_with(
            "POST",
            "https://test.example.com/oauth/token",
            Some("fabricated-nonce-that-was-never-issued"),
            Some(custos_core::time::unix_now_secs()),
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                "grant_type=authorization_code&code=x&redirect_uri=x&client_id=x&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(json["error"], "use_dpop_nonce");
    }

    // ── authorization_code grant ──────────────────────────────────────────────

    #[tokio::test]
    async fn authorization_code_happy_path_returns_200_with_tokens() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();

        // Build PKCE S256 challenge.
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

        // Raw code (43-char base64url) and its SHA-256 hex hash for DB storage.
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());

        seed_auth_code(&state, &code_hash, &code_challenge).await;
        let nonce = state.dpop_nonces.issue();

        let dpop = key.proof_with(
            "POST",
            "https://test.example.com/oauth/token",
            Some(&nonce),
            Some(custos_core::time::unix_now_secs()),
        );

        let body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={code_verifier}"
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(&body, &dpop))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK, "happy path must return 200");

        assert!(
            resp.headers().contains_key("DPoP-Nonce"),
            "success response must include fresh DPoP-Nonce header"
        );

        let json = json_body(resp).await;

        assert!(
            json["access_token"].is_string(),
            "access_token must be present"
        );
        assert_eq!(json["token_type"], "DPoP", "token_type must be DPoP");
        assert_eq!(json["expires_in"], 900);
        assert!(
            json["refresh_token"].is_string(),
            "refresh_token must be present"
        );
        assert!(json["scope"].is_string(), "scope must be present");
        assert_eq!(
            json["scope"], "atproto",
            "the granted granular scope must be returned"
        );

        // AT Protocol OAuth: the token response must carry the account DID in `sub` so the
        // client (e.g. indigo, which tangled.org runs) can bind the session to a DID and
        // verify it. A response without `sub` fails that check and the client aborts login.
        assert_eq!(
            json["sub"], "did:plc:testaccount000000000000",
            "token response must return the account DID in sub"
        );

        let rt = json["refresh_token"].as_str().unwrap();
        assert_eq!(rt.len(), 43, "refresh_token must be 43 chars");

        let at = json["access_token"].as_str().unwrap();
        let header_b64 = at.split('.').next().unwrap();
        let header_json = String::from_utf8(URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
        let header: serde_json::Value = serde_json::from_str(&header_json).unwrap();
        assert_eq!(header["typ"], "at+jwt", "access token typ must be at+jwt");
        assert_eq!(header["alg"], "ES256", "access token alg must be ES256");

        let payload_b64 = at.split('.').nth(1).unwrap();
        let payload_json = String::from_utf8(URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
        let payload: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
        let cnf_jkt = payload["cnf"]["jkt"].as_str().unwrap();
        let expected_jkt = key.thumbprint();
        assert_eq!(
            cnf_jkt, expected_jkt,
            "cnf.jkt must match DPoP key thumbprint"
        );
        assert_eq!(
            payload["iss"], "https://test.example.com",
            "iss must be public_url"
        );
        assert_eq!(
            payload["aud"], "https://test.example.com",
            "aud must be public_url"
        );
        // The response-body `sub` and the access-token's `sub` claim derive from the same
        // account DID; assert they agree so a future refactor can't populate one and drop
        // the other, silently reintroducing the interop break tangled.org hit.
        assert_eq!(
            payload["sub"], json["sub"],
            "response-body sub must match the access-token sub claim"
        );
        assert_eq!(
            payload["sub"], "did:plc:testaccount000000000000",
            "access-token sub claim must be the account DID"
        );
    }

    #[tokio::test]
    async fn wrong_code_verifier_returns_invalid_grant() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();

        let code_verifier = "correctverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());
        seed_auth_code(&state, &code_hash, &code_challenge).await;
        let dpop = test_support::token_proof(&state, &key);

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                &format!(
                    "grant_type=authorization_code&code={raw_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json&code_verifier=wrong-verifier"
                ),
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_grant",
            "wrong code_verifier must return invalid_grant"
        );
    }

    #[tokio::test]
    async fn consumed_code_returns_invalid_grant() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());
        seed_auth_code(&state, &code_hash, &code_challenge).await;

        let body = format!(
            "grant_type=authorization_code&code={raw_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json&code_verifier={code_verifier}"
        );

        // First use — should succeed.
        let dpop1 = test_support::token_proof(&state, &key);

        // Build the app twice using different oneshot calls on the same state.
        // Clone state so the DB pool is shared across both calls.
        let resp1 = test_app(state.clone())
            .oneshot(post_token_with_dpop(&body, &dpop1))
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK, "first use must succeed");

        // Second use — code was consumed.
        let state2 = state.clone();
        let nonce2 = state2.dpop_nonces.issue();
        let dpop2 = key.proof_with(
            "POST",
            "https://test.example.com/oauth/token",
            Some(&nonce2),
            Some(custos_core::time::unix_now_secs()),
        );
        let resp2 = test_app(state2)
            .oneshot(post_token_with_dpop(&body, &dpop2))
            .await
            .unwrap();
        let json2 = json_body(resp2).await;
        assert_eq!(
            json2["error"], "invalid_grant",
            "second use must return invalid_grant"
        );
    }

    #[tokio::test]
    async fn client_id_mismatch_returns_invalid_grant() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());
        seed_auth_code(&state, &code_hash, &code_challenge).await;
        let dpop = test_support::token_proof(&state, &key);

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                &format!(
                    "grant_type=authorization_code&code={raw_code}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=https%3A%2F%2Fwrong-client.example.com%2F&code_verifier={code_verifier}"
                ),
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_grant",
            "client_id mismatch must return invalid_grant"
        );
    }

    #[tokio::test]
    async fn redirect_uri_mismatch_returns_invalid_grant() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());
        seed_auth_code(&state, &code_hash, &code_challenge).await;
        let dpop = test_support::token_proof(&state, &key);

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(
                &format!(
                    "grant_type=authorization_code&code={raw_code}&redirect_uri=https%3A%2F%2Fwrong.example.com%2Fcallback&client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json&code_verifier={code_verifier}"
                ),
                &dpop,
            ))
            .await
            .unwrap();

        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_grant",
            "redirect_uri mismatch must return invalid_grant"
        );
    }

    // ── C-1/C-2 ordering: code not consumed on validation failure ─────────────

    #[tokio::test]
    async fn authorization_code_not_consumed_on_client_id_mismatch() {
        // Verifies that the auth code is NOT deleted when client_id validation fails —
        // i.e., the validate-before-consume ordering is in effect.
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // 43-char S256 verifier
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let code = generate_token();
        seed_auth_code(&state, &code.hash, &challenge).await;

        let dpop = test_support::token_proof(&state, &key);

        // Attempt 1: wrong client_id — must fail.
        let bad_body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fwrong.example.com%2Fclient-metadata.json\
             &code_verifier={verifier}",
            raw_code = code.plaintext
        );
        let bad_resp = test_app(state.clone())
            .oneshot(post_token_with_dpop(&bad_body, &dpop))
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        let bad_json = json_body(bad_resp).await;
        assert_eq!(bad_json["error"], "invalid_grant");

        // Attempt 2: correct client_id — must succeed (code was not consumed above).
        let dpop2 = test_support::token_proof(&state, &key);
        let good_body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={verifier}",
            raw_code = code.plaintext
        );
        let good_resp = test_app(state)
            .oneshot(post_token_with_dpop(&good_body, &dpop2))
            .await
            .unwrap();
        assert_eq!(
            good_resp.status(),
            StatusCode::OK,
            "code must still be usable after a failed attempt with wrong client_id"
        );
    }

    // ── C-5: multiple DPoP headers at token endpoint ──────────────────────────

    #[tokio::test]
    async fn multiple_dpop_headers_at_token_endpoint_returns_invalid_dpop_proof() {
        // The multiple-DPoP check fires after required field validation, so all required
        // fields must be present for the check to be reached.
        let state = test_state().await;
        let req = Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("DPoP", "first.proof.value")
            .header("DPoP", "second.proof.value")
            .body(Body::from(
                "grant_type=authorization_code\
                 &code=somerawcode\
                 &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
                 &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
                 &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ))
            .unwrap();
        let resp = test_app(state).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = json_body(resp).await;
        assert_eq!(json["error"], "invalid_dpop_proof");
    }

    // ── F2: code_challenge_method = "plain" rejected ──────────────────────────

    #[tokio::test]
    async fn plain_code_challenge_method_returns_invalid_request() {
        // An auth code with code_challenge_method = "plain" must be rejected at the
        // token endpoint even if the PKCE check would otherwise pass.
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();

        register_oauth_client(
            &state.db,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();
        test_support::seed_handle(
            &state.db,
            "authcode-plain.test.example.com",
            "did:plc:testaccount000000000000",
        )
        .await;

        // Seed an auth code with code_challenge_method = "plain" directly.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let code = generate_token();
        store_authorization_code(
            &state.db,
            &code.hash,
            "https://app.example.com/client-metadata.json",
            "did:plc:testaccount000000000000",
            verifier, // for "plain", code_challenge == code_verifier
            "plain",
            "https://app.example.com/callback",
            "com.atproto.access",
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let dpop = test_support::token_proof(&state, &key);
        let body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={verifier}",
            raw_code = code.plaintext
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(&body, &dpop))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_request",
            "code_challenge_method=plain must return invalid_request (RFC 7636 §4.6)"
        );
    }

    // ── F7: code_verifier length validation ───────────────────────────────────

    #[tokio::test]
    async fn short_code_verifier_returns_invalid_grant() {
        // RFC 7636 §4.1 requires 43–128 characters. A verifier shorter than 43
        // chars must be rejected before the PKCE hash comparison.
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let code = generate_token();
        seed_auth_code(&state, &code.hash, &challenge).await;

        let dpop = test_support::token_proof(&state, &key);
        let body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier=short", // < 43 chars
            raw_code = code.plaintext
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(&body, &dpop))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json = json_body(resp).await;
        assert_eq!(
            json["error"], "invalid_grant",
            "code_verifier shorter than 43 chars must return invalid_grant"
        );
    }

    // ── F5: Cache-Control headers on token responses ──────────────────────────

    #[tokio::test]
    async fn authorization_code_success_response_has_cache_control_no_store() {
        let state = test_state().await;
        let key = test_support::DpopProofKey::generate();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let code = generate_token();
        seed_auth_code(&state, &code.hash, &challenge).await;

        let dpop = test_support::token_proof(&state, &key);
        let body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={verifier}",
            raw_code = code.plaintext
        );

        let resp = test_app(state)
            .oneshot(post_token_with_dpop(&body, &dpop))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "token response must include Cache-Control: no-store (RFC 6749 §5.1)"
        );
    }

    /// A code bound to a DPoP key at PAR time (RFC 9449 §10) is redeemable only by that
    /// key: an intercepted code presented with a different key is refused.
    #[tokio::test]
    async fn authorization_code_bound_to_another_dpop_key_is_rejected() {
        let state = test_state().await;
        let flow_key = test_support::DpopProofKey::generate();
        let attacker_key = test_support::DpopProofKey::generate();

        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let raw_code = "dGVzdGF1dGhvcml6YXRpb25jb2RlMTIzNDU2Nzg5MDEyMw";
        let code_hash = sha256_hex(&URL_SAFE_NO_PAD.decode(raw_code).unwrap());

        seed_auth_code_bound(
            &state,
            &code_hash,
            &code_challenge,
            Some(&flow_key.thumbprint()),
        )
        .await;

        let body = format!(
            "grant_type=authorization_code\
             &code={raw_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={code_verifier}"
        );

        // The attacker holds the code (and even the verifier) but not the flow's key.
        let attacker_proof = test_support::token_proof(&state, &attacker_key);
        let resp = test_app(state.clone())
            .oneshot(post_token_with_dpop(&body, &attacker_proof))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_grant");

        // The legitimate client, holding the bound key, still redeems it.
        let flow_proof = test_support::token_proof(&state, &flow_key);
        let resp = test_app(state)
            .oneshot(post_token_with_dpop(&body, &flow_proof))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the key the flow was bound to must still redeem the code"
        );
    }

    // ── Grant records (agent_identities) ──────────────────────────────────────

    const MCP_RESOURCE: &str = "https://mcp.example.com";
    const ACCOUNT: &str = "did:plc:testaccount000000000000";
    const CLIENT: &str = "https://app.example.com/client-metadata.json";

    /// A test state whose `[oauth] connector_resources` names [`MCP_RESOURCE`], with the client
    /// and account [`redeem`] issues codes for already seeded.
    async fn connector_state() -> CoreState {
        let state = test_support::with_connector_resources(test_state().await, &[MCP_RESOURCE]);
        register_oauth_client(
            &state.db,
            CLIENT,
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();
        test_support::seed_handle(&state.db, "authcode.test.example.com", ACCOUNT).await;
        state
    }

    fn jwt_payload(token: &str) -> serde_json::Value {
        let b64 = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b64).unwrap()).unwrap()
    }

    /// Seed a fresh code for `resource` and redeem it; returns the token response.
    async fn redeem(
        state: &CoreState,
        key: &test_support::DpopProofKey,
        resource: Option<&str>,
    ) -> serde_json::Value {
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let code = generate_token();
        store_authorization_code(
            &state.db,
            &code.hash,
            CLIENT,
            ACCOUNT,
            &code_challenge,
            "S256",
            "https://app.example.com/callback",
            "atproto",
            None,
            resource,
            None,
        )
        .await
        .unwrap();
        let body = format!(
            "grant_type=authorization_code\
             &code={}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={code_verifier}",
            code.plaintext
        );
        let resp = test_app(state.clone())
            .oneshot(post_token_with_dpop(
                &body,
                &test_support::token_proof(state, key),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        json_body(resp).await
    }

    async fn refresh(
        state: &CoreState,
        key: &test_support::DpopProofKey,
        refresh_token: &str,
    ) -> axum::response::Response {
        let body = format!(
            "grant_type=refresh_token&refresh_token={refresh_token}\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json"
        );
        test_app(state.clone())
            .oneshot(post_token_with_dpop(
                &body,
                &test_support::token_proof(state, key),
            ))
            .await
            .unwrap()
    }

    /// A grant for a configured connector resource becomes a `connector` agent record: its tokens
    /// carry the record's `registration_id`, and revoking the record ends the grant.
    #[tokio::test]
    async fn connector_grant_creates_agent_record_and_revocation_ends_it() {
        use custos_db::agent_auth::{
            list_agent_identities_for_did, revoke_agent_identity, AgentIdentityStatus,
            RegistrationType,
        };
        let state = connector_state().await;
        let key = test_support::DpopProofKey::generate();

        let tokens = redeem(&state, &key, Some(MCP_RESOURCE)).await;

        let records = list_agent_identities_for_did(&state.db, ACCOUNT)
            .await
            .unwrap();
        assert_eq!(records.len(), 1, "the grant must create one agent record");
        let record = &records[0];
        assert_eq!(record.registration_type, RegistrationType::Connector);
        assert_eq!(record.client_id.as_deref(), Some(CLIENT));
        assert_eq!(record.status, AgentIdentityStatus::Claimed);
        assert!(record.last_used_at.is_some(), "the exchange counts as use");

        let access = jwt_payload(tokens["access_token"].as_str().unwrap());
        assert_eq!(access["registration_id"], record.id.as_str());

        let resp = refresh(&state, &key, tokens["refresh_token"].as_str().unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let rotated = json_body(resp).await;
        let access = jwt_payload(rotated["access_token"].as_str().unwrap());
        assert_eq!(
            access["registration_id"],
            record.id.as_str(),
            "rotation must keep the tokens attributed"
        );

        assert!(revoke_agent_identity(&state.db, &record.id).await.unwrap());
        let resp = refresh(&state, &key, rotated["refresh_token"].as_str().unwrap()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_grant");
    }

    /// A plain app grant is listed and revocable too, but its tokens stay unmarked, and a second
    /// approval of the same client links to the record instead of adding one.
    #[tokio::test]
    async fn plain_app_grant_is_listed_unmarked_and_relinked() {
        use custos_db::agent_auth::{list_agent_identities_for_did, RegistrationType};
        let state = connector_state().await;
        let key = test_support::DpopProofKey::generate();

        let first = redeem(&state, &key, None).await;
        let second = redeem(&state, &key, None).await;

        let records = list_agent_identities_for_did(&state.db, ACCOUNT)
            .await
            .unwrap();
        assert_eq!(
            records.len(),
            1,
            "re-approval must link to the active record"
        );
        assert_eq!(records[0].registration_type, RegistrationType::OauthApp);
        assert_eq!(records[0].client_id.as_deref(), Some(CLIENT));
        for tokens in [first, second] {
            let access = jwt_payload(tokens["access_token"].as_str().unwrap());
            assert!(
                access.get("registration_id").is_none(),
                "an app's tokens must not be agent-marked"
            );
        }

        // Once every session has ended (here the admin credential sweep's own statement), the
        // record has nothing left to revoke and leaves the list rather than reading "connected".
        sqlx::query("DELETE FROM oauth_tokens WHERE did = ?")
            .bind(ACCOUNT)
            .execute(&state.db)
            .await
            .unwrap();
        let records = list_agent_identities_for_did(&state.db, ACCOUNT)
            .await
            .unwrap();
        assert!(
            records.is_empty(),
            "a grant with no live session is not listed"
        );
    }

    // ── Connector terms (ADR-0042) ────────────────────────────────────────────

    /// Seed a code for `resource` granting `scope` and redeem it with no DPoP proof, appending
    /// `extra` to the form.
    async fn redeem_without_dpop(
        state: &CoreState,
        resource: Option<&str>,
        scope: &str,
        extra: &str,
    ) -> axum::response::Response {
        let code_verifier = "testcodeverifier1234567890abcdefghijklmnopqr";
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let code = generate_token();
        store_authorization_code(
            &state.db,
            &code.hash,
            CLIENT,
            ACCOUNT,
            &code_challenge,
            "S256",
            "https://app.example.com/callback",
            scope,
            None,
            resource,
            None,
        )
        .await
        .unwrap();
        let body = format!(
            "grant_type=authorization_code\
             &code={}\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json\
             &code_verifier={code_verifier}{extra}",
            code.plaintext
        );
        test_app(state.clone())
            .oneshot(post_token(&body))
            .await
            .unwrap()
    }

    async fn refresh_without_dpop(
        state: &CoreState,
        refresh_token: &str,
        extra: &str,
    ) -> axum::response::Response {
        let body = format!(
            "grant_type=refresh_token&refresh_token={refresh_token}\
             &client_id=https%3A%2F%2Fapp.example.com%2Fclient-metadata.json{extra}"
        );
        test_app(state.clone())
            .oneshot(post_token(&body))
            .await
            .unwrap()
    }

    /// The unbound-token shape every connector access token must have.
    fn assert_connector_access_token(state: &CoreState, tokens: &serde_json::Value) {
        assert_eq!(tokens["token_type"], "Bearer");
        assert_eq!(tokens["expires_in"], 300);
        assert_eq!(tokens["scope"], "atproto repo:app.bsky.feed.post");
        let token = tokens["access_token"].as_str().unwrap();
        let access = jwt_payload(token);
        assert!(access.get("cnf").is_none(), "no DPoP binding");
        assert_eq!(access["aud"], MCP_RESOURCE);
        assert_eq!(
            access["exp"].as_u64().unwrap() - access["iat"].as_u64().unwrap(),
            300
        );
        assert_eq!(access["scope"], "atproto repo:app.bsky.feed.post");
        let user = custos_core::auth::extractors::authenticate_bearer(token, state)
            .expect("the PDS must accept a connector token as Bearer");
        assert!(user.is_agent(), "owner-only routes must refuse it");
    }

    /// A code issued for a connector resource redeems with no DPoP proof into an unbound Bearer
    /// token on connector terms, and the refresh family it starts rotates the same way.
    #[tokio::test]
    async fn connector_code_redeems_and_refreshes_without_dpop() {
        let state = connector_state().await;
        let scope = "atproto identity:* account:email transition:generic repo:app.bsky.feed.post";

        let resp = redeem_without_dpop(&state, Some(MCP_RESOURCE), scope, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let tokens = json_body(resp).await;
        assert_connector_access_token(&state, &tokens);

        // The MCP client repeats `resource` on the refresh; a trailing slash is the same target.
        let resp = refresh_without_dpop(
            &state,
            tokens["refresh_token"].as_str().unwrap(),
            "&resource=https%3A%2F%2Fmcp.example.com%2F",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let rotated = json_body(resp).await;
        assert_connector_access_token(&state, &rotated);
        assert_ne!(rotated["refresh_token"], tokens["refresh_token"]);
    }

    /// Outside a connector grant DPoP stays mandatory, on both grants.
    #[tokio::test]
    async fn a_plain_grant_without_dpop_is_still_refused() {
        let state = connector_state().await;

        let resp = redeem_without_dpop(&state, None, "atproto", "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_dpop_proof");

        let key = test_support::DpopProofKey::generate();
        let tokens = redeem(&state, &key, None).await;
        let resp =
            refresh_without_dpop(&state, tokens["refresh_token"].as_str().unwrap(), "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_dpop_proof");
    }

    /// A token request may only name the resource its grant was issued for.
    #[tokio::test]
    async fn a_token_request_for_another_resource_is_an_invalid_target() {
        let state = connector_state().await;
        let other = "&resource=https%3A%2F%2Felsewhere.example.com";
        let pds = format!(
            "&resource={}",
            urlencoding::encode(&state.config.public_url)
        );

        // A connector grant asked to become a token for somewhere else, or for the PDS.
        for extra in [other, pds.as_str()] {
            let resp = redeem_without_dpop(&state, Some(MCP_RESOURCE), "atproto", extra).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{extra}");
            assert_eq!(json_body(resp).await["error"], "invalid_target", "{extra}");
        }

        // A plain grant asked to become a connector token.
        let resp = redeem_without_dpop(
            &state,
            None,
            "atproto",
            "&resource=https%3A%2F%2Fmcp.example.com",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_target");

        let resp = redeem_without_dpop(&state, Some(MCP_RESOURCE), "atproto", "").await;
        let tokens = json_body(resp).await;
        let resp =
            refresh_without_dpop(&state, tokens["refresh_token"].as_str().unwrap(), other).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(resp).await["error"], "invalid_target");
    }

    /// Taking a resource out of the configuration ends its unbound families: with no DPoP key
    /// and no configured resource the row is indistinguishable from a pre-binding legacy one.
    #[tokio::test]
    async fn an_unbound_family_ends_when_its_resource_is_unconfigured() {
        let state = connector_state().await;
        let resp = redeem_without_dpop(&state, Some(MCP_RESOURCE), "atproto", "").await;
        let tokens = json_body(resp).await;

        let state = test_support::with_connector_resources(state, &[]);
        let resp =
            refresh_without_dpop(&state, tokens["refresh_token"].as_str().unwrap(), "").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
