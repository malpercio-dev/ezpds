// pattern: Imperative Shell

//! Wallet-confirmed OAuth consent client — the wallet side of the pending-authorization
//! primitive (Phases A + B of the wallet-confirmed-OAuth-consent design plan). Three
//! per-identity Tauri IPC commands:
//!
//! - `preview_oauth_consent(did, user_code) -> ConsentPreview` — resolves the selected
//!   DID's hosting PDS via `discover_pds`, then
//!   `GET /oauth/authorize/consent-request?user_code=…`: what approving would grant
//!   (client name/id, redirect URI, requesting origin/IP, requested scope list,
//!   `login_hint`), shown before the biometric gate.
//! - `preview_oauth_consent_by_request_id(did, request_id)` — the Phase B QR-scan path:
//!   the same preview queried on the `request_id` dimension. The wallet extracts only
//!   the `request_id` from the scanned QR and re-verifies it server-side, never
//!   trusting QR contents for display. Both previews share one
//!   `preview_oauth_consent_impl(did, query_key, query_value)` core.
//! - `confirm_oauth_consent(did, request_id, client_id, decision, granted_scope,
//!   match_code?) -> ConsentDecision` — signs the canonical
//!   `crypto::encode_oauth_consent_envelope` (server DID from `describe_server`,
//!   account DID, `request_id`, `client_id`, decision, granted-scope hash, timestamp,
//!   nonce) with the per-DID device key and POSTs `/oauth/authorize/approve`.
//!   `match_code` is the Phase C number the user read off the sign-in page, sent
//!   OUTSIDE the envelope and only when the preview reported `matchRequired` — skipped
//!   entirely when absent, so a pre-Phase-C server's `deny_unknown_fields` never sees
//!   it.
//!
//! Mirrors `sovereign_session.rs`: the per-DID device key is resolved before any
//! request, the same `pds_url_is_secure` and DID-doc-match checks, the same canonical
//! envelope discipline. The biometric gate lives in the frontend, in front of
//! `confirmOAuthConsent`, so a cancelled prompt signs and sends nothing. Tests drive the
//! commands through a `Core` over fakes against httpmock.
//!
//! `ConsentError` (REQUEST_NOT_FOUND,
//! APPROVAL_REJECTED, MATCH_CODE_MISMATCH — the server's 403 "number mismatch"; the
//! request stays pending, so the review stays open for a retype — ALREADY_RESOLVED,
//! SIGNING_FAILED, DID_MISMATCH, SERVER_MISMATCH, plus the shared codes) serializes as
//! `{ code: "SCREAMING_SNAKE_CASE" }` with camelCase fields; the TypeScript union and
//! the camelCase `ConsentPreview`/`ConsentDecision` types must match their `$lib/ipc`
//! counterparts. `ConsentPreview.matchRequired` defaults false, `cards` empty, and
//! `connectorHost` absent on deserialize, so an older server keeps working.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::failure::SharedFailure;
use crate::pds_client::PdsClient;
use crate::sovereign_session::fresh_nonce;

#[derive(Debug, Serialize, thiserror::Error)]
#[serde(
    tag = "code",
    rename_all = "SCREAMING_SNAKE_CASE",
    rename_all_fields = "camelCase"
)]
pub enum ConsentError {
    #[error("no pending authorization matches that code")]
    RequestNotFound,
    #[error("the hosting server rejected the consent approval")]
    ApprovalRejected,
    #[error("the sign-in number did not match")]
    MatchCodeMismatch,
    #[error("the authorization request was already resolved")]
    AlreadyResolved,
    #[error("signing failure: {message}")]
    SigningFailed { message: String },
    #[error("the discovered DID document did not match the selected identity")]
    DidMismatch,
    #[error("invalid hosting server identity")]
    ServerMismatch,
    /// See [`SharedFailure`].
    #[serde(untagged)]
    #[error(transparent)]
    Shared(#[from] SharedFailure),
}

/// The pending authorization a wallet screen previews before the biometric gate. Mirrors the
/// server's `ConsentRequestPreview`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentPreview {
    pub request_id: String,
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uri: String,
    pub origin: Option<String>,
    pub ip: Option<String>,
    pub requested_scope: Vec<String>,
    pub login_hint: Option<String>,
    /// Whether approval requires the two-digit number displayed on the sign-in page (a
    /// `login-approval` push was dispatched — Phase C's mandatory anti-MFA-fatigue check).
    /// Defaults to `false` so a pre-Phase-C server's preview still deserializes.
    #[serde(default)]
    pub match_required: bool,
    /// The capability cards the sign-in page shows, built by the server. Empty from a server
    /// that predates them, in which case the screen lists `requested_scope` token by token.
    #[serde(default)]
    pub cards: Vec<ConsentCardView>,
    /// The connector's host when the request is for an MCP connector, whose access is not bound
    /// to a key; the screen then says so. `None` otherwise, and from a server that predates it.
    #[serde(default)]
    pub connector_host: Option<String>,
}

/// One capability card, mirroring the server's `ConsentCard`. `icon` and `level` stay strings so
/// a newer server's additions pass through to the screen instead of failing the preview.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentCardView {
    pub icon: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub level: String,
    #[serde(default)]
    pub warning: Option<String>,
    #[serde(default)]
    pub details: Vec<String>,
    /// What the card's toggle grants; unchecking the card drops all of them.
    pub grant_values: Vec<String>,
    /// The exact tokens, for the card's expanded view.
    #[serde(default)]
    pub tokens: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentDecision {
    pub status: String,
    pub did: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalRequest<'a> {
    did: &'a str,
    signing_key: &'a str,
    request_id: &'a str,
    decision: &'a str,
    granted_scope: &'a str,
    /// The number the user read off the sign-in page, sent only when the preview said matching
    /// is required. Skipped when absent so a pre-Phase-C server's `deny_unknown_fields` body
    /// parser never sees a field it does not know.
    #[serde(skip_serializing_if = "Option::is_none")]
    match_code: Option<&'a str>,
    timestamp: i64,
    nonce: &'a str,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalResponse {
    status: String,
    did: String,
}

/// Resolve the selected DID's hosting PDS URL, verifying the DID document matches and the endpoint
/// is safe to send a request to.
async fn resolve_safe_pds(pds_client: &PdsClient, did: &str) -> Result<String, ConsentError> {
    let (pds_url, did_doc) = pds_client
        .discover_pds(did)
        .await
        .map_err(SharedFailure::from_discovery)?;
    if did_doc.did != did {
        return Err(ConsentError::DidMismatch);
    }
    if !custos_client::pds_url_is_secure(&pds_url) {
        return Err(ConsentError::Shared(SharedFailure::UnsupportedHost));
    }
    Ok(pds_url)
}

/// Preview a pending authorization by its typed `user_code`, resolved against the selected DID's
/// hosting PDS. The typed path — the guaranteed fallback (no camera / accessibility).
pub async fn preview_oauth_consent(
    state: &crate::oauth::Core,
    did: String,
    user_code: String,
) -> Result<ConsentPreview, ConsentError> {
    preview_oauth_consent_impl(state.pds_client(), did, "user_code", user_code).await
}

/// Preview a pending authorization by its high-entropy `request_id`, resolved against the selected
/// DID's hosting PDS. The QR-scan path: the wallet extracts only the `request_id` from the scanned
/// QR and re-fetches the client/origin/scope from the server's record here — it never trusts the QR
/// contents for what it displays. Otherwise identical to the typed path (same approval flow).
pub async fn preview_oauth_consent_by_request_id(
    state: &crate::oauth::Core,
    did: String,
    request_id: String,
) -> Result<ConsentPreview, ConsentError> {
    preview_oauth_consent_impl(state.pds_client(), did, "request_id", request_id).await
}

/// Shared preview core. `query_key` selects the server's lookup dimension (`user_code` for the typed
/// path, `request_id` for the scan/handoff path); the server resolves the same pending request and
/// returns the identical `ConsentRequestPreview` either way, so the wallet screen is unchanged.
pub async fn preview_oauth_consent_impl(
    pds_client: &PdsClient,
    did: impl AsRef<str>,
    query_key: &str,
    query_value: impl AsRef<str>,
) -> Result<ConsentPreview, ConsentError> {
    let did = did.as_ref();
    let pds_url = resolve_safe_pds(pds_client, did).await?;
    let url = format!(
        "{}/oauth/authorize/consent-request?{}={}",
        pds_url.trim_end_matches('/'),
        query_key,
        urlencoding::encode(query_value.as_ref())
    );
    let response = pds_client.client().get(url).send().await.map_err(|e| {
        ConsentError::Shared(SharedFailure::NetworkError {
            message: e.to_string(),
        })
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(match status.as_u16() {
            404 => ConsentError::RequestNotFound,
            405 => ConsentError::Shared(SharedFailure::UnsupportedHost),
            429 => ConsentError::Shared(SharedFailure::RateLimited {
                retry_after: response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
            }),
            status => ConsentError::Shared(SharedFailure::ServerError {
                status,
                message: format!("consent request failed with HTTP {status}"),
            }),
        });
    }
    response.json::<ConsentPreview>().await.map_err(|e| {
        ConsentError::Shared(SharedFailure::InvalidResponse {
            message: e.to_string(),
        })
    })
}

/// Sign and submit a decision (approve/deny) for a previewed authorization. `granted_scope` is the
/// space-joined scope set the wallet chose (empty for a denial). The signed envelope binds the
/// `request_id`, `client_id`, decision, and granted-scope hash to the account's device key.
/// `match_code` is the number the user read off the sign-in page — required by the server
/// when the request was push-delivered (`ConsentPreview.match_required`), `None` otherwise.
/// It is a server-side visibility proof, deliberately outside the signed envelope.
pub async fn confirm_oauth_consent(
    state: &crate::oauth::Core,
    did: String,
    request_id: String,
    client_id: String,
    decision: String,
    granted_scope: String,
    match_code: Option<String>,
) -> Result<ConsentDecision, ConsentError> {
    confirm_with_nonce(
        state,
        &did,
        &request_id,
        &client_id,
        &decision,
        &granted_scope,
        match_code.as_deref(),
        &fresh_nonce(),
    )
    .await
}

/// [`confirm_oauth_consent`] with the caller's proof nonce, so a test can pin the signed request.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn confirm_with_nonce(
    core: &crate::oauth::Core,
    did: &str,
    request_id: &str,
    client_id: &str,
    decision: &str,
    granted_scope: &str,
    match_code: Option<&str>,
    nonce: &str,
) -> Result<ConsentDecision, ConsentError> {
    let timestamp = core.unix_timestamp();
    if decision != crypto::OAUTH_CONSENT_DECISION_APPROVE
        && decision != crypto::OAUTH_CONSENT_DECISION_DENY
    {
        return Err(ConsentError::Shared(SharedFailure::InvalidResponse {
            message: "decision must be approve or deny".into(),
        }));
    }

    // Resolve the signing key before any request — enforces managed-DID membership and guarantees
    // the selected DID's device key is the signer.
    let device_key = core
        .identities()
        .get_or_create_device_key(did)
        .map_err(SharedFailure::from)?;
    let signer = crate::identity_store::per_did_sign_closure(core.signer(), did)
        .map_err(|e| e.classify(|message| ConsentError::SigningFailed { message }))?;

    let pds_url = resolve_safe_pds(core.pds_client(), did).await?;
    let server = core
        .pds_client()
        .describe_server(&pds_url)
        .await
        .map_err(SharedFailure::from_discovery)?;
    if !server.did.starts_with("did:") || server.did.chars().any(char::is_whitespace) {
        return Err(ConsentError::ServerMismatch);
    }

    let envelope = crypto::encode_oauth_consent_envelope(
        &server.did,
        did,
        &device_key.key_id,
        request_id,
        client_id,
        decision,
        granted_scope,
        timestamp,
        nonce,
    );
    let signature = signer(&envelope).map_err(|e| ConsentError::SigningFailed {
        message: e.to_string(),
    })?;
    let request = ApprovalRequest {
        did,
        signing_key: &device_key.key_id,
        request_id,
        decision,
        granted_scope,
        match_code,
        timestamp,
        nonce,
        signature: URL_SAFE_NO_PAD.encode(signature),
    };

    let url = format!(
        "{}{}",
        pds_url.trim_end_matches('/'),
        crypto::OAUTH_CONSENT_APPROVE_PATH
    );
    let response = core
        .pds_client()
        .client()
        .post(url)
        .json(&request)
        .send()
        .await
        .map_err(|e| {
            ConsentError::Shared(SharedFailure::NetworkError {
                message: e.to_string(),
            })
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(match status.as_u16() {
            400 => ConsentError::AlreadyResolved,
            401 => ConsentError::ApprovalRejected,
            // 403 is the server's distinct "sign-in number mismatch" — the request stays
            // pending, so the screen keeps the review open for a retype. (No pre-Phase-C
            // server returns 403 from this route.)
            403 => ConsentError::MatchCodeMismatch,
            404 => ConsentError::RequestNotFound,
            405 => ConsentError::Shared(SharedFailure::UnsupportedHost),
            429 => ConsentError::Shared(SharedFailure::RateLimited {
                retry_after: response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
            }),
            status => ConsentError::Shared(SharedFailure::ServerError {
                status,
                message: format!("consent request failed with HTTP {status}"),
            }),
        });
    }

    let response: ApprovalResponse = response.json().await.map_err(|e| {
        ConsentError::Shared(SharedFailure::InvalidResponse {
            message: e.to_string(),
        })
    })?;
    if response.did != did {
        return Err(ConsentError::DidMismatch);
    }
    // The recorded outcome must match the decision we signed: an approval reports `approved`, a
    // denial `denied`. Anything else is a malformed/unexpected response, not a success to display.
    let expected_status = if decision == crypto::OAUTH_CONSENT_DECISION_APPROVE {
        "approved"
    } else {
        "denied"
    };
    if response.status != expected_status {
        return Err(ConsentError::Shared(SharedFailure::InvalidResponse {
            message: "server returned a decision status that did not match the submitted decision"
                .into(),
        }));
    }
    Ok(ConsentDecision {
        status: response.status,
        did: did.into(),
    })
}

#[cfg(test)]
mod tests {
    use httpmock::{Method::GET, Method::HEAD, Method::POST, Mock, MockServer};
    use serde_json::json;

    use super::*;
    use crate::device_key::DevicePublicKey;

    const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const SERVER_DID: &str = "did:web:pds.example.com";
    const CLIENT_ID: &str = "https://app.example.com/client-metadata.json";
    const REQUEST_ID: &str = "poauth_test";
    const TIMESTAMP: i64 = 1_720_000_000;

    fn reset_identity(core: &crate::oauth::Core, did: &str) -> DevicePublicKey {
        core.identities().add_identity(did).unwrap();
        core.identities().get_or_create_device_key(did).unwrap()
    }

    async fn discovery_mocks<'a>(server: &'a MockServer) -> (Mock<'a>, Mock<'a>, Mock<'a>) {
        let did_path = format!("/{DID}");
        let pds_url = server.base_url();
        let plc = server
            .mock_async(move |when, then| {
                when.method(GET).path(did_path);
                then.status(200).json_body(json!({
                    "id": DID,
                    "alsoKnownAs": ["at://alice.example.com"],
                    "verificationMethod": [],
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": pds_url,
                    }],
                }));
            })
            .await;
        let head = server
            .mock_async(|when, then| {
                when.method(HEAD).path("/");
                then.status(200);
            })
            .await;
        let describe = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/xrpc/com.atproto.server.describeServer");
                then.status(200).json_body(json!({
                    "did": SERVER_DID,
                    "availableUserDomains": [".example.com"],
                }));
            })
            .await;
        (plc, head, describe)
    }

    #[tokio::test]
    async fn preview_returns_the_pending_request() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        let preview = server
            .mock_async(|when, then| {
                when.method(GET).path("/oauth/authorize/consent-request");
                then.status(200).json_body(json!({
                    "requestId": REQUEST_ID,
                    "clientId": CLIENT_ID,
                    "clientName": "Test App",
                    "redirectUri": "https://app.example.com/callback",
                    "origin": "https://app.example.com",
                    "ip": "203.0.113.5",
                    "requestedScope": ["atproto", "transition:generic"],
                    "loginHint": null,
                }));
            })
            .await;

        let client = crate::pds_client::new_for_test(server.base_url());
        let result = preview_oauth_consent_impl(&client, DID, "user_code", "ABCD-2345")
            .await
            .unwrap();

        preview.assert_async().await;
        assert_eq!(result.request_id, REQUEST_ID);
        assert_eq!(result.client_name.as_deref(), Some("Test App"));
        assert_eq!(
            result.requested_scope,
            vec!["atproto", "transition:generic"]
        );
    }

    #[tokio::test]
    async fn preview_by_request_id_queries_the_request_id_dimension() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        // The scan path re-fetches the request server-side by request_id — never trusting the QR
        // contents for display. Assert the query rides on the `request_id` dimension.
        let preview = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/oauth/authorize/consent-request")
                    .query_param("request_id", REQUEST_ID);
                then.status(200).json_body(json!({
                    "requestId": REQUEST_ID,
                    "clientId": CLIENT_ID,
                    "clientName": "Test App",
                    "redirectUri": "https://app.example.com/callback",
                    "origin": "https://app.example.com",
                    "ip": "203.0.113.5",
                    "requestedScope": ["atproto", "transition:generic"],
                    "loginHint": null,
                }));
            })
            .await;

        let client = crate::pds_client::new_for_test(server.base_url());
        let result = preview_oauth_consent_impl(&client, DID, "request_id", REQUEST_ID)
            .await
            .unwrap();

        preview.assert_async().await;
        assert_eq!(result.request_id, REQUEST_ID);
        assert_eq!(result.client_name.as_deref(), Some("Test App"));
    }

    #[tokio::test]
    async fn preview_maps_404_to_request_not_found() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        let _preview = server
            .mock_async(|when, then| {
                when.method(GET).path("/oauth/authorize/consent-request");
                then.status(404)
                    .json_body(json!({ "error": { "code": "NotFound" } }));
            })
            .await;

        let result = preview_oauth_consent_impl(
            &crate::pds_client::new_for_test(server.base_url()),
            DID,
            "user_code",
            "NOPE-0000",
        )
        .await;
        assert!(matches!(result, Err(ConsentError::RequestNotFound)));
    }

    #[tokio::test]
    async fn confirm_sends_the_signed_envelope_and_returns_status() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        let key = reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        let nonce = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let envelope = crypto::encode_oauth_consent_envelope(
            SERVER_DID,
            DID,
            &key.key_id,
            REQUEST_ID,
            CLIENT_ID,
            "approve",
            "atproto transition:generic",
            TIMESTAMP,
            &nonce,
        );
        let signature =
            crate::identity_store::per_did_sign_closure(core.signer(), DID).unwrap()(&envelope)
                .unwrap();
        // Clone the values the matcher closure consumes so `nonce` stays live for the call below.
        let nonce_body = nonce.clone();
        let signing_key = key.key_id.clone();
        let approve = server
            .mock_async(move |when, then| {
                when.method(POST)
                    .path("/oauth/authorize/approve")
                    .json_body(json!({
                        "did": DID,
                        "signingKey": signing_key,
                        "requestId": REQUEST_ID,
                        "decision": "approve",
                        "grantedScope": "atproto transition:generic",
                        "timestamp": TIMESTAMP,
                        "nonce": nonce_body,
                        "signature": URL_SAFE_NO_PAD.encode(signature),
                    }));
                then.status(200)
                    .json_body(json!({ "status": "approved", "did": DID }));
            })
            .await;

        let client = crate::pds_client::new_for_test(server.base_url());
        let core = &core.with_pds_client(client);
        let result = confirm_with_nonce(
            core,
            DID,
            REQUEST_ID,
            CLIENT_ID,
            "approve",
            "atproto transition:generic",
            None,
            &nonce,
        )
        .await
        .unwrap();

        approve.assert_async().await;
        assert_eq!(result.status, "approved");
        assert_eq!(result.did, DID);
    }

    /// The push-delivered (number-matching) path: the typed number rides the approval body
    /// outside the signed envelope, and the server's 403 "number mismatch" maps to its own
    /// error so the screen can keep the review open for a retype.
    #[tokio::test]
    async fn confirm_sends_the_match_code_and_maps_a_mismatch_distinctly() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        let key = reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        let nonce = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let envelope = crypto::encode_oauth_consent_envelope(
            SERVER_DID,
            DID,
            &key.key_id,
            REQUEST_ID,
            CLIENT_ID,
            "approve",
            "atproto",
            TIMESTAMP,
            &nonce,
        );
        let signature =
            crate::identity_store::per_did_sign_closure(core.signer(), DID).unwrap()(&envelope)
                .unwrap();
        let nonce_body = nonce.clone();
        let signing_key = key.key_id.clone();
        let approve = server
            .mock_async(move |when, then| {
                when.method(POST)
                    .path("/oauth/authorize/approve")
                    .json_body(json!({
                        "did": DID,
                        "signingKey": signing_key,
                        "requestId": REQUEST_ID,
                        "decision": "approve",
                        "grantedScope": "atproto",
                        "matchCode": "42",
                        "timestamp": TIMESTAMP,
                        "nonce": nonce_body,
                        "signature": URL_SAFE_NO_PAD.encode(signature),
                    }));
                then.status(403)
                    .json_body(json!({ "error": { "code": "Forbidden", "message": "sign-in number mismatch" } }));
            })
            .await;

        let client = crate::pds_client::new_for_test(server.base_url());
        let core = &core.with_pds_client(client);
        let result = confirm_with_nonce(
            core,
            DID,
            REQUEST_ID,
            CLIENT_ID,
            "approve",
            "atproto",
            Some("42"),
            &nonce,
        )
        .await;

        approve.assert_async().await;
        assert!(matches!(result, Err(ConsentError::MatchCodeMismatch)));
    }

    /// A preview without `matchRequired` — every pre-Phase-C server — deserializes with the
    /// requirement off, so old hosts keep working unchanged.
    #[tokio::test]
    async fn preview_defaults_match_required_off_for_older_servers() {
        let core = &crate::test_support::core_at(TIMESTAMP as u64);
        reset_identity(core, DID);
        let server = MockServer::start_async().await;
        let (_plc, _head, _describe) = discovery_mocks(&server).await;
        let _preview = server
            .mock_async(|when, then| {
                when.method(GET).path("/oauth/authorize/consent-request");
                then.status(200).json_body(json!({
                    "requestId": REQUEST_ID,
                    "clientId": CLIENT_ID,
                    "clientName": "Test App",
                    "redirectUri": "https://app.example.com/callback",
                    "origin": null,
                    "ip": null,
                    "requestedScope": ["atproto"],
                    "loginHint": null,
                }));
            })
            .await;

        let client = crate::pds_client::new_for_test(server.base_url());
        let result = preview_oauth_consent_impl(&client, DID, "user_code", "ABCD-2345")
            .await
            .unwrap();
        assert!(!result.match_required);
        assert!(result.cards.is_empty());
        assert_eq!(result.connector_host, None);
    }

    /// The server's cards and connector host deserialize as-is, including an icon or level this build doesn't know.
    #[test]
    fn preview_carries_the_servers_cards() {
        let preview: ConsentPreview = serde_json::from_value(json!({
            "requestId": REQUEST_ID,
            "clientId": CLIENT_ID,
            "clientName": null,
            "redirectUri": "https://app.example.com/callback",
            "origin": null,
            "ip": null,
            "requestedScope": ["atproto", "repo:app.bsky.feed.post"],
            "loginHint": null,
            "cards": [{
                "icon": "somethingNew",
                "title": "Your Bluesky activity",
                "description": "Posts",
                "level": "default",
                "warning": null,
                "details": ["Create, update or delete posts"],
                "grantValues": ["repo:app.bsky.feed.post"],
                "tokens": ["repo:app.bsky.feed.post"],
            }],
            "connectorHost": "mcp.example.com",
        }))
        .unwrap();
        assert_eq!(preview.cards.len(), 1);
        assert_eq!(preview.cards[0].icon, "somethingNew");
        assert_eq!(preview.connector_host.as_deref(), Some("mcp.example.com"));
        assert_eq!(preview.cards[0].grant_values, ["repo:app.bsky.feed.post"]);
    }

    #[tokio::test]
    async fn confirm_maps_status_codes_to_typed_errors() {
        for (status, want_already_resolved) in [(400, true), (401, false), (404, false)] {
            let server = MockServer::start_async().await;
            let core = &crate::test_support::core_at(TIMESTAMP as u64)
                .with_pds_client(crate::pds_client::new_for_test(server.base_url()));
            reset_identity(core, DID);
            let (_plc, _head, _describe) = discovery_mocks(&server).await;
            let _approve = server
                .mock_async(move |when, then| {
                    when.method(POST).path("/oauth/authorize/approve");
                    then.status(status);
                })
                .await;
            let nonce = URL_SAFE_NO_PAD.encode([status as u8; 32]);
            let result = confirm_with_nonce(
                core, DID, REQUEST_ID, CLIENT_ID, "approve", "atproto", None, &nonce,
            )
            .await;
            if want_already_resolved {
                assert!(matches!(result, Err(ConsentError::AlreadyResolved)));
            } else {
                assert!(result.is_err());
            }
        }
    }
}
