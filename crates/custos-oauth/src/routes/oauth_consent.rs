// pattern: Imperative Shell

//! The wallet-confirmed (passwordless) half of OAuth consent. Four endpoints, all keyed off the
//! single-use `pending_oauth_authorizations` row the consent page
//! (`oauth_authorize::get_authorization`) created:
//!
//! - `GET /oauth/authorize/consent-request` — wallet preview: client/origin/scope for a
//!   `user_code`, plus `matchRequired` when a push was dispatched
//! - `GET /oauth/authorize/status` — browser poll (`slow_down`-throttled), returns `{status}`
//! - `POST /oauth/authorize/approve` — device-key-signed approve/deny of a request
//! - `POST /oauth/authorize/complete` — browser exchanges an approved request for the code
//!
//! Approval is proven with a canonical device-key envelope in the `sovereign_session` mold
//! (`crypto::encode_oauth_consent_envelope`), verified against the account's **authoritative**
//! current signing authority (`identity::authority` — a did:plc rotation set, or a self-hosted
//! did:web's `#device` key), never the cached DID doc. The envelope binds `request_id`,
//! `client_id`, the decision, and a hash of the granted scope set, so an approval cannot be
//! replayed onto a different request, flipped from a denial, or widened. Replay of the same
//! envelope onto its own request is stopped by the single-use guarded status transition (the
//! `request_id` binding + single-use row together subsume a nonce store).
//!
//! **Push-to-approve (Phase C).** When the consent page dispatched a `login-approval` push for
//! the request (`pending.match_code` set), an approval must additionally present the two-digit
//! number the sign-in page displays — the mandatory anti-MFA-fatigue proof that the approver can
//! see the login surface. It is checked server-side, outside the envelope, after the signature
//! and authority checks; a mismatch is a 403 that leaves the request pending, and a denial never
//! requires it.
//!
//! Redirects read `response_mode` back off the pending row (`auth/oauth_response_mode.rs`) so
//! every answer arrives in the mode the client requested. This module never imports another
//! route handler.

use std::time::{Duration, Instant};

use axum::{
    extract::{Form, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use common::{ApiError, ApiResultExt, ErrorCode, SOVEREIGN_TIMESTAMP_WINDOW_SECS};
use serde::{Deserialize, Serialize};

use crate::db::pending_oauth_authorizations::{
    approve_pending_authorization, complete_pending_authorization, deny_pending_authorization,
    get_pending_by_request_id, get_pending_by_user_code, insert_oauth_consent_audit_event,
    OAuthConsentAuditEventType,
};
use crate::oauth_templates::{build_code_redirect, error_page};
use custos_core::auth::oauth_resource::{connector_host, connector_resource};
use custos_core::auth::signed_proof::{decode_canonical_base64url, NONCE_BYTES, SIGNATURE_BYTES};
use custos_core::auth::token::generate_token;
use custos_core::identity::authority::{authorized_signing_keys, AuthorityError, AuthoritySet};
use custos_core::identity::resolution::resolve_handle_to_did;
use custos_core::CoreState;
use custos_db::oauth::store_authorization_code;

/// Minimum spacing between accepted status polls for one request; a faster poll gets the
/// `slow_down` 429 the page's JS backs off on (the `claim_polling` discipline).
const STATUS_POLL_MIN_INTERVAL: Duration = Duration::from_secs(2);

// ── Shared helpers ──────────────────────────────────────────────────────────────

/// A request that is no longer approvable — absent, terminal, or lapsed — maps to one uniform
/// response so the caller can't probe request state beyond "pending or not".
fn not_approvable() -> ApiError {
    ApiError::new(
        ErrorCode::NotFound,
        "authorization request not found or expired",
    )
}

/// Signature / authority / binding failures share one message so the surface reveals nothing about
/// which check failed.
fn approval_rejected() -> ApiError {
    ApiError::new(
        ErrorCode::AuthenticationRequired,
        "consent approval rejected",
    )
}

/// A push-delivered request was approved without the number displayed on the login surface.
/// Deliberately distinct (403) from `approval_rejected` (401): this check runs only after the
/// envelope verified against the account's authoritative keys, so the caller is the genuine
/// wallet and telling it "wrong number, ask the user to re-read the page" is not an oracle —
/// while the request stays pending so the user can retype.
fn match_code_rejected() -> ApiError {
    ApiError::new(ErrorCode::Forbidden, "sign-in number mismatch")
}

/// Reduce the wallet's requested granted-scope string to the tokens actually on offer: `atproto` is
/// always granted (never optional), and every other token is kept only if it was part of the
/// request's snapshotted `requested_scope`. This mirrors `oauth_authorize`'s reduction filter, so a
/// tampered/injected token that was never requested cannot add scope — only narrow it.
fn reduce_granted_scope(requested_scope: &str, wallet_granted: &str) -> String {
    let wallet: Vec<&str> = wallet_granted.split_whitespace().collect();
    requested_scope
        .split_whitespace()
        .filter(|t| *t == "atproto" || wallet.contains(t))
        .collect::<Vec<_>>()
        .join(" ")
}

// ── Preview ─────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ConsentRequestQuery {
    /// Typed path: the human-entered `user_code`. Exactly one of `user_code` / `request_id`.
    user_code: Option<String>,
    /// Handoff path: the `request_id` carried by the "Open in Obsign" link.
    request_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRequestPreview {
    request_id: String,
    client_id: String,
    client_name: Option<String>,
    redirect_uri: String,
    origin: Option<String>,
    ip: Option<String>,
    requested_scope: Vec<String>,
    login_hint: Option<String>,
    /// Whether approval requires the two-digit number displayed on the sign-in page (true iff a
    /// `login-approval` push was dispatched for this request — the mandatory anti-MFA-fatigue
    /// mitigation on the wallet-notified channel). The number itself is never in this response:
    /// it is the proof the approver can see the login surface.
    match_required: bool,
    /// The capability cards the sign-in page shows, so the wallet reviews the same summary.
    cards: Vec<custos_core::consent_summary::ConsentCard>,
    /// The connector's host when this is a connector request (ADR-0042), so the wallet shows the
    /// same unbound-access notice as the sign-in page. Null for every other request.
    connector_host: Option<String>,
}

/// The cards snapshotted when the page rendered; a row written before the snapshot existed is
/// summarized from its expanded scope alone (no permission-set titles, raw space NSIDs).
fn preview_cards(
    snapshot: Option<&str>,
    scope: &str,
) -> Vec<custos_core::consent_summary::ConsentCard> {
    snapshot
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_else(|| {
            custos_core::consent_summary::build_consent_summary(
                scope,
                &[],
                &custos_core::scope_display::space_displays_without_resolution(scope),
            )
        })
}

/// `GET /oauth/authorize/consent-request` — the wallet's preview of a pending request, resolved by
/// `user_code` (typed) or `request_id` (handoff). Returns 404 for anything not currently pending so
/// a guessed code reveals nothing.
pub async fn get_consent_request(
    State(state): State<CoreState>,
    Query(query): Query<ConsentRequestQuery>,
) -> Result<Json<ConsentRequestPreview>, ApiError> {
    let pending = match (&query.user_code, &query.request_id) {
        (Some(code), None) => get_pending_by_user_code(&state.db, code).await?,
        (None, Some(request_id)) => get_pending_by_request_id(&state.db, request_id).await?,
        _ => {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "exactly one of userCode or requestId is required",
            ))
        }
    };
    let pending = pending.filter(|p| p.status == "pending" && !p.is_expired);
    let Some(p) = pending else {
        return Err(not_approvable());
    };
    let cards = preview_cards(p.consent_cards.as_deref(), &p.requested_scope);
    // A stored resource that no longer classifies reads as none, as on the sign-in page; the
    // token endpoint refuses its code.
    let connector_host = connector_resource(&state.config, p.resource.as_deref())
        .ok()
        .flatten()
        .map(connector_host);
    Ok(Json(ConsentRequestPreview {
        cards,
        connector_host,
        request_id: p.request_id,
        client_id: p.client_id,
        client_name: p.client_name,
        redirect_uri: p.redirect_uri,
        origin: p.origin,
        ip: p.ip,
        requested_scope: p
            .requested_scope
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        login_hint: p.login_hint,
        match_required: p.match_code.is_some(),
    }))
}

// ── Status poll ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct StatusQuery {
    request_id: String,
}

#[derive(Serialize)]
struct StatusResponse {
    status: &'static str,
}

/// `GET /oauth/authorize/status?request_id=…` — the consent page's poll. Throttled per request with
/// the `slow_down` discipline (429 when polled faster than `STATUS_POLL_MIN_INTERVAL`), and reports
/// a derived `expired` for a lapsed or reclaimed request so the page stops.
pub async fn get_authorization_status(
    State(state): State<CoreState>,
    Query(query): Query<StatusQuery>,
) -> Response {
    // slow_down throttle, reusing the shared poll tracker with a namespaced key so it can't collide
    // with agent claim-poll marks. A poll faster than the interval gets a 429 the page backs off on.
    {
        let key = format!("consent:{}", query.request_id);
        let mut tracker = state.poll_tracker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = tracker.get(&key) {
            if last.elapsed() < STATUS_POLL_MIN_INTERVAL {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(StatusResponse {
                        status: "slow_down",
                    }),
                )
                    .into_response();
            }
        }
        tracker.insert(key, Instant::now());
    }

    let pending = match get_pending_by_request_id(&state.db, &query.request_id).await {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let status = match pending {
        // Absent (never created or reclaimed) reads as expired so the page stops polling.
        None => "expired",
        Some(p) if p.status == "pending" && p.is_expired => "expired",
        Some(p) => match p.status.as_str() {
            "pending" => "pending",
            "approved" => "approved",
            "denied" => "denied",
            "completed" => "completed",
            _ => "expired",
        },
    };
    Json(StatusResponse { status }).into_response()
}

// ── Approve / deny ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalRequest {
    did: String,
    signing_key: String,
    request_id: String,
    /// `"approve"` or `"deny"` — bound into the signed envelope so a captured denial cannot be
    /// replayed as an approval.
    decision: String,
    /// Space-joined granted-scope string the wallet chose (empty for a denial). Signed verbatim.
    #[serde(default)]
    granted_scope: String,
    /// The two-digit number the user read off the sign-in page. Required to approve a request
    /// for which a `login-approval` push was dispatched; ignored otherwise. Deliberately outside
    /// the signed envelope — it is a liveness/visibility proof checked server-side against the
    /// stored code (like the `login_hint` binding), not a statement the key needs to attest.
    #[serde(default)]
    match_code: Option<String>,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalResponse {
    status: &'static str,
    did: String,
}

/// Whether a client-supplied `login_hint` denotes the approving account.
///
/// The hint is whatever the client forwarded from the user and is entirely unverified. An atproto
/// client sends the handle the user typed far more often than a DID, so this is deliberately not a
/// string comparison against `did` — that comparison rejected every honest sign-in whose client
/// passed a handle.
///
/// A handle binds only when **both** halves of the atproto bidirectional rule hold: the account's
/// authoritative state asserts it in `alsoKnownAs`, and the handle resolves back to this DID.
/// Assertion alone is the account's own claim — `alsoKnownAs` is writable by whoever controls the
/// DID, so any account could otherwise claim any handle and approve a request named for someone
/// else. `authority` carries that assertion read from the same authoritative source as the signing
/// keys, never the `did_documents` cache (which a Custos-hosted did:web account can rewrite under
/// session auth).
///
/// A hint that does not denote this account is `Ok(false)`, including a structurally invalid one —
/// `Err` stays reserved for a lookup the server could not complete at all, so an internal failure
/// keeps its own status instead of reading as a rejected approval. Note that a DNS/well-known
/// outage resolves to `Ok(None)` rather than an error, so a user-domain handle is refused while its
/// resolution is down; entering the DID still binds, since that path performs no resolution.
async fn hint_binds_account(
    state: &CoreState,
    hint: &str,
    did: &str,
    authority: &AuthoritySet,
) -> Result<bool, ApiError> {
    match custos_core::identity::handle::normalize_login_hint(hint) {
        Some(custos_core::identity::handle::LoginHint::Did(hint_did)) => Ok(hint_did == did),
        Some(custos_core::identity::handle::LoginHint::Handle(handle)) => {
            if !authority.asserts_handle(&handle) {
                return Ok(false);
            }
            Ok(resolve_handle_to_did(state, &handle).await?.as_deref() == Some(did))
        }
        None => Ok(false),
    }
}

/// `POST /oauth/authorize/approve` — verify a device-key-signed approve/deny envelope against the
/// account's authoritative current signing authority and terminate the request accordingly.
pub async fn post_authorization_approve(
    State(state): State<CoreState>,
    Json(request): Json<ApprovalRequest>,
) -> Result<Json<ApprovalResponse>, ApiError> {
    // 1. Cheap syntactic gates before any DB or network work.
    let signature = decode_canonical_base64url(&request.signature, SIGNATURE_BYTES)
        .and_then(|bytes| <[u8; SIGNATURE_BYTES]>::try_from(bytes).ok())
        .ok_or_else(approval_rejected)?;
    if decode_canonical_base64url(&request.nonce, NONCE_BYTES).is_none() {
        return Err(approval_rejected());
    }
    let approve = match request.decision.as_str() {
        crypto::OAUTH_CONSENT_DECISION_APPROVE => true,
        crypto::OAUTH_CONSENT_DECISION_DENY => false,
        _ => return Err(approval_rejected()),
    };
    let now = custos_core::time::unix_now_secs();
    if now.abs_diff(request.timestamp) > SOVEREIGN_TIMESTAMP_WINDOW_SECS as u64 {
        return Err(approval_rejected());
    }

    // 2. Load the pending request; it must be currently approvable.
    let pending = get_pending_by_request_id(&state.db, &request.request_id)
        .await?
        .filter(|p| p.status == "pending" && !p.is_expired)
        .ok_or_else(not_approvable)?;

    // 3. The approving DID must be a local active account so the authorization code can be issued
    //    against it. Any `login_hint` binding is deferred to step 6, which needs the authoritative
    //    state step 5 fetches.
    if !custos_db::accounts::active_local_account_exists(&state.db, &request.did).await? {
        return Err(approval_rejected());
    }

    // 4. The granted scope the wallet signed over is the verbatim `granted_scope` string (empty for
    //    a denial); the stored set is that, reduced to what was actually requested.
    let signed_scope = if approve {
        request.granted_scope.as_str()
    } else {
        ""
    };
    let stored_scope = reduce_granted_scope(&pending.requested_scope, signed_scope);

    // 5. Verify the envelope signature, then confirm the signing key is in the account's
    //    authoritative current signing authority (never the cached DID doc). Signature first, so an
    //    invalid signature never triggers the outbound authority lookup.
    let server_did = state.config.resolve_server_did();
    let envelope = crypto::encode_oauth_consent_envelope(
        &server_did,
        &request.did,
        &request.signing_key,
        &request.request_id,
        &pending.client_id,
        &request.decision,
        signed_scope,
        request.timestamp,
        &request.nonce,
    );
    let signing_key = crypto::DidKeyUri(request.signing_key.clone());
    crypto::verify_did_key_signature(&signing_key, &envelope, &signature)
        .map_err(|_| approval_rejected())?;

    let authority = authorized_signing_keys(&state, &request.did)
        .await
        .map_err(|error| match error {
            AuthorityError::Unauthorized(_) => approval_rejected(),
            AuthorityError::Lookup(err) => err,
        })?;
    if !authority.authorizes(&request.signing_key) {
        return Err(approval_rejected());
    }

    // 6. Account binding: a `login_hint` pre-names the account the client expects to approve, so an
    //    approval by anyone else is refused. It is bound here rather than up front because the hint
    //    is usually a handle, and resolving one belongs against the same authoritative state step 5
    //    just read — and sitting behind `authorizes` means only a genuine key holder can drive the
    //    outbound handle resolution it may perform.
    if let Some(hint) = pending.login_hint.as_deref() {
        if !hint_binds_account(&state, hint, &request.did, &authority).await? {
            return Err(approval_rejected());
        }
    }

    // 6b. Number matching (Phase C): once a `login-approval` push was dispatched for this
    //    request, an APPROVAL must present the number displayed on the sign-in page — the
    //    mandatory anti-MFA-fatigue proof that the approver can see the login surface. A wrong
    //    number is rejected WITHOUT terminating the request (the user re-reads and retypes; the
    //    approve route's per-IP rate limit bounds guessing). A denial deliberately skips the
    //    check: declining must never be harder than approving, and the recipient of an
    //    unsolicited prompt is exactly who should be able to kill it.
    if approve {
        if let Some(expected) = pending.match_code.as_deref() {
            if request.match_code.as_deref() != Some(expected) {
                return Err(match_code_rejected());
            }
        }
    }

    // 7. Terminate the request and audit it in one transaction. The guarded UPDATE is the single-use
    //    point: a replayed envelope lands on an already-terminal row and wins nothing.
    let mut tx = state.db.begin().await.or_internal_as(
        "failed to begin consent approval transaction",
        "failed to record decision",
    )?;
    let won = if approve {
        approve_pending_authorization(&mut *tx, &request.request_id, &request.did, &stored_scope)
            .await?
    } else {
        deny_pending_authorization(&mut *tx, &request.request_id, &request.did).await?
    };
    if !won {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "authorization request already resolved",
        ));
    }
    let (event, detail) = if approve {
        (
            OAuthConsentAuditEventType::Approved,
            serde_json::json!({ "granted_scope": stored_scope }).to_string(),
        )
    } else {
        (
            OAuthConsentAuditEventType::Denied,
            serde_json::json!({}).to_string(),
        )
    };
    insert_oauth_consent_audit_event(
        &mut *tx,
        &uuid::Uuid::new_v4().to_string(),
        &request.request_id,
        Some(&request.did),
        &pending.client_id,
        event,
        Some(&detail),
    )
    .await?;
    tx.commit().await.or_internal_as(
        "failed to commit consent approval transaction",
        "failed to record decision",
    )?;

    tracing::info!(
        account_did = %request.did,
        client_id = %pending.client_id,
        decision = %request.decision,
        authority = %authority.source,
        "wallet-confirmed OAuth consent decision recorded"
    );
    Ok(Json(ApprovalResponse {
        status: if approve { "approved" } else { "denied" },
        did: request.did,
    }))
}

// ── Complete ────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CompleteForm {
    request_id: String,
}

/// The shared error page for every way `post_authorization_complete` can fail after the
/// `approved → completed` transition starts (begin, code insert, or commit) — all three leave
/// the request retryable, so all three tell the user the same thing.
fn issuance_failed_page() -> Response {
    error_page(
        "Server Error",
        "Failed to issue the authorization code. Please try again.",
    )
    .into_response()
}

/// `POST /oauth/authorize/complete` — the browser exchanges an approved request for an
/// authorization code and is redirected back to the client. The guarded `approved → completed`
/// transition mints at most one code; a no-JS "I've approved — continue" button and the page's JS
/// poller both post here.
pub async fn post_authorization_complete(
    State(state): State<CoreState>,
    Form(form): Form<CompleteForm>,
) -> Response {
    let issuer = state.config.issuer().to_string();

    // The guarded transition, authorization-code insert, and completion audit share one transaction:
    // a failed code insert rolls the `approved → completed` transition back, so the request stays
    // retryable instead of being consumed with no code ever issued.
    let token = generate_token();
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(error = %e, "failed to begin consent completion transaction");
            return issuance_failed_page();
        }
    };

    let completed = match complete_pending_authorization(&mut *tx, &form.request_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            // Not in `approved` state: still pending, denied, expired, or already completed.
            return error_page(
                "Not Ready",
                "This authorization request has not been approved yet, or has already been used. \
                 Return to the app and start again if needed.",
            )
            .into_response();
        }
        Err(e) => return e.into_response(),
    };

    if let Err(e) = store_authorization_code(
        &mut *tx,
        &token.hash,
        &completed.client_id,
        &completed.account_did,
        &completed.code_challenge,
        &completed.code_challenge_method,
        &completed.redirect_uri,
        &completed.granted_scope,
        completed.dpop_jkt.as_deref(),
        completed.resource.as_deref(),
        completed.client_scope.as_deref(),
    )
    .await
    {
        tracing::error!(error = %e, "failed to store authorization code for wallet consent");
        return issuance_failed_page();
    }

    if let Err(e) = insert_oauth_consent_audit_event(
        &mut *tx,
        &uuid::Uuid::new_v4().to_string(),
        &form.request_id,
        Some(&completed.account_did),
        &completed.client_id,
        OAuthConsentAuditEventType::Completed,
        Some(&serde_json::json!({ "granted_scope": completed.granted_scope }).to_string()),
    )
    .await
    {
        return e.into_response();
    }

    if let Err(e) = tx.commit().await {
        tracing::error!(error = %e, "failed to commit consent completion transaction");
        return issuance_failed_page();
    }

    // Answer in the response mode the client asked for at PAR/authorize time (carried on
    // the pending row) — a fragment-mode browser client only ever reads `location.hash`.
    // The stored value was validated before it was written, so an unparseable one means
    // row tampering/drift; falling back to `query` (the protocol default) is the honest
    // degraded answer rather than a hard failure after consent already happened.
    let mode =
        crate::auth::oauth_response_mode::ResponseMode::parse(Some(&completed.response_mode))
            .unwrap_or(crate::auth::oauth_response_mode::ResponseMode::Query);
    build_code_redirect(
        &completed.redirect_uri,
        &token.plaintext,
        &completed.state,
        &issuer,
        mode,
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey};
    use serde_json::{json, Value};
    use tower::ServiceExt;
    use wiremock::{
        matchers::{method as wm_method, path as wm_path},
        Mock, MockServer, ResponseTemplate,
    };

    use crate::db::pending_oauth_authorizations::NewPendingOAuthAuthorization;
    use crate::test_support;
    use crate::test_support::{test_app, test_state_with_plc_url};
    use custos_core::CoreState;
    use custos_db::oauth::register_oauth_client;

    const CLIENT_ID: &str = "https://app.example.com/client-metadata.json";
    const CLIENT_METADATA: &str =
        r#"{"redirect_uris":["https://app.example.com/callback"],"client_name":"Test App"}"#;
    const REDIRECT_URI: &str = "https://app.example.com/callback";
    const DID: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    const REQUESTED_SCOPE: &str = "atproto transition:generic";

    struct TestKey {
        did: String,
        signing_key: SigningKey,
    }

    fn p256_key() -> TestKey {
        let generated = crypto::generate_p256_keypair().unwrap();
        let signing_key = SigningKey::from_bytes((&*generated.private_key_bytes).into()).unwrap();
        TestKey {
            did: generated.key_id.0,
            signing_key,
        }
    }

    fn sign(key: &TestKey, message: &[u8]) -> String {
        let sig: P256Signature = key.signing_key.sign(message);
        URL_SAFE_NO_PAD.encode(sig.normalize_s().to_bytes())
    }

    async fn setup(plc: &MockServer) -> CoreState {
        let state = test_state_with_plc_url(plc.uri()).await;
        register_oauth_client(&state.db, CLIENT_ID, CLIENT_METADATA)
            .await
            .unwrap();
        test_support::seed_handle(&state.db, "owner.example.com", DID).await;
        state
    }

    async fn seed_pending(state: &CoreState, request_id: &str, login_hint: Option<&str>) {
        seed_pending_for(state, request_id, login_hint, None).await;
    }

    async fn seed_pending_for(
        state: &CoreState,
        request_id: &str,
        login_hint: Option<&str>,
        resource: Option<&str>,
    ) {
        let new = NewPendingOAuthAuthorization {
            request_id,
            user_code: "TEST-CODE",
            client_id: CLIENT_ID,
            client_name: Some("Test App"),
            redirect_uri: REDIRECT_URI,
            code_challenge: "e3b0c44298fc1c149afb",
            code_challenge_method: "S256",
            state: "teststate",
            response_type: "code",
            response_mode: "query",
            requested_scope: REQUESTED_SCOPE,
            login_hint,
            origin: Some("https://app.example.com"),
            ip: Some("203.0.113.5"),
            user_agent: Some("test/1.0"),
            dpop_jkt: None,
            resource,
            client_scope: None,
            consent_cards: None,
            ttl_secs: 300,
        };
        crate::db::pending_oauth_authorizations::insert_pending_authorization(&state.db, &new)
            .await
            .unwrap();
    }

    async fn mount_audit_log(plc: &MockServer, rotation_keys: &[&str]) {
        mount_audit_log_with_aka(plc, rotation_keys, "at://owner.example.com").await;
    }

    async fn mount_audit_log_with_aka(plc: &MockServer, rotation_keys: &[&str], aka: &str) {
        let log = json!([{
            "did": DID,
            "cid": "bafy-head",
            "createdAt": "2026-07-18T00:00:00Z",
            "nullified": false,
            "operation": {
                "type": "plc_operation",
                "prev": null,
                "rotationKeys": rotation_keys,
                "verificationMethods": {},
                "alsoKnownAs": [aka],
                "services": {}
            }
        }]);
        Mock::given(wm_method("GET"))
            .and(wm_path(format!("/{DID}/log/audit")))
            .respond_with(ResponseTemplate::new(200).set_body_json(log))
            .mount(plc)
            .await;
    }

    fn approval_body(
        state: &CoreState,
        key: &TestKey,
        request_id: &str,
        decision: &str,
        granted_scope: &str,
        timestamp: i64,
        nonce_fill: u8,
    ) -> Value {
        let nonce = URL_SAFE_NO_PAD.encode([nonce_fill; NONCE_BYTES]);
        let envelope = crypto::encode_oauth_consent_envelope(
            &state.config.resolve_server_did(),
            DID,
            &key.did,
            request_id,
            CLIENT_ID,
            decision,
            granted_scope,
            timestamp,
            &nonce,
        );
        json!({
            "did": DID,
            "signingKey": key.did,
            "requestId": request_id,
            "decision": decision,
            "grantedScope": granted_scope,
            "timestamp": timestamp,
            "nonce": nonce,
            "signature": sign(key, &envelope),
        })
    }

    async fn post_json(state: CoreState, uri: &str, body: Value) -> axum::response::Response {
        test_app(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn get(state: CoreState, uri: &str) -> axum::response::Response {
        test_app(state)
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body_json(resp: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    // A NULL-password (sovereign / migrated) account completes a full authorization-code login
    // using only the wallet — the lockout this whole path removes.
    #[tokio::test]
    async fn passwordless_account_completes_full_authorization_via_wallet() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_flow";
        seed_pending(&state, request_id, None).await;

        // Preview reflects the request.
        let preview = body_json(
            get(
                state.clone(),
                "/oauth/authorize/consent-request?user_code=TEST-CODE",
            )
            .await,
        )
        .await;
        assert_eq!(preview["clientName"], "Test App");
        assert_eq!(preview["requestId"], request_id);
        assert!(
            !preview["cards"].as_array().unwrap().is_empty(),
            "the wallet previews the same cards the page shows"
        );

        // Approve with a signed envelope granting the full requested scope.
        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "approve",
                REQUESTED_SCOPE,
                custos_core::time::unix_now_secs(),
                1,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["status"], "approved");

        // Status reflects approval.
        let status = body_json(
            get(
                state.clone(),
                &format!("/oauth/authorize/status?request_id={request_id}"),
            )
            .await,
        )
        .await;
        assert_eq!(status["status"], "approved");

        // Complete issues an authorization code and redirects back to the client.
        let complete = test_app(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize/complete")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("request_id={request_id}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(complete.status(), StatusCode::SEE_OTHER);
        let location = complete
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.starts_with(REDIRECT_URI), "{location}");
        assert!(location.contains("code="));
        assert!(location.contains("state=teststate"));

        // An authorization code row now exists for this account.
        let codes: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oauth_authorization_codes WHERE did = ? AND client_id = ?",
        )
        .bind(DID)
        .bind(CLIENT_ID)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(codes, 1);
    }

    #[test]
    fn preview_cards_prefer_the_snapshot_and_fall_back_to_the_scope() {
        let set = custos_core::auth::permission_sets::IncludedSetDisplay {
            token: "include:app.example.basic".into(),
            nsid: "app.example.basic".into(),
            title: Some("Basic access".into()),
            detail: None,
            tokens: vec!["repo:app.example.post".into()],
        };
        let scope = "atproto repo:app.example.post";
        let snapshot = serde_json::to_string(&custos_core::consent_summary::build_consent_summary(
            scope,
            &[set],
            &Default::default(),
        ))
        .unwrap();

        let from_snapshot = preview_cards(Some(&snapshot), scope);
        assert_eq!(from_snapshot[0].title, "Basic access");

        let fallback = preview_cards(None, scope);
        assert!(!fallback.is_empty());
        assert_ne!(fallback[0].title, "Basic access");
        assert_eq!(preview_cards(Some("not json"), scope).len(), fallback.len());
    }

    /// The preview names the connector's host for a configured connector resource, and only then:
    /// a request without a resource, or whose resource the operator has since removed, has none.
    #[tokio::test]
    async fn preview_names_the_connector_host_only_for_a_connector_request() {
        const RESOURCE: &str = "https://mcp.example.com/mcp";
        for (configured, resource, want) in [
            (
                &[RESOURCE][..],
                Some(RESOURCE),
                serde_json::json!("mcp.example.com"),
            ),
            (&[RESOURCE][..], None, Value::Null),
            (&[][..], Some(RESOURCE), Value::Null),
        ] {
            let plc = MockServer::start().await;
            let state = test_support::with_connector_resources(setup(&plc).await, configured);
            seed_pending_for(&state, "poauth_connector", None, resource).await;
            for query in ["user_code=TEST-CODE", "request_id=poauth_connector"] {
                let uri = format!("/oauth/authorize/consent-request?{query}");
                let preview = body_json(get(state.clone(), &uri).await).await;
                assert_eq!(
                    preview["connectorHost"], want,
                    "{configured:?} {resource:?}"
                );
            }
        }
    }

    // A signed approval cannot be replayed onto its request once it has resolved: the guarded
    // status transition makes the second attempt a no-op (single-use).
    #[tokio::test]
    async fn replayed_approval_is_rejected() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_replay";
        seed_pending(&state, request_id, None).await;
        let body = approval_body(
            &state,
            &key,
            request_id,
            "approve",
            REQUESTED_SCOPE,
            custos_core::time::unix_now_secs(),
            2,
        );

        let first = post_json(state.clone(), "/oauth/authorize/approve", body.clone()).await;
        assert_eq!(first.status(), StatusCode::OK);
        let replay = post_json(state.clone(), "/oauth/authorize/approve", body).await;
        // Second attempt no longer finds a pending request.
        assert_ne!(replay.status(), StatusCode::OK);
    }

    // The envelope binds the granted-scope hash — a body granting a wider set than was signed
    // fails signature verification, so an approval cannot be widened.
    #[tokio::test]
    async fn approval_cannot_be_widened_beyond_the_signed_scope() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_widen";
        seed_pending(&state, request_id, None).await;

        // Sign over the base scope, then tamper the submitted grantedScope to a wider set.
        let mut body = approval_body(
            &state,
            &key,
            request_id,
            "approve",
            "atproto",
            custos_core::time::unix_now_secs(),
            3,
        );
        body["grantedScope"] = json!(REQUESTED_SCOPE);
        let resp = post_json(state.clone(), "/oauth/authorize/approve", body).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // A denial terminates the request and is recorded, so the browser stops polling and the client
    // sees the request resolved.
    #[tokio::test]
    async fn denial_terminates_and_audits_the_request() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_deny";
        seed_pending(&state, request_id, None).await;

        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "deny",
                "",
                custos_core::time::unix_now_secs(),
                4,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["status"], "denied");

        let status = body_json(
            get(
                state.clone(),
                &format!("/oauth/authorize/status?request_id={request_id}"),
            )
            .await,
        )
        .await;
        assert_eq!(status["status"], "denied");

        let (denied, completed): (i64, i64) = sqlx::query_as(
            "SELECT \
               (SELECT COUNT(*) FROM oauth_consent_audit_events WHERE request_id = ? AND event_type = 'denied'), \
               (SELECT COUNT(*) FROM oauth_authorization_codes WHERE did = ?)",
        )
        .bind(request_id)
        .bind(DID)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(denied, 1);
        assert_eq!(
            completed, 0,
            "a denial must not issue an authorization code"
        );
    }

    // A signing key absent from the account's authoritative PLC rotation set is rejected — approval
    // is strictly key-sovereign against current PLC state, never the cached DID doc.
    #[tokio::test]
    async fn signing_key_outside_rotation_set_is_rejected() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let signer = p256_key();
        let other = p256_key();
        // The authoritative rotation set contains a different key.
        mount_audit_log(&plc, &[&other.did]).await;
        let request_id = "poauth_rot";
        seed_pending(&state, request_id, None).await;

        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &signer,
                request_id,
                "approve",
                REQUESTED_SCOPE,
                custos_core::time::unix_now_secs(),
                5,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // A login_hint pre-binds the account: a different approving DID is rejected.
    #[tokio::test]
    async fn login_hint_mismatch_is_rejected() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_hint";
        seed_pending(&state, request_id, Some("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")).await;

        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "approve",
                REQUESTED_SCOPE,
                custos_core::time::unix_now_secs(),
                6,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// One `login_hint` binding case: the hint the client forwards, the account's asserted
    /// `alsoKnownAs` (`None` uses the default `at://owner.example.com`), whether the account's
    /// `handles` row is deleted before the approval (simulating an asserted-but-unresolvable
    /// handle), and the expected approval outcome.
    struct LoginHintCase {
        name: &'static str,
        hint: &'static str,
        aka: Option<&'static str>,
        delete_handle: bool,
        expected_status: StatusCode,
    }

    #[tokio::test]
    async fn login_hint_handle_binding_cases() {
        let cases = [
            // The regression the binding check exists for: an atproto client forwards the handle
            // the user typed, not a DID, so a handle-shaped hint must bind the account it
            // denotes rather than fail a string comparison against the DID.
            LoginHintCase {
                name: "binds_the_approving_account",
                hint: "owner.example.com",
                aka: None,
                delete_handle: false,
                expected_status: StatusCode::OK,
            },
            // Clients forward what the user typed verbatim, so the hint is normalized before it
            // is bound.
            LoginHintCase {
                name: "binds_case_insensitively_and_ignores_decoration",
                hint: "@Owner.Example.com",
                aka: None,
                delete_handle: false,
                expected_status: StatusCode::OK,
            },
            // Normalization has to reach both sides. `alsoKnownAs` is hand-authored — a did:web's
            // document especially — so the account's asserted handle can carry any case, and
            // normalizing only the hint would leave a legitimate binding silently refused.
            LoginHintCase {
                name: "binds_a_mixed_case_asserted_handle",
                hint: "owner.example.com",
                aka: Some("at://Owner.Example.com"),
                delete_handle: false,
                expected_status: StatusCode::OK,
            },
            // Assertion alone must not bind: `alsoKnownAs` is writable by whoever controls the
            // DID, so the handle must also resolve back to it. Here the account still claims the
            // handle but the resolution chain no longer answers with this DID.
            LoginHintCase {
                name: "asserted_but_unresolvable_is_rejected",
                hint: "owner.example.com",
                aka: None,
                delete_handle: true,
                expected_status: StatusCode::UNAUTHORIZED,
            },
            // A handle the account never claimed is rejected even if it resolves elsewhere.
            LoginHintCase {
                name: "not_asserted_is_rejected",
                hint: "stranger.example.com",
                aka: None,
                delete_handle: false,
                expected_status: StatusCode::UNAUTHORIZED,
            },
        ];

        for (nonce_fill, case) in cases.into_iter().enumerate() {
            let plc = MockServer::start().await;
            let state = setup(&plc).await;
            let key = p256_key();
            match case.aka {
                Some(aka) => mount_audit_log_with_aka(&plc, &[&key.did], aka).await,
                None => mount_audit_log(&plc, &[&key.did]).await,
            }
            if case.delete_handle {
                sqlx::query("DELETE FROM handles WHERE handle = 'owner.example.com'")
                    .execute(&state.db)
                    .await
                    .unwrap();
            }
            let request_id = format!("poauth_hint_{}", case.name);
            seed_pending(&state, &request_id, Some(case.hint)).await;

            let resp = post_json(
                state.clone(),
                "/oauth/authorize/approve",
                approval_body(
                    &state,
                    &key,
                    &request_id,
                    "approve",
                    REQUESTED_SCOPE,
                    custos_core::time::unix_now_secs(),
                    nonce_fill as u8,
                ),
            )
            .await;
            assert_eq!(resp.status(), case.expected_status, "case {}", case.name);
        }
    }

    // Status polling faster than the minimum interval is throttled (the slow_down discipline).
    #[tokio::test]
    async fn status_polling_is_throttled() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let request_id = "poauth_poll";
        seed_pending(&state, request_id, None).await;
        let uri = format!("/oauth/authorize/status?request_id={request_id}");

        let first = get(state.clone(), &uri).await;
        assert_eq!(first.status(), StatusCode::OK);
        let second = get(state.clone(), &uri).await;
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    // An expired pending request is not approvable and reports expired.
    #[tokio::test]
    async fn expired_request_is_not_approvable() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_expired";
        // Insert already-expired (negative TTL).
        let new = NewPendingOAuthAuthorization {
            request_id,
            user_code: "EXPI-RED0",
            client_id: CLIENT_ID,
            client_name: Some("Test App"),
            redirect_uri: REDIRECT_URI,
            code_challenge: "e3b0c44298fc1c149afb",
            code_challenge_method: "S256",
            state: "teststate",
            response_type: "code",
            response_mode: "query",
            requested_scope: REQUESTED_SCOPE,
            login_hint: None,
            origin: None,
            ip: None,
            user_agent: None,
            dpop_jkt: None,
            resource: None,
            client_scope: None,
            consent_cards: None,
            ttl_secs: -10,
        };
        crate::db::pending_oauth_authorizations::insert_pending_authorization(&state.db, &new)
            .await
            .unwrap();

        let status = body_json(
            get(
                state.clone(),
                &format!("/oauth/authorize/status?request_id={request_id}"),
            )
            .await,
        )
        .await;
        assert_eq!(status["status"], "expired");

        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "approve",
                REQUESTED_SCOPE,
                custos_core::time::unix_now_secs(),
                7,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Once a `login-approval` push was dispatched, approval REQUIRES the number displayed on
    /// the sign-in page: a missing or wrong number is a 403 that leaves the request pending
    /// (the user re-reads and retypes), and the correct number approves. The AC verbatim:
    /// "approval requires the matching number + biometric; a wrong number cannot approve."
    #[tokio::test]
    async fn push_delivered_request_requires_the_matching_number() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_push";
        seed_pending(&state, request_id, None).await;
        assert!(
            crate::db::pending_oauth_authorizations::set_push_dispatched(
                &state.db, request_id, "42"
            )
            .await
            .unwrap()
        );

        // The wallet preview announces the requirement (never the number itself).
        let preview = body_json(
            get(
                state.clone(),
                "/oauth/authorize/consent-request?user_code=TEST-CODE",
            )
            .await,
        )
        .await;
        assert_eq!(preview["matchRequired"], true);
        assert!(
            preview.get("matchCode").is_none(),
            "the number must never reach the wallet in the preview"
        );

        // No number → 403, request still pending.
        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "approve",
                REQUESTED_SCOPE,
                custos_core::time::unix_now_secs(),
                31,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Wrong number → 403, request still pending.
        let mut wrong = approval_body(
            &state,
            &key,
            request_id,
            "approve",
            REQUESTED_SCOPE,
            custos_core::time::unix_now_secs(),
            32,
        );
        wrong["matchCode"] = json!("24");
        let resp = post_json(state.clone(), "/oauth/authorize/approve", wrong).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let status = body_json(
            get(
                state.clone(),
                &format!("/oauth/authorize/status?request_id={request_id}"),
            )
            .await,
        )
        .await;
        assert_eq!(
            status["status"], "pending",
            "a wrong number must not terminate the request"
        );

        // The matching number approves.
        let mut right = approval_body(
            &state,
            &key,
            request_id,
            "approve",
            REQUESTED_SCOPE,
            custos_core::time::unix_now_secs(),
            33,
        );
        right["matchCode"] = json!("42");
        let resp = post_json(state.clone(), "/oauth/authorize/approve", right).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        assert_eq!(body["status"], "approved");
    }

    /// Denying never requires the number: declining must not be harder than approving, and the
    /// recipient of an unsolicited push is exactly who should be able to kill the request.
    #[tokio::test]
    async fn denial_does_not_require_the_match_number() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let key = p256_key();
        mount_audit_log(&plc, &[&key.did]).await;
        let request_id = "poauth_push_deny";
        seed_pending(&state, request_id, None).await;
        assert!(
            crate::db::pending_oauth_authorizations::set_push_dispatched(
                &state.db, request_id, "17"
            )
            .await
            .unwrap()
        );

        let resp = post_json(
            state.clone(),
            "/oauth/authorize/approve",
            approval_body(
                &state,
                &key,
                request_id,
                "deny",
                "",
                custos_core::time::unix_now_secs(),
                34,
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_json(resp).await;
        assert_eq!(body["status"], "denied");
    }

    /// The dispatch latch is single-use and pending-only: a second dispatch cannot rotate the
    /// number out from under the page, and a resolved request cannot have a requirement
    /// retrofitted onto it.
    #[tokio::test]
    async fn push_dispatch_latches_exactly_once() {
        let plc = MockServer::start().await;
        let state = setup(&plc).await;
        let request_id = "poauth_latch";
        seed_pending(&state, request_id, None).await;
        let db = &state.db;
        assert!(
            crate::db::pending_oauth_authorizations::set_push_dispatched(db, request_id, "10")
                .await
                .unwrap()
        );
        assert!(
            !crate::db::pending_oauth_authorizations::set_push_dispatched(db, request_id, "99")
                .await
                .unwrap(),
            "a second dispatch must not overwrite the displayed number"
        );
        let row =
            crate::db::pending_oauth_authorizations::get_pending_by_request_id(db, request_id)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(row.match_code.as_deref(), Some("10"));
    }

    /// The completion redirect must answer in the response mode the client asked for at
    /// PAR/authorize time (carried on the pending row) — a fragment-mode browser client
    /// only ever reads `location.hash`.
    #[tokio::test]
    async fn completion_answers_in_the_stored_fragment_response_mode() {
        let state = crate::test_support::test_state().await;
        register_oauth_client(&state.db, CLIENT_ID, CLIENT_METADATA)
            .await
            .unwrap();
        test_support::seed_handle(&state.db, "owner.example.com", DID).await;

        let request_id = "poauth_fragment_mode";
        let new = crate::db::pending_oauth_authorizations::NewPendingOAuthAuthorization {
            request_id,
            user_code: "FRAG-MODE",
            client_id: CLIENT_ID,
            client_name: Some("Test App"),
            redirect_uri: REDIRECT_URI,
            code_challenge: "e3b0c44298fc1c149afb",
            code_challenge_method: "S256",
            state: "teststate",
            response_type: "code",
            response_mode: "fragment",
            requested_scope: REQUESTED_SCOPE,
            login_hint: None,
            origin: None,
            ip: None,
            user_agent: None,
            dpop_jkt: None,
            resource: None,
            client_scope: None,
            consent_cards: None,
            ttl_secs: 300,
        };
        crate::db::pending_oauth_authorizations::insert_pending_authorization(&state.db, &new)
            .await
            .unwrap();
        // Flip straight to approved (the wallet-approval leg is covered by its own tests).
        sqlx::query(
            "UPDATE pending_oauth_authorizations \
             SET status = 'approved', account_did = ?, granted_scope = 'atproto' \
             WHERE request_id = ?",
        )
        .bind(DID)
        .bind(request_id)
        .execute(&state.db)
        .await
        .unwrap();

        let resp = test_app(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/authorize/complete")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("request_id={request_id}")))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with(&format!("{REDIRECT_URI}#code=")),
            "fragment mode must deliver the code in the URL fragment: {location}"
        );
        assert!(
            !location.contains('?'),
            "no query-string delivery in fragment mode: {location}"
        );
    }
}
