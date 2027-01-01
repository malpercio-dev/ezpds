// pattern: Imperative Shell
//
// The operator companion's HTTP client to the relay. Two things happen here:
//   1. Pairing — register this device's public key by claiming a pairing code
//      (`POST /v1/admin/devices`), self-signing the canonical registration message.
//   2. Signed requests — every later admin call attaches the `X-Admin-*` envelope so
//      the relay's `require_admin` guard accepts it (`POST /v1/accounts/claim-codes`
//      is a concrete consumer / demo action).
//
// The request *construction* (which bytes get signed, which headers get attached) is
// factored into pure, synchronous `build_*` functions so it can be tested without a
// network: a test signs a request and verifies it with `crypto::verify_p256_signature`
// — the same function the relay's guard calls — proving the relay would accept it.
// Only the thin `send`/`pair`/`generate_claim_code` wrappers touch reqwest.

use serde::Serialize;

use crate::pairings::{self, Pairing, PairingsState};
use crate::{device_key, diagnostics, keychain, signing};

/// Platform tag sent at registration and stored on the device row. Derived from the
/// build target so an Android build registers as `"android"`; iOS and the macOS host
/// (where tests run) both report `"ios"`.
#[cfg(target_os = "android")]
const PLATFORM: &str = "android";
#[cfg(not(target_os = "android"))]
const PLATFORM: &str = "ios";

/// Errors surfaced to the frontend, serialized as `{ "code": "SCREAMING_SNAKE_CASE", … }`
/// to match the device-key error convention. Distinct variants let the UI render honest,
/// specific states (unreachable vs revoked vs not-paired) instead of one generic failure.
#[derive(Debug, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelayClientError {
    /// A signed request was attempted before this device paired.
    #[error("device is not paired")]
    NotPaired,
    /// An id-addressed pairing operation referenced an id not present in the document
    /// (e.g. the entry was removed on another screen between load and tap).
    #[error("no such pairing")]
    NoSuchPairing,
    /// A remote revoke addressed this pairing's own registration. Refused: self-revoke
    /// is a distinct flow ([`revoke_self`]) that also removes the local pairing entry,
    /// and letting the remote path revoke self would strand a dead local pairing.
    #[error("target is this device's own registration")]
    SelfRevokeNotAllowed,
    /// The device key could not be created, found, or used to sign.
    #[error("device key error: {message}")]
    DeviceKey { message: String },
    /// Keychain read/write failure while loading or storing pairing state.
    #[error("keychain error: {message}")]
    Keychain { message: String },
    /// The relay URL is not a valid absolute URL.
    #[error("invalid relay URL")]
    InvalidRelayUrl,
    /// Network/transport failure — the relay could not be reached.
    #[error("relay unreachable: {message}")]
    Unreachable { message: String },
    /// The relay returned a non-success status. `status` lets the UI distinguish a
    /// revoked device (403) from a generic auth failure (401, often clock skew).
    /// `message` is the relay's own stated reason — server-quoted per ADR-0031, the one
    /// field `errors.ts` may render (it does so only for a 400 or a 409, where the relay's
    /// reason is a definitive answer). Every other `message` on this enum is diagnostic only.
    #[error("relay rejected the request (HTTP {status})")]
    RelayRejected { status: u16, message: String },
    /// A 2xx response whose body did not match the expected schema.
    #[error("unexpected relay response: {message}")]
    BadResponse { message: String },
}

impl From<device_key::DeviceKeyError> for RelayClientError {
    fn from(e: device_key::DeviceKeyError) -> Self {
        RelayClientError::DeviceKey {
            message: e.to_string(),
        }
    }
}

impl From<keychain::KeychainError> for RelayClientError {
    fn from(e: keychain::KeychainError) -> Self {
        RelayClientError::Keychain {
            message: e.to_string(),
        }
    }
}

impl From<pairings::NoSuchPairing> for RelayClientError {
    fn from(_: pairings::NoSuchPairing) -> Self {
        RelayClientError::NoSuchPairing
    }
}

// ── Registration (pairing) ───────────────────────────────────────────────────

/// The JSON body of `POST /v1/admin/devices`. Field names are camelCase to match the
/// relay's `RegisterDeviceRequest` (crates/pds/src/routes/admin_devices.rs).
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationBody {
    pub pairing_code: String,
    pub label: String,
    pub public_key: String,
    pub platform: String,
    pub timestamp: i64,
    pub signature: String,
}

/// Build the self-signed registration body for a pairing exchange.
///
/// Ensures the device key exists, signs the canonical registration message
/// (`pairing_code\npublic_key\ntimestamp`) with it, and assembles the camelCase body
/// the relay expects. Pure apart from the device-key read/sign (the in-memory store in
/// tests), so it is fully exercisable on the host software-key path.
pub fn build_registration(
    pairing_code: &str,
    label: &str,
    timestamp: i64,
) -> Result<RegistrationBody, RelayClientError> {
    let key = device_key::get_or_create()?;
    let message = signing::registration_sign_string(pairing_code, &key.key_id, timestamp);
    let signature = signing::encode_signature(&device_key::sign(message.as_bytes())?);
    Ok(RegistrationBody {
        pairing_code: pairing_code.to_string(),
        label: label.to_string(),
        public_key: key.key_id,
        platform: PLATFORM.to_string(),
        timestamp,
        signature,
    })
}

// ── Per-request signing ──────────────────────────────────────────────────────

/// A fully-signed request ready to hand to reqwest: where to send it, and the body and
/// `X-Admin-*` headers that authenticate it.
#[derive(Debug)]
pub struct SignedRequest {
    pub url: String,
    pub method: String,
    /// `(name, value)` pairs — the four `X-Admin-*` headers plus `Content-Type`.
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

/// Build a signed admin request for an already-paired device.
///
/// Signs the canonical envelope (`method\npath\ntimestamp\nnonce\nsha256_hex(body)`) with
/// the device key and attaches the `X-Admin-*` headers. The exact `body` bytes passed
/// here are the bytes whose hash is signed *and* the bytes sent on the wire, so the
/// relay's recomputed body hash always matches. `path` must be the URL path the relay
/// will see (no scheme/host/query).
pub fn build_signed_request(
    pairing: &Pairing,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let url = join_url(&pairing.relay_url, path)?;
    let sign_string = signing::request_sign_string(method, path, timestamp, nonce, body);
    let signature = signing::encode_signature(&device_key::sign(sign_string.as_bytes())?);
    let headers = vec![
        (signing::ADMIN_DEVICE_HEADER, pairing.device_id.clone()),
        (signing::ADMIN_TIMESTAMP_HEADER, timestamp.to_string()),
        (signing::ADMIN_NONCE_HEADER, nonce.to_string()),
        (signing::ADMIN_SIGNATURE_HEADER, signature),
        ("Content-Type", "application/json".to_string()),
    ];
    Ok(SignedRequest {
        url,
        method: method.to_string(),
        headers,
        body: body.to_vec(),
    })
}

// ── Async surface (thin reqwest wrappers) ────────────────────────────────────

/// Pair this device with `relay_url` by claiming `pairing_code`. On success, persists
/// the pairing as a new entry in the pairing document and makes it active.
pub async fn pair(
    relay_url: &str,
    pairing_code: &str,
    label: &str,
    nickname: &str,
) -> Result<String, RelayClientError> {
    let body = build_registration(pairing_code, label, unix_now())?;
    let url = join_url(relay_url, "/v1/admin/devices")?;

    let response = http_client()
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|error| {
            diagnostics::record_unreachable(diagnostics::Operation::PairDevice, relay_url);
            unreachable(error)
        })?;

    if !response.status().is_success() {
        diagnostics::record_relay_rejected(
            diagnostics::Operation::PairDevice,
            relay_url,
            response.status().as_u16(),
        );
    }

    let device_id = parse_success::<RegisterDeviceResponse>(response)
        .await?
        .device_id;
    let mut doc = keychain::load_pairings()?;
    doc.append(Pairing::new(
        uuid::Uuid::new_v4().to_string(),
        nickname,
        relay_url,
        device_id.clone(),
        label,
    ));
    keychain::save_pairings(&doc)?;
    Ok(device_id)
}

/// Resolve the pairing that unqualified operator actions (claim-code mint) target.
/// `NotPaired` covers both "never paired" and "the active entry was removed without an
/// explicit re-pick" — in either case there is no server this device may safely act on.
fn resolve_active() -> Result<Pairing, RelayClientError> {
    keychain::load_pairings()?
        .active_pairing()
        .cloned()
        .ok_or(RelayClientError::NotPaired)
}

/// Resolve an id-addressed pairing, or `NoSuchPairing` when the entry was removed
/// (e.g. on another screen between load and tap).
fn resolve_pairing(id: &str) -> Result<Pairing, RelayClientError> {
    keychain::load_pairings()?
        .get(id)
        .cloned()
        .ok_or(RelayClientError::NoSuchPairing)
}

/// Mint a single account claim code via a signed `POST /v1/accounts/claim-codes`.
/// The demo-lifesaver action: an operator generates a claim code from their phone.
#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub async fn generate_claim_code() -> Result<String, RelayClientError> {
    let pairing = resolve_active()?;

    // Serialize the body once so the exact bytes we sign are the exact bytes we send.
    let body = serde_json::to_vec(&ClaimCodesRequestBody { count: 1 })
        .expect("ClaimCodesRequestBody serializes");
    let path = "/v1/accounts/claim-codes";
    let signed = build_signed_request(&pairing, "POST", path, &body, unix_now(), &fresh_nonce())?;

    let response = send(signed).await?;
    let codes = parse_success::<ClaimCodesResponseBody>(response)
        .await?
        .codes;
    codes
        .into_iter()
        .next()
        .ok_or_else(|| RelayClientError::BadResponse {
            message: "relay returned no claim codes".into(),
        })
}

/// Everything the UI needs to render the switcher and Settings list. Local keychain
/// read only — never contacts a relay.
pub fn list_pairings() -> Result<PairingsState, RelayClientError> {
    Ok(keychain::load_pairings()?.into())
}

/// Select which pairing unqualified actions target. Local-only; the relays are never
/// told which of them is "active".
pub fn set_active_pairing(id: &str) -> Result<(), RelayClientError> {
    let mut doc = keychain::load_pairings()?;
    doc.set_active(id)?;
    keychain::save_pairings(&doc)?;
    Ok(())
}

/// Update a pairing's operator-chosen nickname. Local-only display state.
pub fn rename_pairing(id: &str, nickname: &str) -> Result<(), RelayClientError> {
    let mut doc = keychain::load_pairings()?;
    doc.rename(id, nickname)?;
    keychain::save_pairings(&doc)?;
    Ok(())
}

/// Revoke the given pairing's credential on ITS relay (a signed self-revoke against
/// that relay), then remove the entry locally. The signed request is built from the
/// addressed pairing — not the active one — so revoking a background server never
/// signs against the wrong relay. Local removal happens only after the relay confirms;
/// a failed revoke leaves the entry intact so the operator can retry or fall back to a
/// local-only [`unpair`].
pub async fn revoke_self(id: &str) -> Result<(), RelayClientError> {
    let pairing = resolve_pairing(id)?;
    let path = format!("/v1/admin/devices/{}/revoke", pairing.device_id);
    // The revoke endpoint takes no body. The signature still binds method + path, so a
    // signature minted to revoke this device cannot be replayed to revoke another.
    let signed = build_signed_request(&pairing, "POST", &path, b"", unix_now(), &fresh_nonce())?;
    ensure_success(send(signed).await?).await?;
    // Reload before mutating: the document may have gained entries during the network
    // round-trip, and a stale write would silently drop them.
    let mut doc = keychain::load_pairings()?;
    if doc.remove(id).is_ok() {
        keychain::save_pairings(&doc)?;
    }
    Ok(())
}

/// Forget the given pairing locally **without** contacting any relay — the fallback
/// when [`revoke_self`] can't reach that relay. The credential remains valid
/// server-side until revoked another way. The device key is preserved so a re-pair is
/// recognised by the same public key.
pub fn unpair(id: &str) -> Result<(), RelayClientError> {
    let mut doc = keychain::load_pairings()?;
    doc.remove(id)?;
    keychain::save_pairings(&doc)?;
    Ok(())
}

// ── Device management (list / remote revoke) ─────────────────────────────────

/// Build the signed remote-revoke request for another device on `pairing`'s relay.
///
/// Refuses this pairing's own registration ([`RelayClientError::SelfRevokeNotAllowed`]):
/// self-revoke is [`revoke_self`], which also removes the local pairing entry. Pure
/// apart from the device-key sign, so the refusal and the path-binding are testable
/// without a network.
pub fn build_revoke_device_request(
    pairing: &Pairing,
    device_id: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    if device_id == pairing.device_id {
        return Err(RelayClientError::SelfRevokeNotAllowed);
    }
    let path = format!("/v1/admin/devices/{device_id}/revoke");
    // The revoke endpoint takes no body; the signature binds method + path, so a
    // signature minted to revoke this device cannot be replayed against another.
    build_signed_request(pairing, "POST", &path, b"", timestamp, nonce)
}

/// List every device registered on the given pairing's relay — active and revoked,
/// newest first — via a signed `GET /v1/admin/devices`. The devices screen's data
/// source; id-addressed so the list always comes from (and is signed for) the relay
/// the screen was opened for, never a concurrently-switched active pairing.
pub async fn list_devices(pairing_id: &str) -> Result<Vec<AdminDevice>, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_signed_request(
        &pairing,
        "GET",
        "/v1/admin/devices",
        b"",
        unix_now(),
        &fresh_nonce(),
    )?;
    let response = send(signed).await?;
    Ok(parse_success::<ListDevicesResponseBody>(response)
        .await?
        .devices)
}

/// Revoke another device's registration on the given pairing's relay — the loss
/// response: kill a lost device's credential from this one. Self-targets are refused
/// (see [`build_revoke_device_request`]). Returns the device's post-revoke state as
/// the relay reports it.
pub async fn revoke_device(
    pairing_id: &str,
    device_id: &str,
) -> Result<AdminDevice, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_revoke_device_request(&pairing, device_id, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    Ok(parse_success::<RevokeDeviceResponseBody>(response)
        .await?
        .device)
}

// ── Moderation (account and blob takedown / restore) ─────────────────────────

/// Build the signed status lookup (`GET /xrpc/com.atproto.admin.getSubjectStatus?did=…`),
/// with `&blob=<cid>` when the subject is one of the account's blobs.
///
/// The relay's guard verifies the signature over `uri.path()` only — the query string is
/// excluded from the canonical envelope — so the bare path is signed here and the query is
/// appended to the URL *after* signing. Folding the query into the signed path would
/// fail verification.
pub fn build_get_subject_status_request(
    pairing: &Pairing,
    did: &str,
    blob: Option<&str>,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req = build_signed_request(
        pairing,
        "GET",
        "/xrpc/com.atproto.admin.getSubjectStatus",
        b"",
        timestamp,
        nonce,
    )?;
    let mut params = vec![("did", did)];
    params.extend(blob.map(|cid| ("blob", cid)));
    req.url = append_query(&req.url, &params)?;
    Ok(req)
}

/// Build the signed takedown/restore write (`POST /xrpc/com.atproto.admin.updateSubjectStatus`).
/// `applied = true` takes the subject down; `false` restores it. The subject is the account,
/// or only the blob `blob` names when it is set. The body is serialized
/// once here so the exact bytes signed are the exact bytes sent.
#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub fn build_update_subject_status_request(
    pairing: &Pairing,
    did: &str,
    blob: Option<&str>,
    applied: bool,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let body = serde_json::to_vec(&UpdateSubjectStatusRequestBody {
        subject: match blob {
            None => SubjectBody::Repo { did },
            Some(cid) => SubjectBody::Blob { did, cid },
        },
        takedown: StatusAttrBody { applied },
    })
    .expect("UpdateSubjectStatusRequestBody serializes");
    build_signed_request(
        pairing,
        "POST",
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &body,
        timestamp,
        nonce,
    )
}

/// Report the takedown status of an account, or of one of its blobs, from the given
/// pairing's relay via a signed `GET`. Id-addressed like [`list_devices`], so a concurrent
/// active-pairing switch can never redirect which relay is asked (or signed for).
pub async fn get_subject_status(
    pairing_id: &str,
    did: &str,
    blob: Option<&str>,
) -> Result<SubjectStatus, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_get_subject_status_request(&pairing, did, blob, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<SubjectStatus>(response)
        .await?
        .answering_for(blob)
}

/// Apply (`applied = true`) or clear (`false`) a takedown of an account, or of one of its
/// blobs, on the given pairing's relay via a signed `POST`. Idempotent server-side; the
/// response reports the resulting takedown state, which the screen re-renders as the relay's truth.
pub async fn update_subject_status(
    pairing_id: &str,
    did: &str,
    blob: Option<&str>,
    applied: bool,
) -> Result<SubjectStatus, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_update_subject_status_request(
        &pairing,
        did,
        blob,
        applied,
        unix_now(),
        &fresh_nonce(),
    )?;
    let response = send(signed).await?;
    parse_success::<SubjectStatus>(response)
        .await?
        .answering_for(blob)
}

// ── Account metrics (usage / storage) ────────────────────────────────────────

/// Build the signed per-account metrics lookup (`GET /v1/accounts/{did}/usage` or
/// `…/storage`). Unlike the moderation lookup, the DID rides in the *path*, so it is
/// covered by the signed envelope — a signature minted for one account's metrics can
/// never be replayed against another account's.
pub fn build_account_metrics_request(
    pairing: &Pairing,
    did: &str,
    metric: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/accounts/{did}/{metric}");
    build_signed_request(pairing, "GET", &path, b"", timestamp, nonce)
}

/// Fetch an account's usage metrics (records/commits/blobs counts, total bytes,
/// last-active) from the given pairing's relay via a signed `GET`. Id-addressed like
/// [`get_subject_status`], so a concurrent active-pairing switch can never redirect
/// which relay is asked (or signed for).
pub async fn get_account_usage(
    pairing_id: &str,
    did: &str,
) -> Result<AccountUsage, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_account_metrics_request(&pairing, did, "usage", unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<AccountUsage>(response).await
}

/// Fetch an account's blob-storage metrics (blob count, bytes, configured quota +
/// used %, largest blob) from the given pairing's relay via a signed `GET`.
pub async fn get_account_storage(
    pairing_id: &str,
    did: &str,
) -> Result<AccountStorage, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed =
        build_account_metrics_request(&pairing, did, "storage", unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<AccountStorage>(response).await
}

// ── Account listing/search ───────────────────────────────────────────────────

/// Optional filters for the account listing. All `None` means the first page of every
/// account at the relay's default page size.
#[derive(Debug, Default, Clone)]
pub struct ListAccountsQuery {
    pub limit: Option<u32>,
    /// The `cursor` from the previous page (the last DID returned).
    pub cursor: Option<String>,
    /// Derived-lifecycle filter: `active`, `deactivated`, `suspended`, or `takendown`.
    pub status: Option<String>,
    /// Literal substring match against the DID or any of the account's handles.
    pub q: Option<String>,
}

/// Build the signed account listing (`GET /v1/admin/accounts?…`).
///
/// Like [`build_get_subject_status_request`], the relay verifies the signature over
/// `uri.path()` only, so the bare path is signed and the paging/filter params are
/// appended to the URL *after* signing — every page reuses the same envelope shape
/// without folding the query into it.
pub fn build_list_accounts_request(
    pairing: &Pairing,
    query: &ListAccountsQuery,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req =
        build_signed_request(pairing, "GET", "/v1/admin/accounts", b"", timestamp, nonce)?;
    let limit_str;
    let mut params: Vec<(&str, &str)> = Vec::new();
    if let Some(limit) = query.limit {
        limit_str = limit.to_string();
        params.push(("limit", &limit_str));
    }
    if let Some(cursor) = query.cursor.as_deref() {
        params.push(("cursor", cursor));
    }
    if let Some(status) = query.status.as_deref() {
        params.push(("status", status));
    }
    if let Some(q) = query.q.as_deref() {
        params.push(("q", q));
    }
    if !params.is_empty() {
        req.url = append_query(&req.url, &params)?;
    }
    Ok(req)
}

// ── Claim-code inventory (list / revoke) ─────────────────────────────────────

/// Build the signed inventory page lookup (`GET /v1/accounts/claim-codes?cursor=…`).
///
/// Like the moderation lookup, the relay's guard verifies the signature over
/// `uri.path()` only, so the bare path is signed and the pagination query is appended
/// to the URL *after* signing.
pub fn build_list_claim_codes_request(
    pairing: &Pairing,
    cursor: Option<&str>,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req = build_signed_request(
        pairing,
        "GET",
        "/v1/accounts/claim-codes",
        b"",
        timestamp,
        nonce,
    )?;
    if let Some(cursor) = cursor {
        req.url = append_query(&req.url, &[("cursor", cursor)])?;
    }
    Ok(req)
}

/// Fetch a page of the relay's account list (DID order, cursor pagination, optional
/// status/search filters) via a signed `GET`. Id-addressed like [`list_devices`], so a
/// concurrent active-pairing switch can never redirect which relay is asked (or signed
/// for).
pub async fn list_accounts(
    pairing_id: &str,
    query: ListAccountsQuery,
) -> Result<AccountList, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_list_accounts_request(&pairing, &query, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<AccountList>(response).await
}

/// Page the claim-code inventory from the given pairing's relay via a signed `GET` —
/// every minted code with its derived lifecycle status, newest first. Id-addressed like
/// [`list_devices`], so a concurrent active-pairing switch can never redirect which
/// relay is asked (or signed for). `cursor` is the previous page's `cursor` value.
pub async fn list_claim_codes(
    pairing_id: &str,
    cursor: Option<String>,
) -> Result<ClaimCodeInventory, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed =
        build_list_claim_codes_request(&pairing, cursor.as_deref(), unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<ClaimCodeInventory>(response).await
}

/// Revoke a claim code on the given pairing's relay via a signed `POST` — kill a
/// minted-but-unredeemed signup credential. The code travels in the signed body, so a
/// revoke signature is bound to its code. Idempotent for an already-revoked code; a
/// redeemed code is refused by the relay with 409 (surfaced as `RELAY_REJECTED`).
#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub async fn revoke_claim_code(
    pairing_id: &str,
    code: &str,
) -> Result<RevokedClaimCode, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let body = serde_json::to_vec(&RevokeClaimCodeRequestBody {
        code: code.to_string(),
    })
    .expect("RevokeClaimCodeRequestBody serializes");
    let signed = build_signed_request(
        &pairing,
        "POST",
        "/v1/accounts/claim-codes/revoke",
        &body,
        unix_now(),
        &fresh_nonce(),
    )?;
    let response = send(signed).await?;
    parse_success::<RevokedClaimCode>(response).await
}

// ── Server-wide admin audit log ──────────────────────────────────────────────

/// Optional filters/pagination for the audit-log page lookup. Every `None` is omitted
/// from the URL entirely.
#[derive(Debug, Clone, Default)]
pub struct ListAuditQuery {
    pub limit: Option<u32>,
    /// The previous page's `cursor` value; absent for the first page.
    pub cursor: Option<String>,
    /// Exact-match action filter (one of the relay's action words); an unknown word is
    /// refused by the relay with 400.
    pub action: Option<String>,
    /// Exact-match actor filter (`master-token`, `device:<id>`, `pairing-code`).
    pub actor: Option<String>,
    /// Exact-match subject filter (account DID, admin-device id, transfer id, code).
    pub subject: Option<String>,
}

/// Build the signed audit-log page lookup (`GET /v1/admin/audit?…`).
///
/// Like [`build_list_accounts_request`], the relay verifies the signature over
/// `uri.path()` only, so the bare path is signed and the paging/filter params are
/// appended to the URL *after* signing.
pub fn build_list_audit_request(
    pairing: &Pairing,
    query: &ListAuditQuery,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req = build_signed_request(pairing, "GET", "/v1/admin/audit", b"", timestamp, nonce)?;
    let limit_str;
    let mut params: Vec<(&str, &str)> = Vec::new();
    if let Some(limit) = query.limit {
        limit_str = limit.to_string();
        params.push(("limit", &limit_str));
    }
    if let Some(cursor) = query.cursor.as_deref() {
        params.push(("cursor", cursor));
    }
    if let Some(action) = query.action.as_deref() {
        params.push(("action", action));
    }
    if let Some(actor) = query.actor.as_deref() {
        params.push(("actor", actor));
    }
    if let Some(subject) = query.subject.as_deref() {
        params.push(("subject", subject));
    }
    if !params.is_empty() {
        req.url = append_query(&req.url, &params)?;
    }
    Ok(req)
}

/// Page the relay's server-wide admin audit log via a signed `GET` — every privileged
/// admin action, newest first, attributed to the credential that signed it.
/// Id-addressed like [`list_devices`], so a concurrent active-pairing switch can never
/// redirect which relay is asked (or signed for).
pub async fn list_audit(
    pairing_id: &str,
    query: ListAuditQuery,
) -> Result<AuditPage, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_list_audit_request(&pairing, &query, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<AuditPage>(response).await
}

// ── Hosted spaces (list / takedown) ──────────────────────────────────────────

/// Optional filters for the hosted-space listing.
#[derive(Debug, Default, Clone)]
pub struct ListHostedSpacesQuery {
    pub limit: Option<u32>,
    /// The `cursor` from the previous page (the last space URI returned).
    pub cursor: Option<String>,
    /// `takendown` narrows to the spaces the operator has refused.
    pub status: Option<String>,
}

/// Build the signed hosted-space listing (`GET /v1/admin/spaces?…`).
///
/// Like [`build_list_accounts_request`], the relay verifies the signature over
/// `uri.path()` only, so the bare path is signed and the paging/filter params are
/// appended after signing.
pub fn build_list_hosted_spaces_request(
    pairing: &Pairing,
    query: &ListHostedSpacesQuery,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req = build_signed_request(pairing, "GET", "/v1/admin/spaces", b"", timestamp, nonce)?;
    let limit_str;
    let mut params: Vec<(&str, &str)> = Vec::new();
    if let Some(limit) = query.limit {
        limit_str = limit.to_string();
        params.push(("limit", &limit_str));
    }
    if let Some(cursor) = query.cursor.as_deref() {
        params.push(("cursor", cursor));
    }
    if let Some(status) = query.status.as_deref() {
        params.push(("status", status));
    }
    if !params.is_empty() {
        req.url = append_query(&req.url, &params)?;
    }
    Ok(req)
}

/// Fetch a page of the spaces the relay stores — the ones it governs and the ones it only
/// keeps members' repos in — via a signed `GET`. Id-addressed like [`list_devices`], so a
/// concurrent active-pairing switch can never redirect which relay is asked (or signed for).
pub async fn list_hosted_spaces(
    pairing_id: &str,
    query: ListHostedSpacesQuery,
) -> Result<HostedSpaceList, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_list_hosted_spaces_request(&pairing, &query, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<HostedSpaceList>(response).await
}

#[derive(Serialize)]
struct SpaceTakedownBody<'a> {
    uri: &'a str,
    applied: bool,
}

/// Build the signed per-space takedown (`POST /v1/admin/spaces/takedown`).
///
/// The space URI travels in the signed *body*, so a takedown signature is bound to its
/// space and can never be replayed against another.
#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub fn build_space_takedown_request(
    pairing: &Pairing,
    uri: &str,
    applied: bool,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let body = serde_json::to_vec(&SpaceTakedownBody { uri, applied })
        .expect("SpaceTakedownBody serializes");
    build_signed_request(
        pairing,
        "POST",
        "/v1/admin/spaces/takedown",
        &body,
        timestamp,
        nonce,
    )
}

/// Apply or clear the operator takedown on one space via a signed `POST` — per-space
/// moderation, and the only lever available at all for a space governed by another server.
/// Nothing stored is destroyed, so clearing the takedown restores the space exactly.
/// Idempotent in both directions; a space the relay stores nothing for is a 404 (surfaced
/// as `RELAY_REJECTED`). Id-addressed like [`list_devices`].
pub async fn set_space_takedown(
    pairing_id: &str,
    uri: &str,
    applied: bool,
) -> Result<SpaceTakedown, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_space_takedown_request(&pairing, uri, applied, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<SpaceTakedown>(response).await
}

// ── In-flight device transfers (list / cancel) ───────────────────────────────

/// Build the signed in-flight transfer listing (`GET /v1/admin/transfers?cursor=…`).
///
/// Like the inventory lookup, the relay's guard verifies the signature over
/// `uri.path()` only, so the bare path is signed and the pagination query is appended
/// to the URL *after* signing.
pub fn build_list_transfers_request(
    pairing: &Pairing,
    cursor: Option<&str>,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let mut req =
        build_signed_request(pairing, "GET", "/v1/admin/transfers", b"", timestamp, nonce)?;
    if let Some(cursor) = cursor {
        req.url = append_query(&req.url, &[("cursor", cursor)])?;
    }
    Ok(req)
}

/// Page the in-flight device transfers on the given pairing's relay via a signed `GET`
/// — every planned device swap that can still advance (a security-relevant pending
/// state), newest first. The relay never reports the transfer code (it is a live
/// account-takeover credential). Id-addressed like [`list_devices`], so a concurrent
/// active-pairing switch can never redirect which relay is asked (or signed for).
pub async fn list_transfers(
    pairing_id: &str,
    cursor: Option<String>,
) -> Result<TransferList, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed =
        build_list_transfers_request(&pairing, cursor.as_deref(), unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<TransferList>(response).await
}

/// Build the signed transfer cancel (`POST /v1/admin/transfers/{id}/cancel`). The
/// transfer id rides in the *path*, so it is covered by the signed envelope — a cancel
/// signature is bound to its transfer and can never be replayed against another.
pub fn build_cancel_transfer_request(
    pairing: &Pairing,
    transfer_id: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/admin/transfers/{transfer_id}/cancel");
    build_signed_request(pairing, "POST", &path, b"", timestamp, nonce)
}

/// Cancel an in-flight device transfer on the given pairing's relay via a signed
/// `POST` — interrupt a pending device swap. The relay tombstones the accepted target
/// device credential if the transfer got that far; the account's existing sessions are
/// untouched (compose with [`revoke_account_credentials`] for a full sweep). A repeat
/// cancel is an idempotent 200; a completed or expired transfer is refused with 409
/// (surfaced as `RELAY_REJECTED`). Id-addressed like [`list_devices`].
pub async fn cancel_transfer(
    pairing_id: &str,
    transfer_id: &str,
) -> Result<CancelledTransfer, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_cancel_transfer_request(&pairing, transfer_id, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<CancelledTransfer>(response).await
}

// ── Account credential revocation ────────────────────────────────────────────

/// Build the signed account credential sweep
/// (`POST /v1/admin/accounts/{did}/revoke-credentials`). Like the metrics lookups, the
/// DID rides in the *path*, so it is covered by the signed envelope — a sweep signature
/// is bound to its account and can never be replayed against another.
pub fn build_revoke_credentials_request(
    pairing: &Pairing,
    did: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/admin/accounts/{did}/revoke-credentials");
    build_signed_request(pairing, "POST", &path, b"", timestamp, nonce)
}

/// Revoke every credential of an account on the given pairing's relay via a signed
/// `POST` — the operator kill-switch for a compromised account: sessions (and their
/// refresh tokens), app passwords, OAuth grants and pending codes, and promoted
/// transfer-device tokens. The account's main password is untouched (the owner's
/// recovery path). The relay reports literal per-family counts; a repeat sweep is an
/// idempotent 200 of zeros. Id-addressed like [`list_devices`], so a concurrent
/// active-pairing switch can never redirect which relay is signed for.
pub async fn revoke_account_credentials(
    pairing_id: &str,
    did: &str,
) -> Result<RevokedCredentials, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_revoke_credentials_request(&pairing, did, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<RevokedCredentials>(response).await
}

// ── Repo resync ─────────────────────────────────────────────────────────────

/// Build the signed repo resync (`POST /v1/admin/accounts/{did}/resync`). The DID rides
/// in the *path*, like [`build_revoke_credentials_request`], so a resync signature is
/// bound to its account.
pub fn build_resync_repo_request(
    pairing: &Pairing,
    did: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/admin/accounts/{did}/resync");
    build_signed_request(pairing, "POST", &path, b"", timestamp, nonce)
}

/// Emit one firehose `#sync` for an account's current repo head on the given pairing's
/// relay via a signed `POST`, so relays and AppViews re-anchor to the repo. Not
/// idempotent: every accepted call appends one `#sync` and one audit row. The relay
/// refuses an account that is not active, or that has no readable repo head, with a 409
/// whose message states which (surfaced as `RELAY_REJECTED`). Id-addressed like
/// [`list_devices`].
pub async fn resync_account_repo(
    pairing_id: &str,
    did: &str,
) -> Result<ResyncedRepo, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_resync_repo_request(&pairing, did, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<ResyncedRepo>(response).await
}

// ── Account repair ──────────────────────────────────────────────────────────

#[derive(Serialize)]
struct SetAccountEmailBody<'a> {
    email: &'a str,
}

#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub fn build_set_account_email_request(
    pairing: &Pairing,
    did: &str,
    email: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/admin/accounts/{did}/email");
    let body =
        serde_json::to_vec(&SetAccountEmailBody { email }).expect("SetAccountEmailBody serializes");
    build_signed_request(pairing, "POST", &path, &body, timestamp, nonce)
}

pub async fn set_account_email(
    pairing_id: &str,
    did: &str,
    email: &str,
) -> Result<RepairedEmail, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_set_account_email_request(&pairing, did, email, unix_now(), &fresh_nonce())?;
    parse_success::<RepairedEmail>(send(signed).await?).await
}

pub fn build_issue_reset_token_request(
    pairing: &Pairing,
    did: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let path = format!("/v1/admin/accounts/{did}/reset-token");
    build_signed_request(pairing, "POST", &path, b"", timestamp, nonce)
}

pub async fn issue_reset_token(
    pairing_id: &str,
    did: &str,
) -> Result<IssuedResetToken, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_issue_reset_token_request(&pairing, did, unix_now(), &fresh_nonce())?;
    parse_success::<IssuedResetToken>(send(signed).await?).await
}

// ── Server health (operator readout) ─────────────────────────────────────────

/// Build the signed server-health readout (`GET /v1/admin/health`). No params, no
/// body — the whole request is the fixed path, so the envelope is the plain signed GET.
pub fn build_server_health_request(
    pairing: &Pairing,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    build_signed_request(pairing, "GET", "/v1/admin/health", b"", timestamp, nonce)
}

/// Fetch the relay's server-health readout (row counts, firehose state, sweep
/// last-runs) via a signed `GET` — the Status screen's data source. Literal facts only;
/// the relay derives no verdicts. Id-addressed like [`list_devices`], so a concurrent
/// active-pairing switch can never redirect which relay is asked (or signed for).
pub async fn get_server_health(pairing_id: &str) -> Result<ServerHealth, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_server_health_request(&pairing, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<ServerHealth>(response).await
}

// ── Relay status (federation readout) ────────────────────────────────────────

/// Build the signed relay-status readout (`GET /v1/admin/relay-status`). No params, no
/// body — the whole request is the fixed path, so the envelope is the plain signed GET.
pub fn build_relay_status_request(
    pairing: &Pairing,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    build_signed_request(
        pairing,
        "GET",
        "/v1/admin/relay-status",
        b"",
        timestamp,
        nonce,
    )
}

/// Fetch the relay-status readout (is the upstream relay actually crawling/indexing us?)
/// via a signed `GET` — the Home relay-status block's data source. Literal facts only;
/// the relay derives no ok/warn verdict, so the block applies its own gap thresholds.
/// Id-addressed like [`get_server_health`], so a concurrent active-pairing switch can
/// never redirect which relay is asked (or signed for).
pub async fn get_relay_status(pairing_id: &str) -> Result<RelayStatus, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_relay_status_request(&pairing, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<RelayStatus>(response).await
}

/// Build the signed request-crawl action (`POST /v1/admin/request-crawl`). No body — the
/// path is the whole request.
pub fn build_request_crawl_request(
    pairing: &Pairing,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    build_signed_request(
        pairing,
        "POST",
        "/v1/admin/request-crawl",
        b"",
        timestamp,
        nonce,
    )
}

/// Ask the given pairing's relay to crawl this PDS now via a signed `POST` — the "Request
/// crawl" action beside the relay-status block. Un-throttled and reports each relay's
/// outcome. Id-addressed so a concurrent active-pairing switch can't redirect which relay
/// the crawl is requested from (or signed for). The UI runs the biometric gate first
/// (this signs).
pub async fn request_crawl(pairing_id: &str) -> Result<RequestCrawlResult, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_request_crawl_request(&pairing, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    parse_success::<RequestCrawlResult>(response).await
}

// ── Notifications (operator alerts) ──────────────────────────────────────────

/// The JSON body of `POST /v1/admin/notifications/register`. The registration is keyed by
/// the *authenticated device id* server-side — the credential names the device, a body
/// field never could — so the body carries only the key and APNs routing facts.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RegisterNotificationsBody<'a> {
    notification_public_key: &'a str,
    apns_token: &'a str,
    apns_topic: &'a str,
}

#[derive(serde::Deserialize)]
struct RegisterNotificationsResponse {
    #[allow(dead_code)]
    status: String,
}

#[derive(serde::Deserialize)]
struct SenderKeysResponse {
    keys: Vec<crate::pairings::SenderKey>,
}

/// What a notification-registration attempt actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotificationRegistration {
    /// The relay stored the registration; its push handle is minted in the background.
    Registered,
    /// No APNs token yet (permission undecided or declined, a simulator, or the callback
    /// simply hasn't fired) — an ordinary state, retried on the next contact.
    AwaitingApnsToken,
    /// The relay predates the notification surface (501) — not an error; older relays in
    /// one pairing set upgrade independently.
    Unsupported,
}

/// Build the signed notification registration (`POST /v1/admin/notifications/register`).
#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
pub fn build_register_notifications_request(
    pairing: &Pairing,
    notification_public_key: &str,
    apns_token: &str,
    apns_topic: &str,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    let body = serde_json::to_vec(&RegisterNotificationsBody {
        notification_public_key,
        apns_token,
        apns_topic,
    })
    .expect("RegisterNotificationsBody serializes");
    build_signed_request(
        pairing,
        "POST",
        "/v1/admin/notifications/register",
        &body,
        timestamp,
        nonce,
    )
}

/// Build the signed sender-key fetch (`GET /v1/admin/notifications/sender-keys`). No params,
/// no body — the fixed path is the whole request.
pub fn build_sender_keys_request(
    pairing: &Pairing,
    timestamp: i64,
    nonce: &str,
) -> Result<SignedRequest, RelayClientError> {
    build_signed_request(
        pairing,
        "GET",
        "/v1/admin/notifications/sender-keys",
        b"",
        timestamp,
        nonce,
    )
}

/// Register this device for operator push alerts on the given pairing's relay, using the
/// device-global notification keypair (minted on first use). A successful registration
/// re-pins the relay's sender keys on the same contact — the wallet's cadence, and a
/// security property (it bounds a compromised sender key's window), not housekeeping.
pub async fn register_notifications(
    pairing_id: &str,
    apns_topic: &str,
) -> Result<NotificationRegistration, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let Some(apns_token) = crate::notifications::stored_apns_token() else {
        return Ok(NotificationRegistration::AwaitingApnsToken);
    };
    let public_key = crate::notifications::notification_public_key()?;
    let signed = build_register_notifications_request(
        &pairing,
        &public_key,
        &apns_token,
        apns_topic,
        unix_now(),
        &fresh_nonce(),
    )?;
    let response = send(signed).await?;
    if response.status() == reqwest::StatusCode::NOT_IMPLEMENTED {
        return Ok(NotificationRegistration::Unsupported);
    }
    parse_success::<RegisterNotificationsResponse>(response).await?;

    // Best effort: the registration already landed, and the next contact re-pins anyway.
    if let Err(e) = refresh_sender_keys(pairing_id).await {
        tracing::warn!(error = %e, "sender-key re-pin after registration failed");
    }
    Ok(NotificationRegistration::Registered)
}

/// Fetch the relay's published sender-key set, pin it on the pairing (wholesale — whatever
/// the relay no longer publishes must stop verifying), and rebuild the NSE pin mirror.
/// Returns the pinned set, or `None` when the relay predates the surface (501 — pins left
/// untouched). Id-addressed like every other signed read.
pub async fn refresh_sender_keys(
    pairing_id: &str,
) -> Result<Option<Vec<crate::pairings::SenderKey>>, RelayClientError> {
    let pairing = resolve_pairing(pairing_id)?;
    let signed = build_sender_keys_request(&pairing, unix_now(), &fresh_nonce())?;
    let response = send(signed).await?;
    if response.status() == reqwest::StatusCode::NOT_IMPLEMENTED {
        return Ok(None);
    }
    let keys = parse_success::<SenderKeysResponse>(response).await?.keys;

    let mut doc = keychain::load_pairings()?;
    doc.set_notification_sender_keys(pairing_id, keys.clone())?;
    keychain::save_pairings(&doc)?;
    crate::notifications::write_nse_pins(&doc)?;
    Ok(Some(keys))
}

/// Send an already-built [`SignedRequest`] and return the raw response.
async fn send(req: SignedRequest) -> Result<reqwest::Response, RelayClientError> {
    let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|_| {
        RelayClientError::BadResponse {
            message: "invalid HTTP method".into(),
        }
    })?;
    let mut builder = http_client().request(method, &req.url).body(req.body);
    for (name, value) in &req.headers {
        builder = builder.header(*name, value);
    }
    let response = builder.send().await.map_err(|error| {
        diagnostics::record_unreachable(diagnostics::Operation::SignedRelayRequest, &req.url);
        unreachable(error)
    })?;
    if !response.status().is_success() {
        diagnostics::record_relay_rejected(
            diagnostics::Operation::SignedRelayRequest,
            &req.url,
            response.status().as_u16(),
        );
    }
    Ok(response)
}

// ── Wire types (relay request/response bodies) ───────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaimCodesRequestBody {
    count: u32,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterDeviceResponse {
    device_id: String,
}

#[derive(serde::Deserialize)]
struct ClaimCodesResponseBody {
    codes: Vec<String>,
}

/// One registered companion device as the relay reports it — the shape of
/// `AdminDeviceView` in `crates/pds/src/routes/admin_devices.rs` (camelCase on the
/// wire; re-serialized camelCase over IPC). The `pds` crate is binary-only, so this
/// contract is shared by value, not import — a deserialization test pins it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminDevice {
    /// Relay-assigned id — the value a phone sends as `X-Admin-Device`. Matching this
    /// against a pairing's `device_id` identifies "this device" in the list.
    pub id: String,
    pub label: String,
    /// The device's P-256 public key as a `did:key:` URI.
    pub public_key: String,
    pub platform: String,
    pub scopes: String,
    /// `"active"` or `"revoked"`, derived server-side from `revoked_at`.
    pub status: String,
    pub created_at: String,
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(serde::Deserialize)]
struct ListDevicesResponseBody {
    devices: Vec<AdminDevice>,
}

/// One claim code as the relay's inventory reports it — the shape of `ClaimCodeView`
/// in `crates/pds/src/routes/claim_codes.rs` (camelCase on the wire; re-serialized
/// camelCase over IPC). The `pds` crate is binary-only, so this contract is shared by
/// value, not import — a deserialization test pins it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimCodeEntry {
    pub code: String,
    /// Derived server-side: `"pending"` | `"redeemed"` | `"expired"` | `"revoked"`.
    /// The terminal events win over the clock — a redeemed/revoked code never reports
    /// `expired`.
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub redeemed_at: Option<String>,
    pub revoked_at: Option<String>,
}

/// One inventory page: newest-first entries plus the cursor for the next page (absent
/// when the history is exhausted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimCodeInventory {
    pub codes: Vec<ClaimCodeEntry>,
    pub cursor: Option<String>,
}

#[derive(Serialize)]
struct RevokeClaimCodeRequestBody {
    code: String,
}

/// One server-wide admin audit event as the relay reports it — the shape of
/// `AuditEventView` in `crates/pds/src/routes/admin_audit.rs` (camelCase on the wire;
/// re-serialized camelCase over IPC). The `pds` crate is binary-only, so this contract
/// is shared by value, not import — a deserialization test pins it.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventEntry {
    pub id: String,
    /// The acting credential: `master-token`, `device:<id>`, or `pairing-code`.
    pub actor: String,
    pub action: String,
    /// The acted-on entity (account DID, admin-device id, transfer id, claim code);
    /// absent for server-wide actions (crawl requests, mints).
    pub subject: Option<String>,
    /// Short result word (`ok`, `revoked`, `cancelled`).
    pub outcome: String,
    /// Mechanical facts recorded with the action (counts, resulting status), as an
    /// arbitrary JSON object; absent when the action carries none.
    pub detail: Option<serde_json::Value>,
    pub created_at: String,
}

/// One audit-log page: newest-first events plus the cursor for the next page (absent
/// when the history is exhausted).
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    pub events: Vec<AuditEventEntry>,
    pub cursor: Option<String>,
}

/// One in-flight device transfer as the relay reports it — the shape of `TransferView`
/// in `crates/pds/src/routes/admin_transfers.rs` (camelCase on the wire; re-serialized
/// camelCase over IPC). The `pds` crate is binary-only, so this contract is shared by
/// value, not import — a deserialization test pins it. Deliberately code-free: the
/// transfer code never leaves the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferEntry {
    pub id: String,
    pub did: String,
    pub handle: Option<String>,
    /// Stored state-machine status: `"pending"` | `"accepted"` | `"completing"`.
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub accepted_at: Option<String>,
    pub accepted_device_platform: Option<String>,
}

/// One in-flight transfer page: newest-first entries plus the cursor for the next page
/// (absent when the in-flight set is exhausted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferList {
    pub transfers: Vec<TransferEntry>,
    pub cursor: Option<String>,
}

/// The relay's post-cancel report: the transfer, its resulting status (`"cancelled"`),
/// and whether an accepted target device credential was tombstoned along the way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelledTransfer {
    pub id: String,
    pub status: String,
    pub revoked_device_credential: bool,
}

/// The relay's post-revoke report: the code and its resulting status (`"revoked"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedClaimCode {
    pub code: String,
    pub status: String,
}

#[derive(serde::Deserialize)]
struct RevokeDeviceResponseBody {
    device: AdminDevice,
}

#[derive(Serialize)]
struct UpdateSubjectStatusRequestBody<'a> {
    subject: SubjectBody<'a>,
    takedown: StatusAttrBody,
}

/// A takedown subject as the relay's `AdminSubject` expects it — that enum is
/// `deny_unknown_fields`, so exactly these fields and nothing else.
#[derive(Serialize)]
#[serde(tag = "$type")]
enum SubjectBody<'a> {
    #[serde(rename = "com.atproto.admin.defs#repoRef")]
    Repo { did: &'a str },
    #[serde(rename = "com.atproto.admin.defs#repoBlobRef")]
    Blob { did: &'a str, cid: &'a str },
}

#[derive(Serialize)]
struct StatusAttrBody {
    applied: bool,
}

/// A subject's takedown status as the relay reports it — the response shape of both
/// `getSubjectStatus` and `updateSubjectStatus` (`AdminSubject`/`StatusAttrView` in
/// crates/pds/src/routes/admin_subject_defs.rs; the `pds` crate is binary-only, so this
/// contract is shared by value, not import — a deserialization test pins it). The same
/// shape is re-serialized over IPC, `$type` key included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SubjectStatus {
    pub subject: SubjectRef,
    pub takedown: SubjectTakedown,
}

impl SubjectStatus {
    /// Refuse an answer about a different subject than the one asked for. A relay that
    /// predates blob takedowns ignores the lookup's `blob` parameter and reports on the
    /// whole account, which must never be shown as the blob's state.
    fn answering_for(self, blob: Option<&str>) -> Result<Self, RelayClientError> {
        if self.subject.cid.as_deref() == blob {
            Ok(self)
        } else {
            Err(RelayClientError::BadResponse {
                message: "the relay reported on a different subject".to_string(),
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SubjectRef {
    #[serde(rename = "$type")]
    pub type_: String,
    pub did: String,
    /// Set when the subject is one of the account's blobs, absent for the account itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SubjectTakedown {
    pub applied: bool,
}

/// An account's usage metrics as the relay reports them — the response shape of
/// `GET /v1/accounts/{did}/usage` (`UsageResponse` in crates/pds/src/routes/
/// account_usage.rs; the `pds` crate is binary-only, so this contract is shared by
/// value, not import — a deserialization test pins it). Re-serialized camelCase over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountUsage {
    pub records_count: i64,
    pub commits_count: i64,
    pub blobs_count: i64,
    pub storage_bytes: i64,
    pub last_active: String,
}

/// An account's blob-storage metrics as the relay reports them — the response shape
/// of `GET /v1/accounts/{did}/storage` (`StorageResponse` in crates/pds/src/routes/
/// account_storage.rs; shared by value like [`AccountUsage`], pinned by a
/// deserialization test). Re-serialized camelCase over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStorage {
    pub blob_count: i64,
    pub total_bytes: i64,
    pub quota_bytes: i64,
    pub quota_used_pct: f64,
    pub largest_blob: Option<LargestBlob>,
    /// The physical blob rows naming this account as their first uploader — the second
    /// reading beside the ownership figures above, which count `blob_owners` rows.
    ///
    /// `None` means a relay predating the field, NOT zero. The distinction is the whole
    /// point: a real `0` beside a nonzero `blob_count` is a fact worth reading, so
    /// collapsing an absent field into it would invent a reading the relay never took.
    /// Serde maps a missing field to `None` for an `Option` without a `default` attribute.
    pub uploaded_blob_count: Option<i64>,
    pub uploaded_blob_bytes: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargestBlob {
    pub cid: String,
    pub size: i64,
}

/// The relay's post-sweep report — the response shape of
/// `POST /v1/admin/accounts/{did}/revoke-credentials` (`RevokeCredentialsResponse` in
/// crates/pds/src/routes/admin_revoke_credentials.rs; shared by value like
/// [`AccountUsage`], pinned by a deserialization test). Re-serialized camelCase over
/// IPC so the screen renders the counts verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokedCredentials {
    pub sessions_revoked: i64,
    pub app_passwords_revoked: i64,
    pub oauth_tokens_revoked: i64,
    pub oauth_codes_revoked: i64,
    pub transfer_device_tokens_revoked: i64,
}

/// The relay's resync receipt — the response shape of
/// `POST /v1/admin/accounts/{did}/resync` (`ResyncRepoResponse` in
/// crates/pds/src/routes/admin_resync_repo.rs; shared by value like
/// [`RevokedCredentials`], pinned by a deserialization test).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ResyncedRepo {
    pub did: String,
    /// The revision of the head the `#sync` asserts.
    pub rev: String,
    /// The firehose sequence number of the emitted `#sync`.
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairedEmail {
    pub did: String,
    pub email: String,
    pub email_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedResetToken {
    pub did: String,
    pub token: String,
    pub expires_in: u32,
}

/// A page of the relay's account list — the response shape of `GET /v1/admin/accounts`
/// (`ListAccountsResponse` in crates/pds/src/routes/admin_list_accounts.rs; shared by
/// value like [`AccountUsage`], pinned by a deserialization test). Re-serialized
/// camelCase over IPC. `cursor` is omitted by the relay on the last page (serde reads
/// a missing `Option` as `None`; it re-serializes as `null` over IPC).
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountList {
    pub accounts: Vec<AccountListEntry>,
    /// The configured per-account storage quota in bytes — one value for every row.
    pub quota_bytes: i64,
    /// Accounts matching the current filters that carry at least one labeler flag —
    /// stated per response because flagged accounts can sit on later pages. Defaulted so
    /// a pre-labeler-watching relay (which omits the field) still parses.
    #[serde(default)]
    pub flagged_total: i64,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountListEntry {
    pub did: String,
    /// The account's first-created handle, or `None` when it has none.
    pub handle: Option<String>,
    pub created_at: String,
    /// Derived lifecycle: `active`, `deactivated`, `suspended`, or `takendown` —
    /// always stated explicitly by this endpoint.
    pub status: String,
    /// Total bytes of the account's owned blobs.
    pub total_bytes: i64,
    /// `total_bytes` as a percentage of `quota_bytes`.
    pub quota_used_pct: f64,
    /// Labels currently in force from the relay's watched labelers, newest first; empty
    /// for an unflagged account. Defaulted so a pre-labeler-watching relay still parses.
    #[serde(default)]
    pub flags: Vec<AccountFlag>,
    /// Whether Custos serves this account's did:web document. The flag gates a serve path
    /// that 404s indistinguishably from an unknown host when off, so it is what tells
    /// "not hosted" apart from "broken". `None` on a relay predating the field — which
    /// must not read as `false`, the very answer the operator came here to trust.
    pub did_web_hosting: Option<bool>,
}

/// A page of the relay's hosted-space list — the response shape of `GET /v1/admin/spaces`
/// (`ListSpacesResponse` in crates/custos-spaces/src/routes/admin_spaces.rs; shared by value like
/// [`AccountList`], pinned by a deserialization test). `cursor` is omitted by the relay on
/// the last page.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedSpaceList {
    pub spaces: Vec<HostedSpaceEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// One space the relay stores something about.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedSpaceEntry {
    /// Canonical space URI, `at://{authority}/space/{type}/{skey}`.
    pub uri: String,
    pub authority_did: String,
    /// Whether the relay is the space's authority. `false` means the space is governed by
    /// another server and the relay only stores members' repos in it — the case where
    /// takedown is the operator's only available action.
    pub local_authority: bool,
    /// The policy's `$type` (personalspace, memberspace, or managedspace); `None` for a
    /// space another server governs, since that server holds the policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_type: Option<String>,
    pub created_at: String,
    /// The space *owner's* tombstone (`deleteSpace`), not the operator's; `None` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
    /// When the operator took the space down; `None` means it is being served.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takendown_at: Option<String>,
    /// Repos the relay stores in the space.
    pub repo_count: i64,
    /// Records across those repos — what is actually being served.
    pub record_count: i64,
}

/// The resulting takedown state of one space — the response shape of
/// `POST /v1/admin/spaces/takedown`. The relay restates the row rather than echoing the
/// request, so the screen renders its answer verbatim.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceTakedown {
    pub uri: String,
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takendown_at: Option<String>,
}

/// One in-force label on an account, as observed by the relay from a watched labeler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountFlag {
    /// The label value (e.g. `spam`, `!hide`).
    pub val: String,
    /// DID of the labeler that applied the label.
    pub labeler_did: String,
    /// The labeler's label-creation timestamp.
    pub cts: String,
}

/// The relay's server-health readout — the response shape of `GET /v1/admin/health`
/// (`HealthResponse` in crates/pds/src/routes/admin_health.rs; shared by value like
/// [`AccountUsage`], pinned by a deserialization test). Literal facts only — the relay
/// derives no ok/warn verdicts; any staleness judgment is the screen's. Re-serialized
/// camelCase over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerHealth {
    pub version: String,
    pub uptime_seconds: u64,
    pub accounts: HealthAccounts,
    pub storage: HealthStorage,
    pub firehose: HealthFirehose,
    pub sweeps: HealthSweeps,
}

/// Derived-lifecycle buckets; the four non-total buckets partition `total` exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthAccounts {
    pub total: i64,
    pub active: i64,
    pub deactivated: i64,
    pub suspended: i64,
    pub takendown: i64,
    /// Accounts carrying at least one in-force label from a watched labeler — the
    /// console's flagged badge count. Orthogonal to the lifecycle buckets, and always 0
    /// when the relay watches no labelers. Defaulted so a pre-labeler-watching relay
    /// (which omits the field) still parses.
    #[serde(default)]
    pub flagged: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthStorage {
    pub blob_count: i64,
    pub blob_bytes: i64,
    pub block_count: i64,
    /// Stored blob rows no account claims, and their bytes. The relay expects ~0: GC drops
    /// a physical row together with its last owner, so a row is unowned only between two
    /// statements. A standing figure means the bytes survived and the ownership rows did
    /// not — the fault a stale `blob_gc.completed_at` cannot express, because it fires
    /// while the sweep is still running on schedule.
    ///
    /// `None` is "a relay too old to report this", never zero — and here that gap matters
    /// more than anywhere else, since `0` is the healthy baseline the screen calls an
    /// all-clear. Serde reads a missing field as `None` for an `Option`.
    pub blob_unowned_count: Option<i64>,
    pub blob_unowned_bytes: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthFirehose {
    pub current_seq: u64,
    pub subscribers: u64,
    pub retained_events: i64,
    /// Age in seconds of the oldest retained event; `None` when the log is empty.
    pub backfill_window_seconds: Option<i64>,
}

/// Each field is `None` until that sweep's first completed pass after boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSweeps {
    pub blob_gc: Option<HealthSweepRun>,
    pub firehose_gc: Option<HealthSweepRun>,
    pub account_reaper: Option<HealthSweepRun>,
    pub agent_claim_sweep: Option<HealthSweepRun>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSweepRun {
    /// Unix seconds when the pass completed.
    pub completed_at: i64,
    /// Items acted on by that pass.
    pub swept: u64,
    /// Failures the pass hit — a completed pass with `errors > 0` ran but did not do its
    /// whole job, the distinction a stale `completed_at` alone cannot draw between "one
    /// subject is broken" and "the sweep is dead". Counts failed *operations*, not the work
    /// they cost: for blob GC one account whose reconcile failed is 1, however many of its
    /// blobs go uncollected as a result.
    ///
    /// Defaulted because one admin device pairs with several relays at once and they upgrade
    /// independently — a relay predating this field must still parse, reporting no failures
    /// rather than blanking the whole Status screen.
    #[serde(default)]
    pub errors: u64,
}

/// The relay-status readout — the response shape of `GET /v1/admin/relay-status`
/// (`RelayStatusResponse` in crates/custos-firehose/src/routes/admin_relay_status.rs, pinned by a
/// deserialization test). Literal facts only — the relay derives no ok/warn/behind
/// verdict; the block applies its own gap thresholds. Re-serialized camelCase over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayStatus {
    /// The relay we queried (first configured crawler), bare host; `None` when no relay
    /// is configured (federation disabled).
    pub relay_host: Option<String>,
    /// Whether the relay answered at all. A `HostNotFound` still counts as reachable.
    pub reachable: bool,
    /// The relay's lifecycle status for us (`active`/`idle`/`offline`/`throttled`/
    /// `banned`, verbatim); `None` when unreachable or not-yet-crawled.
    pub relay_status: Option<String>,
    /// The relay's cursor into our firehose seq-space; `None` when unavailable.
    pub relay_seq: Option<u64>,
    /// How many of our accounts the relay has indexed; `None` when unavailable.
    pub account_count: Option<u64>,
    /// Our exact sequencer head (0 before the first event).
    pub pds_head_seq: u64,
    /// `pdsHeadSeq − relaySeq` (positive = relay behind); signed, `None` when `relaySeq`
    /// is unknown.
    pub gap: Option<i64>,
    /// The `sequenced_at` of our event at `relaySeq` ("caught up as of / not seen since
    /// T"); `None` when the cursor is unknown or aged out of the retained log.
    pub relay_cursor_at: Option<String>,
    /// A short reason when unreachable or not-crawled; `None` on success.
    pub detail: Option<String>,
    /// When this readout polled the relay (RFC 3339).
    pub checked_at: String,
}

/// The result of the request-crawl action — the response shape of
/// `POST /v1/admin/request-crawl` (`RequestCrawlResponse` in
/// crates/custos-firehose/src/routes/admin_request_crawl.rs). Re-serialized camelCase over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestCrawlResult {
    /// How many relays the request was sent to.
    pub requested: usize,
    /// How many accepted the `requestCrawl`.
    pub accepted: usize,
    /// Per-relay outcomes, in configuration order.
    pub relays: Vec<RelayCrawlAttempt>,
}

/// One relay's outcome in a request-crawl action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayCrawlAttempt {
    /// The crawler host (bare, scheme stripped) the request targeted.
    pub host: String,
    /// Whether the crawler accepted the `requestCrawl`.
    pub accepted: bool,
    /// A short reason when `accepted` is false; `None` on success.
    pub detail: Option<String>,
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Shared reqwest client with explicit timeouts. The async client has **no** default
/// timeout, so without these a stalled or unreachable relay would hang a pairing or
/// claim-code IPC call indefinitely. The connect timeout bounds DNS/TCP/TLS setup; the
/// overall timeout bounds the whole request. Falls back to an untimed client only if the
/// builder fails to initialise the TLS backend (effectively never).
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Current Unix time in seconds. Clamps a pre-epoch clock to 0 (which the relay's ±60s
/// window rejects anyway) rather than panicking.
fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A fresh anti-replay nonce — a random UUID v4, unique per request.
fn fresh_nonce() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Join a relay base URL and an absolute path, validating the result is a real URL.
/// Assumes `relay_url` is an origin (no base path); a trailing slash is tolerated.
fn join_url(relay_url: &str, path: &str) -> Result<String, RelayClientError> {
    let trimmed = relay_url.trim().trim_end_matches('/');
    let candidate = format!("{trimmed}{path}");
    reqwest::Url::parse(&candidate)
        .map(|_| candidate)
        .map_err(|_| RelayClientError::InvalidRelayUrl)
}

/// Append URL-encoded query parameters to an already-validated URL. Kept separate from
/// [`join_url`] because the canonical signing envelope covers the *path only* — callers
/// append the query after the request is built (and signed), never before.
fn append_query(url: &str, params: &[(&str, &str)]) -> Result<String, RelayClientError> {
    let mut parsed = reqwest::Url::parse(url).map_err(|_| RelayClientError::InvalidRelayUrl)?;
    parsed.query_pairs_mut().extend_pairs(params);
    Ok(parsed.to_string())
}

fn unreachable(e: reqwest::Error) -> RelayClientError {
    RelayClientError::Unreachable {
        message: e.to_string(),
    }
}

/// Decode a 2xx JSON body, or map a non-2xx status to [`RelayClientError::RelayRejected`]
/// (best-effort extracting the relay's `{ "error": { "message" } }` text).
async fn parse_success<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, RelayClientError> {
    let status = response.status();
    let text = response.text().await.map_err(unreachable)?;
    if !status.is_success() {
        return Err(RelayClientError::RelayRejected {
            status: status.as_u16(),
            message: extract_error_message(&text),
        });
    }
    serde_json::from_str::<T>(&text).map_err(|e| RelayClientError::BadResponse {
        message: e.to_string(),
    })
}

/// Verify a response is 2xx, mapping a non-success status to [`RelayClientError::RelayRejected`]
/// (best-effort extracting the relay's error text). For calls whose success body we don't
/// need — e.g. revoke, which only has to land.
async fn ensure_success(response: reqwest::Response) -> Result<(), RelayClientError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let text = response.text().await.map_err(unreachable)?;
    Err(RelayClientError::RelayRejected {
        status: status.as_u16(),
        message: extract_error_message(&text),
    })
}

/// Pull the human-readable message out of the relay's error envelope
/// (`{ "error": { "code", "message" } }`), falling back to the raw body.
fn extract_error_message(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
        .unwrap_or_else(|| body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use crypto::{verify_p256_signature, DidKeyUri};

    fn decode_sig(b64: &str) -> [u8; 64] {
        URL_SAFE_NO_PAD
            .decode(b64)
            .expect("base64url signature")
            .try_into()
            .expect("64-byte signature")
    }

    fn header<'a>(req: &'a SignedRequest, name: &str) -> &'a str {
        req.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("missing header {name}"))
    }

    /// A document-backed pairing fixture for the golden envelope tests below: every
    /// sign-string, header assertion, and relay-verifier call stays unchanged across
    /// pairing storage formats, which is what pins the envelope.
    fn test_pairing(device_id: &str, relay_url: &str) -> Pairing {
        Pairing::new(
            "test-pairing-id",
            "test",
            relay_url,
            device_id,
            "Operator iPhone",
        )
    }

    #[test]
    fn build_registration_self_signature_verifies() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");

        let body =
            build_registration("PAIR-CODE", "Operator iPhone", 1_700_000_000).expect("build");

        // The body advertises this device's public key and platform.
        assert_eq!(body.public_key, key.key_id);
        assert_eq!(body.platform, "ios");
        assert_eq!(body.pairing_code, "PAIR-CODE");
        assert_eq!(body.label, "Operator iPhone");

        // The self-signature verifies against the advertised key over the canonical
        // registration message — exactly what the relay's verify_device_self_signature does.
        let message =
            signing::registration_sign_string(&body.pairing_code, &body.public_key, body.timestamp);
        verify_p256_signature(
            &DidKeyUri(body.public_key.clone()),
            message.as_bytes(),
            &decode_sig(&body.signature),
        )
        .expect("registration self-signature must verify against the relay's verifier");
    }

    // Proven without a live relay: a signed claim-code request carries headers whose
    // signature the relay's OWN verifier accepts over the canonical envelope. If this
    // passes, `require_admin` accepts the request end-to-end.
    #[test]
    fn signed_claim_code_request_is_accepted_by_relay_verifier() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let body = br#"{"count":1}"#;
        let req = build_signed_request(
            &pairing,
            "POST",
            "/v1/accounts/claim-codes",
            body,
            1_700_000_000,
            "nonce-1",
        )
        .expect("build signed request");

        // Header envelope matches the stored pairing + provided inputs.
        assert_eq!(req.url, "https://relay.example/v1/accounts/claim-codes");
        assert_eq!(req.method, "POST");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-xyz");
        assert_eq!(header(&req, signing::ADMIN_TIMESTAMP_HEADER), "1700000000");
        assert_eq!(header(&req, signing::ADMIN_NONCE_HEADER), "nonce-1");
        assert_eq!(header(&req, "Content-Type"), "application/json");
        assert_eq!(req.body, body);

        // Reconstruct exactly what the relay reconstructs, and verify with its verifier.
        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/accounts/claim-codes",
            1_700_000_000,
            "nonce-1",
            body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this signed request");
    }

    // Self-revoke, proven without a live relay: a signed `POST
    // /v1/admin/devices/:id/revoke` over an empty body carries a signature the relay's OWN
    // verifier accepts — and that signature is bound to the path (this device's id), so it
    // cannot be replayed to revoke a *different* device.
    #[test]
    fn signed_self_revoke_request_is_accepted_and_path_bound() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-self", "https://relay.example");

        let path = "/v1/admin/devices/device-self/revoke";
        let req = build_signed_request(&pairing, "POST", path, b"", 1_700_000_000, "nonce-rev")
            .expect("build signed revoke request");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/devices/device-self/revoke"
        );
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-self");

        // The relay's verifier accepts the self-revoke over its canonical envelope.
        let sign_string =
            signing::request_sign_string("POST", path, 1_700_000_000, "nonce-rev", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this self-revoke");

        // The same signature must NOT verify against a different device's revoke path —
        // the envelope binds the target id, so a self-revoke can't revoke another device.
        let other_path = "/v1/admin/devices/device-victim/revoke";
        let other_sign_string =
            signing::request_sign_string("POST", other_path, 1_700_000_000, "nonce-rev", b"");
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                other_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "a revoke signature must be bound to its own device's path"
        );
    }

    #[test]
    fn build_signed_request_binds_body_so_tamper_is_detected() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_signed_request(
            &pairing,
            "POST",
            "/v1/accounts/claim-codes",
            br#"{"count":1}"#,
            1_700_000_000,
            "nonce-1",
        )
        .unwrap();

        // Verifying the signature against a *different* body must fail — the envelope
        // commits to the body hash, so a tampered body is rejected by the relay.
        let tampered = signing::request_sign_string(
            "POST",
            "/v1/accounts/claim-codes",
            1_700_000_000,
            "nonce-1",
            br#"{"count":99}"#,
        );
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                tampered.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "a signature over the real body must not verify against a tampered body"
        );
    }

    #[test]
    fn unpair_removes_the_active_pairing_and_keeps_the_biometric_pref() {
        keychain::clear_for_test();
        keychain::set_biometric_enabled(false).expect("disable biometric");

        // Save a doc with one entry.
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-1",
            "test",
            "https://relay.example",
            "device-1",
            "Operator iPhone",
        ));
        keychain::save_pairings(&doc).expect("save");

        // Unpair removes it.
        unpair("id-1").expect("unpair");
        let loaded = keychain::load_pairings().expect("load");
        assert_eq!(loaded.pairings().len(), 0, "no pairings after unpair");
        assert_eq!(loaded.active_id(), None, "no active after unpair");

        // Biometric pref still false.
        assert!(!keychain::get_biometric_enabled().expect("read biometric"));

        // Second unpair on the same id returns NoSuchPairing error.
        assert!(matches!(
            unpair("id-1"),
            Err(RelayClientError::NoSuchPairing)
        ));
    }

    #[test]
    fn unpair_with_two_remaining_clears_the_selection() {
        keychain::clear_for_test();
        // Three entries, active = third.
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-1",
            "first",
            "https://relay-1.example",
            "device-1",
            "Operator iPhone",
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-2",
            "second",
            "https://relay-2.example",
            "device-2",
            "Operator iPhone",
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-3",
            "third",
            "https://relay-3.example",
            "device-3",
            "Operator iPhone",
        ));
        keychain::save_pairings(&doc).expect("save");

        // Unpair removes the active entry (id-3).
        unpair("id-3").expect("unpair");

        // The two remaining entries persist and active is None.
        let loaded = keychain::load_pairings().expect("load");
        assert_eq!(loaded.pairings().len(), 2, "two pairings remain");
        assert_eq!(loaded.pairings()[0].id, "id-1", "first entry unchanged");
        assert_eq!(loaded.pairings()[1].id, "id-2", "second entry unchanged");
        assert_eq!(
            loaded.active_id(),
            None,
            "active is None (UI must ask for explicit pick)"
        );
    }

    #[test]
    fn set_active_then_signed_request_targets_the_new_active_relay() {
        // Exercised offline. Seed: A ("https://staging.example", "device-a"),
        // then B ("https://prod.example", "device-b") — append order makes B active.
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-a".to_string(),
            "staging".to_string(),
            "https://staging.example".to_string(),
            "device-a".to_string(),
            "Operator iPhone".to_string(),
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-b".to_string(),
            "prod".to_string(),
            "https://prod.example".to_string(),
            "device-b".to_string(),
            "Operator iPhone".to_string(),
        ));
        keychain::save_pairings(&doc).expect("save");

        // Initially active is B (prod).
        assert_eq!(list_pairings().unwrap().active, Some("id-b".to_string()));

        // Set active to A (staging).
        set_active_pairing("id-a").expect("set active to A");
        assert_eq!(list_pairings().unwrap().active, Some("id-a".to_string()));

        // Build a request from resolve_active() — should target A's relay.
        let pairing = resolve_active().expect("resolve active");
        assert_eq!(pairing.id, "id-a");
        assert_eq!(pairing.relay_url, "https://staging.example");
        assert_eq!(pairing.device_id, "device-a");

        let body = br#"{"count":1}"#;
        let req = build_signed_request(
            &pairing,
            "POST",
            "/v1/accounts/claim-codes",
            body,
            1_700_000_000,
            "nonce-1",
        )
        .expect("build signed request");

        assert_eq!(req.url, "https://staging.example/v1/accounts/claim-codes");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-a");

        // Verify the signature.
        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/accounts/claim-codes",
            1_700_000_000,
            "nonce-1",
            body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("A's signature must verify");

        // Now set active to B and verify the request targets B.
        set_active_pairing("id-b").expect("set active to B");
        let pairing_b = resolve_active().expect("resolve active");
        assert_eq!(pairing_b.id, "id-b");
        assert_eq!(pairing_b.relay_url, "https://prod.example");
        assert_eq!(pairing_b.device_id, "device-b");

        let req_b = build_signed_request(
            &pairing_b,
            "POST",
            "/v1/accounts/claim-codes",
            body,
            1_700_000_000,
            "nonce-1",
        )
        .expect("build signed request for B");

        assert_eq!(req_b.url, "https://prod.example/v1/accounts/claim-codes");
        assert_eq!(header(&req_b, signing::ADMIN_DEVICE_HEADER), "device-b");

        // B's signature verifies against B's key.
        let sign_string_b = signing::request_sign_string(
            "POST",
            "/v1/accounts/claim-codes",
            1_700_000_000,
            "nonce-1",
            body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string_b.as_bytes(),
            &decode_sig(header(&req_b, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("B's signature must verify");
    }

    #[test]
    fn resolve_active_is_not_paired_when_nothing_is_selected() {
        // Empty document: resolve_active() matches Err(RelayClientError::NotPaired).
        keychain::clear_for_test();
        let result = resolve_active();
        assert!(matches!(result, Err(RelayClientError::NotPaired)));
    }

    #[test]
    fn resolve_active_is_not_paired_after_ambiguous_removal() {
        // Seed A, B, C (active C). unpair(C.id) — two remain, selection cleared.
        keychain::clear_for_test();
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-a".to_string(),
            "a".to_string(),
            "https://a.example".to_string(),
            "device-a".to_string(),
            "Operator iPhone".to_string(),
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-b".to_string(),
            "b".to_string(),
            "https://b.example".to_string(),
            "device-b".to_string(),
            "Operator iPhone".to_string(),
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-c".to_string(),
            "c".to_string(),
            "https://c.example".to_string(),
            "device-c".to_string(),
            "Operator iPhone".to_string(),
        ));
        keychain::save_pairings(&doc).expect("save");

        // Active is C.
        assert_eq!(list_pairings().unwrap().active, Some("id-c".to_string()));

        // Unpair C.
        unpair("id-c").expect("unpair");

        // Active is now cleared, resolve_active() is NotPaired.
        assert_eq!(list_pairings().unwrap().active, None);
        let result = resolve_active();
        assert!(matches!(result, Err(RelayClientError::NotPaired)));
    }

    #[test]
    fn set_active_pairing_unknown_id_is_no_such_pairing_and_selection_is_kept() {
        // Seed A (active). set_active_pairing("nope") matches
        // Err(RelayClientError::NoSuchPairing); list_pairings().active is still A.id.
        keychain::clear_for_test();
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-a".to_string(),
            "a".to_string(),
            "https://a.example".to_string(),
            "device-a".to_string(),
            "Operator iPhone".to_string(),
        ));
        keychain::save_pairings(&doc).expect("save");

        assert_eq!(list_pairings().unwrap().active, Some("id-a".to_string()));

        let result = set_active_pairing("nope");
        assert!(matches!(result, Err(RelayClientError::NoSuchPairing)));

        // Active is still A.
        assert_eq!(list_pairings().unwrap().active, Some("id-a".to_string()));
    }

    #[test]
    fn rename_pairing_updates_only_the_nickname_locally() {
        // Seed A. rename_pairing(A.id, "prod") succeeds; list_pairings() shows the new
        // nickname with relay_url/device_id/device_label/id unchanged, and active
        // unchanged. rename_pairing("nope", "x") is Err(NoSuchPairing).
        keychain::clear_for_test();
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-a".to_string(),
            "original".to_string(),
            "https://a.example".to_string(),
            "device-a".to_string(),
            "Operator iPhone".to_string(),
        ));
        keychain::save_pairings(&doc).expect("save");

        rename_pairing("id-a", "prod").expect("rename");

        let state = list_pairings().expect("list");
        assert_eq!(state.active, Some("id-a".to_string()));
        assert_eq!(state.pairings.len(), 1);
        let p = &state.pairings[0];
        assert_eq!(p.id, "id-a");
        assert_eq!(p.nickname, "prod");
        assert_eq!(p.relay_url, "https://a.example");
        assert_eq!(p.device_id, "device-a");
        assert_eq!(p.device_label, "Operator iPhone");

        // Unknown id returns NoSuchPairing.
        let result = rename_pairing("nope", "x");
        assert!(matches!(result, Err(RelayClientError::NoSuchPairing)));

        // Nickname is unchanged.
        assert_eq!(list_pairings().unwrap().pairings[0].nickname, "prod");
    }

    #[test]
    fn revoke_request_for_a_non_active_pairing_binds_its_own_relay_and_path() {
        // Seed A (active, "https://staging.example") and B (non-active,
        // "https://prod.example", device "device-b"). Build the exact request
        // revoke_self(B.id) would send, from B (the doc's non-active entry, fetched via
        // keychain::load_pairings().get(B.id)):
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let mut doc = crate::pairings::PairingDoc::empty();
        doc.append(crate::pairings::Pairing::new(
            "id-b".to_string(),
            "prod".to_string(),
            "https://prod.example".to_string(),
            "device-b".to_string(),
            "Operator iPhone".to_string(),
        ));
        doc.append(crate::pairings::Pairing::new(
            "id-a".to_string(),
            "staging".to_string(),
            "https://staging.example".to_string(),
            "device-a".to_string(),
            "Operator iPhone".to_string(),
        ));
        keychain::save_pairings(&doc).expect("save");

        // A is active (appended last), B is not.
        assert_eq!(list_pairings().unwrap().active, Some("id-a".to_string()));

        // Fetch B (the non-active pairing).
        let doc = keychain::load_pairings().expect("load");
        let b = doc.get("id-b").cloned().expect("B exists");
        assert_eq!(b.relay_url, "https://prod.example");
        assert_eq!(b.device_id, "device-b");

        // Build the request that revoke_self(B.id) would send.
        let path = format!("/v1/admin/devices/{}/revoke", b.device_id);
        let req = build_signed_request(&b, "POST", &path, b"", 1_700_000_000, "nonce-rev")
            .expect("build revoke request");

        // URL and path are B's.
        assert_eq!(
            req.url,
            "https://prod.example/v1/admin/devices/device-b/revoke"
        );
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-b");

        // The relay's verifier accepts the signature over B's path.
        let sign_string =
            signing::request_sign_string("POST", &path, 1_700_000_000, "nonce-rev", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("B's revoke signature must verify");

        // The same signature must NOT verify against A's path — path-binding holds.
        let a_path = "/v1/admin/devices/device-a/revoke";
        let a_sign_string =
            signing::request_sign_string("POST", a_path, 1_700_000_000, "nonce-rev", b"");
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                a_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "B's revoke signature must NOT verify against A's path"
        );
    }

    // The device-list read, proven without a live relay: a signed `GET /v1/admin/devices`
    // over an empty body carries a signature the relay's OWN verifier accepts — the same
    // envelope gates reads and writes.
    #[test]
    fn signed_device_list_request_is_accepted_by_relay_verifier() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_signed_request(
            &pairing,
            "GET",
            "/v1/admin/devices",
            b"",
            1_700_000_000,
            "nonce-list",
        )
        .expect("build signed list request");

        assert_eq!(req.url, "https://relay.example/v1/admin/devices");
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-xyz");

        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/devices",
            1_700_000_000,
            "nonce-list",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this signed list request");
    }

    // Remote revoke of ANOTHER device (the loss response): the signature binds the
    // target's path, and a self-target is refused before anything is signed —
    // self-revoke is `revoke_self`, which also removes the local pairing.
    #[test]
    fn remote_revoke_request_is_path_bound_and_refuses_self_target() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-self", "https://relay.example");

        let req = build_revoke_device_request(&pairing, "device-lost", 1_700_000_000, "nonce-rev")
            .expect("build remote revoke request");

        // The request targets the LOST device's path, authenticated as THIS device.
        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/devices/device-lost/revoke"
        );
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-self");

        let path = "/v1/admin/devices/device-lost/revoke";
        let sign_string =
            signing::request_sign_string("POST", path, 1_700_000_000, "nonce-rev", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this remote revoke");

        // Path-binding: the same signature must NOT verify against another target.
        let other_path = "/v1/admin/devices/device-other/revoke";
        let other_sign_string =
            signing::request_sign_string("POST", other_path, 1_700_000_000, "nonce-rev", b"");
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                other_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "a remote-revoke signature must be bound to its target's path"
        );

        // A self-target is refused before signing.
        assert!(matches!(
            build_revoke_device_request(&pairing, "device-self", 1_700_000_000, "nonce-rev"),
            Err(RelayClientError::SelfRevokeNotAllowed)
        ));
    }

    // The moderation lookup, proven without a live relay: the signature covers the BARE
    // path (the relay's guard verifies `uri.path()`, which never includes the query),
    // while the URL carries `?did=`. A signature minted over path+query must fail.
    #[test]
    fn signed_get_subject_status_request_signs_path_without_query() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_get_subject_status_request(
            &pairing,
            "did:plc:abc123",
            None,
            1_700_000_000,
            "nonce-mod",
        )
        .expect("build signed status lookup");

        assert_eq!(
            req.url,
            "https://relay.example/xrpc/com.atproto.admin.getSubjectStatus?did=did%3Aplc%3Aabc123"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-xyz");

        // The relay reconstructs the envelope from uri.path() — no query — and verifies.
        let path = "/xrpc/com.atproto.admin.getSubjectStatus";
        let sign_string =
            signing::request_sign_string("GET", path, 1_700_000_000, "nonce-mod", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this status lookup");

        // Path+query is NOT what the relay verifies — the signature must not cover it.
        let with_query = signing::request_sign_string(
            "GET",
            "/xrpc/com.atproto.admin.getSubjectStatus?did=did%3Aplc%3Aabc123",
            1_700_000_000,
            "nonce-mod",
            b"",
        );
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                with_query.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "the signature must cover the bare path, not path+query"
        );

        let blob = build_get_subject_status_request(
            &pairing,
            "did:plc:abc123",
            Some("bafkreiabc"),
            1_700_000_000,
            &fresh_nonce(),
        )
        .expect("build signed blob lookup");
        assert_eq!(
            blob.url,
            "https://relay.example/xrpc/com.atproto.admin.getSubjectStatus?did=did%3Aplc%3Aabc123&blob=bafkreiabc"
        );
    }

    #[test]
    fn signed_register_notifications_request_pins_body_and_verifies() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_register_notifications_request(
            &pairing,
            "did:key:zNotify",
            "abcdef0123456789",
            "dev.malpercio.admincompanion",
            1_700_000_000,
            "nonce-notify",
        )
        .expect("build signed registration");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/notifications/register"
        );
        assert_eq!(header(&req, "Content-Type"), "application/json");
        // The relay's `AdminRegisterRequest` field spellings, pinned: the registration is
        // keyed by the authenticated device id, so the body carries only key + routing.
        assert_eq!(
            std::str::from_utf8(&req.body).unwrap(),
            r#"{"notificationPublicKey":"did:key:zNotify","apnsToken":"abcdef0123456789","apnsTopic":"dev.malpercio.admincompanion"}"#
        );

        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/admin/notifications/register",
            1_700_000_000,
            "nonce-notify",
            &req.body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this registration");
    }

    #[test]
    fn signed_sender_keys_request_verifies() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_sender_keys_request(&pairing, 1_700_000_000, "nonce-keys")
            .expect("build signed fetch");
        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/notifications/sender-keys"
        );

        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/notifications/sender-keys",
            1_700_000_000,
            "nonce-keys",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this fetch");
    }

    // The takedown write: the exact serialized body is pinned (the relay's `AdminSubject`
    // is deny_unknown_fields, so any extra or renamed field is a 400), its hash is what
    // the signature commits to, and the relay's own verifier accepts the envelope. A
    // restore, or a blob subject, changes the body hash, so no signature can be replayed
    // as another write.
    #[test]
    fn signed_update_subject_status_request_pins_body_and_verifies() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_update_subject_status_request(
            &pairing,
            "did:plc:abc123",
            None,
            true,
            1_700_000_000,
            "nonce-td",
        )
        .expect("build signed takedown");

        assert_eq!(
            req.url,
            "https://relay.example/xrpc/com.atproto.admin.updateSubjectStatus"
        );
        // `require_admin_json` refuses the request with 415 without this header.
        assert_eq!(header(&req, "Content-Type"), "application/json");
        assert_eq!(
            std::str::from_utf8(&req.body).unwrap(),
            r#"{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"did:plc:abc123"},"takedown":{"applied":true}}"#
        );

        let sign_string = signing::request_sign_string(
            "POST",
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            1_700_000_000,
            "nonce-td",
            &req.body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this takedown request");

        // The restore body flips only `applied` — pinned so the two writes are distinct.
        let restore = build_update_subject_status_request(
            &pairing,
            "did:plc:abc123",
            None,
            false,
            1_700_000_000,
            "nonce-td",
        )
        .expect("build signed restore");
        assert_eq!(
            std::str::from_utf8(&restore.body).unwrap(),
            r#"{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"did:plc:abc123"},"takedown":{"applied":false}}"#
        );
        assert_ne!(
            header(&req, signing::ADMIN_SIGNATURE_HEADER),
            header(&restore, signing::ADMIN_SIGNATURE_HEADER),
            "a takedown signature must not be valid for a restore"
        );

        let blob = build_update_subject_status_request(
            &pairing,
            "did:plc:abc123",
            Some("bafkreiabc"),
            true,
            1_700_000_000,
            &fresh_nonce(),
        )
        .expect("build signed blob takedown");
        assert_eq!(
            std::str::from_utf8(&blob.body).unwrap(),
            r#"{"subject":{"$type":"com.atproto.admin.defs#repoBlobRef","did":"did:plc:abc123","cid":"bafkreiabc"},"takedown":{"applied":true}}"#
        );
    }

    // The inventory lookup: like the moderation GET, the signature covers the bare path
    // and the pagination query is appended to the URL only.
    #[test]
    fn signed_list_claim_codes_request_signs_path_without_query() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_list_claim_codes_request(&pairing, Some("42"), 1_700_000_000, "nonce-inv")
            .expect("build signed inventory lookup");

        assert_eq!(
            req.url,
            "https://relay.example/v1/accounts/claim-codes?cursor=42"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");

        // The relay reconstructs the envelope from uri.path() — no query — and verifies.
        let path = "/v1/accounts/claim-codes";
        let sign_string =
            signing::request_sign_string("GET", path, 1_700_000_000, "nonce-inv", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this inventory lookup");

        // A first page omits the cursor from the URL entirely.
        let first_page = build_list_claim_codes_request(&pairing, None, 1_700_000_000, "nonce-inv")
            .expect("build first-page lookup");
        assert_eq!(
            first_page.url,
            "https://relay.example/v1/accounts/claim-codes"
        );
    }

    // The audit-log page lookup: the signature covers the bare path and the
    // paging/filter params are appended to the URL only, so every page and filter
    // combination reuses the same envelope shape.
    #[test]
    fn signed_list_audit_request_signs_path_without_query() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-audit", "https://relay.example");

        let query = ListAuditQuery {
            limit: Some(25),
            cursor: Some("42".to_string()),
            action: Some("device_revoked".to_string()),
            actor: Some("device:dev-1".to_string()),
            subject: None,
        };
        let req = build_list_audit_request(&pairing, &query, 1_700_000_000, "nonce-audit")
            .expect("build signed audit lookup");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/audit?limit=25&cursor=42&action=device_revoked&actor=device%3Adev-1"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");

        // The relay reconstructs the envelope from uri.path() — no query — and verifies.
        let path = "/v1/admin/audit";
        let sign_string =
            signing::request_sign_string("GET", path, 1_700_000_000, "nonce-audit", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this audit lookup");

        // An unfiltered first page carries no query at all.
        let first_page = build_list_audit_request(
            &pairing,
            &ListAuditQuery::default(),
            1_700_000_000,
            "nonce-audit",
        )
        .expect("build first-page lookup");
        assert_eq!(first_page.url, "https://relay.example/v1/admin/audit");
    }

    // The audit page mirrors the relay's response shape (`AuditListResponse` /
    // `AuditEventView` in crates/pds/src/routes/admin_audit.rs; the `pds` crate is
    // binary-only, so the contract is shared by value, not import). Absent optional
    // fields (`subject`, `detail`, `cursor`) are omitted from the relay's JSON, not null.
    #[test]
    fn audit_page_deserializes_the_relay_shape() {
        let json = r#"{
            "events": [
                {
                    "id": "evt-1",
                    "actor": "device:dev-1",
                    "action": "credentials_revoked",
                    "subject": "did:plc:abc",
                    "outcome": "ok",
                    "detail": {"sessionsRevoked": 2},
                    "createdAt": "2026-07-17 12:00:00"
                },
                {
                    "id": "evt-2",
                    "actor": "master-token",
                    "action": "request_crawl",
                    "outcome": "ok",
                    "createdAt": "2026-07-17 11:00:00"
                }
            ],
            "cursor": "17"
        }"#;
        let page: AuditPage = serde_json::from_str(json).expect("deserialize");
        assert_eq!(page.cursor.as_deref(), Some("17"));
        assert_eq!(page.events.len(), 2);
        assert_eq!(page.events[0].actor, "device:dev-1");
        assert_eq!(page.events[0].subject.as_deref(), Some("did:plc:abc"));
        assert_eq!(
            page.events[0].detail.as_ref().unwrap()["sessionsRevoked"],
            2
        );
        assert_eq!(page.events[1].subject, None);
        assert_eq!(page.events[1].detail, None);

        // A final page omits the cursor.
        let last: AuditPage =
            serde_json::from_str(r#"{"events": []}"#).expect("deserialize final page");
        assert_eq!(last.cursor, None);
    }

    // The revoke write: the exact serialized body is pinned, its hash is what the
    // signature commits to, and the relay's own verifier accepts the envelope. The body
    // binds the target code — a signature minted to revoke one code is not valid for
    // another.
    #[test]
    fn signed_revoke_claim_code_request_pins_body_and_verifies() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let body = serde_json::to_vec(&RevokeClaimCodeRequestBody {
            code: "ABC123".to_string(),
        })
        .unwrap();
        let req = build_signed_request(
            &pairing,
            "POST",
            "/v1/accounts/claim-codes/revoke",
            &body,
            1_700_000_000,
            "nonce-rvk",
        )
        .expect("build signed revoke");

        assert_eq!(
            req.url,
            "https://relay.example/v1/accounts/claim-codes/revoke"
        );
        // `require_admin_json` refuses the request with 415 without this header.
        assert_eq!(header(&req, "Content-Type"), "application/json");
        assert_eq!(
            std::str::from_utf8(&req.body).unwrap(),
            r#"{"code":"ABC123"}"#
        );

        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/accounts/claim-codes/revoke",
            1_700_000_000,
            "nonce-rvk",
            &req.body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this revoke request");

        // A different code changes the body hash, so the signature must differ.
        let other_body = serde_json::to_vec(&RevokeClaimCodeRequestBody {
            code: "XYZ789".to_string(),
        })
        .unwrap();
        let other = build_signed_request(
            &pairing,
            "POST",
            "/v1/accounts/claim-codes/revoke",
            &other_body,
            1_700_000_000,
            "nonce-rvk",
        )
        .expect("build signed revoke for another code");
        assert_ne!(
            header(&req, signing::ADMIN_SIGNATURE_HEADER),
            header(&other, signing::ADMIN_SIGNATURE_HEADER),
            "a revoke signature must be bound to its code"
        );
    }

    // Pins the relay's inventory wire shapes by value (`ClaimCodeView` /
    // `ListClaimCodesResponse` / `RevokeClaimCodeResponse` in
    // crates/pds/src/routes/claim_codes.rs; the `pds` crate is binary-only, so the
    // contract is shared by value, not import). Absent optional fields (`redeemedAt`,
    // `revokedAt`, `cursor`) are omitted from the relay's JSON, not null.
    #[test]
    fn claim_code_inventory_deserializes_the_relay_shape() {
        let json = r#"{
            "codes": [
                {
                    "code": "KILLED",
                    "status": "revoked",
                    "createdAt": "2026-07-10 12:00:00",
                    "expiresAt": "2026-07-11 12:00:00",
                    "revokedAt": "2026-07-10 13:00:00"
                },
                {
                    "code": "WAITIN",
                    "status": "pending",
                    "createdAt": "2026-07-10 11:00:00",
                    "expiresAt": "2026-07-11 11:00:00"
                }
            ],
            "cursor": "17"
        }"#;
        let page: ClaimCodeInventory = serde_json::from_str(json).expect("deserialize");
        assert_eq!(page.cursor.as_deref(), Some("17"));
        assert_eq!(page.codes.len(), 2);
        assert_eq!(page.codes[0].code, "KILLED");
        assert_eq!(page.codes[0].status, "revoked");
        assert_eq!(
            page.codes[0].revoked_at.as_deref(),
            Some("2026-07-10 13:00:00")
        );
        assert_eq!(page.codes[0].redeemed_at, None);
        assert_eq!(page.codes[1].status, "pending");

        // A final page omits the cursor.
        let last: ClaimCodeInventory =
            serde_json::from_str(r#"{"codes": []}"#).expect("deserialize final page");
        assert_eq!(last.cursor, None);

        let revoked: RevokedClaimCode =
            serde_json::from_str(r#"{"code":"ABC123","status":"revoked"}"#).expect("deserialize");
        assert_eq!(revoked.code, "ABC123");
        assert_eq!(revoked.status, "revoked");
    }

    // The in-flight transfer listing: like the inventory GET, the signature covers the
    // bare path and the pagination query is appended to the URL only.
    #[test]
    fn signed_list_transfers_request_signs_path_without_query() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_list_transfers_request(&pairing, Some("42"), 1_700_000_000, "nonce-tfl")
            .expect("build signed transfer listing");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/transfers?cursor=42"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");

        // The relay reconstructs the envelope from uri.path() — no query — and verifies.
        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/transfers",
            1_700_000_000,
            "nonce-tfl",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this transfer listing");

        // A first page omits the cursor from the URL entirely.
        let first_page = build_list_transfers_request(&pairing, None, 1_700_000_000, "nonce-tfl")
            .expect("build first-page listing");
        assert_eq!(first_page.url, "https://relay.example/v1/admin/transfers");
    }

    // The cancel write: the transfer id rides in the signed path, so the relay's own
    // verifier accepts the envelope and a signature minted to cancel one transfer is
    // not valid for another.
    #[test]
    fn signed_cancel_transfer_request_binds_the_transfer_id() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_cancel_transfer_request(&pairing, "transfer-1", 1_700_000_000, "nonce-tfc")
            .expect("build signed cancel");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/transfers/transfer-1/cancel"
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, b"");

        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/admin/transfers/transfer-1/cancel",
            1_700_000_000,
            "nonce-tfc",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this cancel request");

        // A different target changes the signed path, so the signature must differ.
        let other =
            build_cancel_transfer_request(&pairing, "transfer-2", 1_700_000_000, "nonce-tfc")
                .expect("build signed cancel for another transfer");
        assert_ne!(
            header(&req, signing::ADMIN_SIGNATURE_HEADER),
            header(&other, signing::ADMIN_SIGNATURE_HEADER),
            "a cancel signature must be bound to its transfer id"
        );
    }

    // Pins the relay's hosted-space wire shapes by value (`ListSpacesResponse` /
    // `HostedSpaceEntry` / `SpaceTakedownResponse` in crates/custos-spaces/src/routes/admin_spaces.rs;
    // the `pds` crate is binary-only, so the contract is shared by value, not import).
    // `deletedAt`, `takendownAt`, and `cursor` are *omitted* by the relay when absent, not
    // null — and `takendownAt`'s absence is what the screen reads as "being served".
    #[test]
    fn hosted_space_list_deserializes_the_relay_shape() {
        let json = r#"{
            "spaces": [
                {
                    "uri": "at://did:plc:abc123/space/org.example.bucket/main",
                    "authorityDid": "did:plc:abc123",
                    "localAuthority": true,
                    "policyType": "com.atproto.memberspace.policy",
                    "createdAt": "2026-07-10 12:00:00",
                    "takendownAt": "2026-07-14 22:10:00",
                    "repoCount": 3,
                    "recordCount": 128
                },
                {
                    "uri": "at://did:plc:def456/space/com.example.forum/general",
                    "authorityDid": "did:plc:def456",
                    "localAuthority": false,
                    "createdAt": "2026-07-12 16:40:00",
                    "repoCount": 1,
                    "recordCount": 42
                }
            ],
            "cursor": "at://did:plc:def456/space/com.example.forum/general"
        }"#;
        let page: HostedSpaceList = serde_json::from_str(json).expect("deserialize");
        assert_eq!(page.spaces.len(), 2);
        assert!(page.spaces[0].local_authority);
        assert_eq!(
            page.spaces[0].policy_type.as_deref(),
            Some("com.atproto.memberspace.policy")
        );
        assert_eq!(
            page.spaces[0].takendown_at.as_deref(),
            Some("2026-07-14 22:10:00")
        );
        assert_eq!(page.spaces[0].record_count, 128);
        // The foreign-authority row: no owner tombstone, not taken down, and the flag that
        // tells the screen takedown is the operator's only lever here.
        assert!(!page.spaces[1].local_authority);
        assert_eq!(page.spaces[1].policy_type, None);
        assert_eq!(page.spaces[1].deleted_at, None);
        assert_eq!(page.spaces[1].takendown_at, None);

        // A final page omits the cursor.
        let last: HostedSpaceList =
            serde_json::from_str(r#"{"spaces": []}"#).expect("deserialize final page");
        assert_eq!(last.cursor, None);

        // The takedown response restates the row; a cleared takedown omits the timestamp.
        let applied: SpaceTakedown = serde_json::from_str(
            r#"{"uri": "at://did:plc:abc123/space/org.example.bucket/main",
                 "applied": true, "takendownAt": "2026-07-15 12:00:00"}"#,
        )
        .expect("deserialize takedown");
        assert!(applied.applied);
        assert_eq!(applied.takendown_at.as_deref(), Some("2026-07-15 12:00:00"));
        let cleared: SpaceTakedown = serde_json::from_str(
            r#"{"uri": "at://did:plc:abc123/space/org.example.bucket/main", "applied": false}"#,
        )
        .expect("deserialize restore");
        assert!(!cleared.applied);
        assert_eq!(cleared.takendown_at, None);

        // What crosses IPC must omit an absent field too: the screen reads "taken down" as
        // `takendownAt !== undefined`, and a `null` would mark every served space refused.
        let served = serde_json::to_string(&page.spaces[1]).expect("serialize");
        assert!(
            !served.contains("null"),
            "absent fields leaked as null: {served}"
        );
        let cleared = serde_json::to_string(&cleared).expect("serialize");
        assert!(
            !cleared.contains("null"),
            "absent fields leaked as null: {cleared}"
        );
        let last = serde_json::to_string(&last).expect("serialize");
        assert!(
            !last.contains("null"),
            "absent cursor leaked as null: {last}"
        );
    }

    // Pins the relay's in-flight transfer wire shapes by value (`TransferView` /
    // `ListTransfersResponse` / `CancelTransferResponse` in
    // crates/pds/src/routes/admin_transfers.rs; the `pds` crate is binary-only, so the
    // contract is shared by value, not import). Absent optional fields (`handle`,
    // `acceptedAt`, `acceptedDevicePlatform`, `cursor`) are omitted from the relay's
    // JSON, not null — and the transfer `code` never appears at all.
    #[test]
    fn transfer_list_deserializes_the_relay_shape() {
        let json = r#"{
            "transfers": [
                {
                    "id": "t-1",
                    "did": "did:plc:abc123",
                    "handle": "swap.example.com",
                    "status": "accepted",
                    "createdAt": "2026-07-10 12:00:00",
                    "expiresAt": "2026-07-10 12:15:00",
                    "acceptedAt": "2026-07-10 12:05:00",
                    "acceptedDevicePlatform": "ios"
                },
                {
                    "id": "t-2",
                    "did": "did:plc:def456",
                    "status": "pending",
                    "createdAt": "2026-07-10 11:00:00",
                    "expiresAt": "2026-07-10 11:15:00"
                }
            ],
            "cursor": "2026-07-10 11:00:00|t-2"
        }"#;
        let page: TransferList = serde_json::from_str(json).expect("deserialize");
        assert_eq!(page.cursor.as_deref(), Some("2026-07-10 11:00:00|t-2"));
        assert_eq!(page.transfers.len(), 2);
        assert_eq!(page.transfers[0].id, "t-1");
        assert_eq!(page.transfers[0].status, "accepted");
        assert_eq!(
            page.transfers[0].handle.as_deref(),
            Some("swap.example.com")
        );
        assert_eq!(
            page.transfers[0].accepted_device_platform.as_deref(),
            Some("ios")
        );
        assert_eq!(page.transfers[1].handle, None);
        assert_eq!(page.transfers[1].accepted_at, None);

        // A final page omits the cursor.
        let last: TransferList =
            serde_json::from_str(r#"{"transfers": []}"#).expect("deserialize final page");
        assert_eq!(last.cursor, None);

        let cancelled: CancelledTransfer = serde_json::from_str(
            r#"{"id":"t-1","status":"cancelled","revokedDeviceCredential":true}"#,
        )
        .expect("deserialize");
        assert_eq!(cancelled.id, "t-1");
        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.revoked_device_credential);
    }

    // Pins the relay's subject-status wire shape by value (`AdminSubject`/`StatusAttrView`
    // in crates/pds/src/routes/admin_subject_defs.rs) and its IPC re-serialization —
    // the `$type` key survives the round trip.
    #[test]
    fn subject_status_deserializes_the_relay_shape() {
        let json = r#"{
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:abc123" },
            "takedown": { "applied": true }
        }"#;
        let status: SubjectStatus = serde_json::from_str(json).expect("deserialize");
        assert_eq!(
            status,
            SubjectStatus {
                subject: SubjectRef {
                    type_: "com.atproto.admin.defs#repoRef".to_string(),
                    did: "did:plc:abc123".to_string(),
                    cid: None,
                },
                takedown: SubjectTakedown { applied: true },
            }
        );

        let value = serde_json::to_value(&status).expect("serialize");
        assert_eq!(value["subject"]["$type"], "com.atproto.admin.defs#repoRef");
        assert_eq!(value["subject"]["did"], "did:plc:abc123");
        assert_eq!(value["takedown"]["applied"], true);
        assert!(value["subject"].get("cid").is_none());

        // An account answer never passes for a blob's, which is what a relay that ignores
        // the `blob` parameter would send.
        assert!(status.clone().answering_for(None).is_ok());
        assert!(matches!(
            status.answering_for(Some("bafkreiabc")),
            Err(RelayClientError::BadResponse { .. })
        ));

        let blob: SubjectStatus = serde_json::from_str(
            r#"{
                "subject": {
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": "did:plc:abc123",
                    "cid": "bafkreiabc"
                },
                "takedown": { "applied": false }
            }"#,
        )
        .expect("deserialize blob status");
        assert_eq!(blob.subject.cid.as_deref(), Some("bafkreiabc"));
        assert!(blob.answering_for(Some("bafkreiabc")).is_ok());
    }

    // Pins the relay's `AdminDeviceView` wire shape by value (the `pds` crate is
    // binary-only, so the contract can't be shared by import). If the relay renames or
    // retypes a field, this literal — and the screen consuming it — must change together.
    #[test]
    fn admin_device_deserializes_the_relay_camel_case_shape() {
        let json = r#"{
            "id": "dev-1",
            "label": "Operator iPhone",
            "publicKey": "did:key:zDnaexample",
            "platform": "ios",
            "scopes": "full",
            "status": "revoked",
            "createdAt": "2026-07-01 12:00:00",
            "lastSeenAt": null,
            "revokedAt": "2026-07-02 08:30:00"
        }"#;
        let device: AdminDevice = serde_json::from_str(json).expect("deserialize");
        assert_eq!(
            device,
            AdminDevice {
                id: "dev-1".to_string(),
                label: "Operator iPhone".to_string(),
                public_key: "did:key:zDnaexample".to_string(),
                platform: "ios".to_string(),
                scopes: "full".to_string(),
                status: "revoked".to_string(),
                created_at: "2026-07-01 12:00:00".to_string(),
                last_seen_at: None,
                revoked_at: Some("2026-07-02 08:30:00".to_string()),
            }
        );

        // And it re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&device).expect("serialize");
        assert_eq!(value.get("publicKey").unwrap(), "did:key:zDnaexample");
        assert_eq!(value.get("lastSeenAt").unwrap(), &serde_json::Value::Null);
        assert_eq!(value.get("revokedAt").unwrap(), "2026-07-02 08:30:00");
    }

    // The account-metrics lookup: the DID rides in the PATH (unlike getSubjectStatus's
    // query), so it is inside the signed envelope — proven by verifying with the relay's
    // own verifier, then showing the same signature fails for another account's path.
    #[test]
    fn signed_account_metrics_request_binds_did_in_path() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_account_metrics_request(
            &pairing,
            "did:plc:abc123",
            "usage",
            1_700_000_000,
            "nonce-usage",
        )
        .expect("build signed usage lookup");

        assert_eq!(
            req.url,
            "https://relay.example/v1/accounts/did:plc:abc123/usage"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-xyz");

        let path = "/v1/accounts/did:plc:abc123/usage";
        let sign_string =
            signing::request_sign_string("GET", path, 1_700_000_000, "nonce-usage", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this usage lookup");

        // DID-binding: the same signature must NOT verify for another account's path.
        let other_path = "/v1/accounts/did:plc:other/usage";
        let other_sign_string =
            signing::request_sign_string("GET", other_path, 1_700_000_000, "nonce-usage", b"");
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                other_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "an account-metrics signature must be bound to its account's path"
        );

        // The storage variant only changes the trailing path segment.
        let storage = build_account_metrics_request(
            &pairing,
            "did:plc:abc123",
            "storage",
            1_700_000_000,
            "nonce-storage",
        )
        .expect("build signed storage lookup");
        assert_eq!(
            storage.url,
            "https://relay.example/v1/accounts/did:plc:abc123/storage"
        );
    }

    #[test]
    fn signed_revoke_credentials_request_binds_did_in_path() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req = build_revoke_credentials_request(
            &pairing,
            "did:plc:abc123",
            1_700_000_000,
            "nonce-sweep",
        )
        .expect("build signed credential sweep");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/accounts/did:plc:abc123/revoke-credentials"
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, b"");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-xyz");

        let path = "/v1/admin/accounts/did:plc:abc123/revoke-credentials";
        let sign_string =
            signing::request_sign_string("POST", path, 1_700_000_000, "nonce-sweep", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this credential sweep");

        // DID-binding: the same signature must NOT verify for another account's path.
        let other_path = "/v1/admin/accounts/did:plc:other/revoke-credentials";
        let other_sign_string =
            signing::request_sign_string("POST", other_path, 1_700_000_000, "nonce-sweep", b"");
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                other_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "a credential-sweep signature must be bound to its account's path"
        );
    }

    #[test]
    fn signed_resync_repo_request_binds_did_in_path() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let req =
            build_resync_repo_request(&pairing, "did:plc:abc123", 1_700_000_000, "nonce-resync")
                .expect("build signed resync");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/accounts/did:plc:abc123/resync"
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, b"");

        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/admin/accounts/did:plc:abc123/resync",
            1_700_000_000,
            "nonce-resync",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept this resync");

        let other_sign_string = signing::request_sign_string(
            "POST",
            "/v1/admin/accounts/did:plc:other/resync",
            1_700_000_000,
            "nonce-resync",
            b"",
        );
        assert!(
            verify_p256_signature(
                &DidKeyUri(key.key_id),
                other_sign_string.as_bytes(),
                &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
            )
            .is_err(),
            "a resync signature must be bound to its account's path"
        );
    }

    // Pins the relay's resync wire shape by value (`ResyncRepoResponse` in
    // admin_resync_repo.rs).
    #[test]
    fn resynced_repo_deserializes_the_relay_shape() {
        let receipt: ResyncedRepo = serde_json::from_str(
            r#"{ "did": "did:plc:abc123", "rev": "3lzzzzzzzzz2a", "seq": 4821 }"#,
        )
        .expect("resync receipt deserializes");
        assert_eq!(
            receipt,
            ResyncedRepo {
                did: "did:plc:abc123".into(),
                rev: "3lzzzzzzzzz2a".into(),
                seq: 4821,
            }
        );
    }

    #[test]
    fn signed_account_repair_requests_bind_path_and_exact_body() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let email = build_set_account_email_request(
            &pairing,
            "did:plc:abc123",
            "correct@example.com",
            1_700_000_000,
            "nonce-email",
        )
        .expect("build email repair");
        let email_path = "/v1/admin/accounts/did:plc:abc123/email";
        assert_eq!(email.url, format!("https://relay.example{email_path}"));
        assert_eq!(email.body, br#"{"email":"correct@example.com"}"#);
        let email_sign_string = signing::request_sign_string(
            "POST",
            email_path,
            1_700_000_000,
            "nonce-email",
            &email.body,
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id.clone()),
            email_sign_string.as_bytes(),
            &decode_sig(header(&email, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay must accept the exact email-repair body signature");

        let token = build_issue_reset_token_request(
            &pairing,
            "did:plc:abc123",
            1_700_000_000,
            "nonce-token",
        )
        .expect("build reset-token issuance");
        let token_path = "/v1/admin/accounts/did:plc:abc123/reset-token";
        assert_eq!(token.url, format!("https://relay.example{token_path}"));
        assert!(token.body.is_empty());
        let token_sign_string =
            signing::request_sign_string("POST", token_path, 1_700_000_000, "nonce-token", b"");
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            token_sign_string.as_bytes(),
            &decode_sig(header(&token, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay must accept the reset-token signature");
    }

    // Pins the relay's post-sweep wire shape by value (`RevokeCredentialsResponse` in
    // admin_revoke_credentials.rs — binary-only crate, so shared by value, not import)
    // and its IPC re-serialization.
    #[test]
    fn revoked_credentials_deserializes_the_relay_shape() {
        let report: RevokedCredentials = serde_json::from_str(
            r#"{
                "sessionsRevoked": 3,
                "appPasswordsRevoked": 1,
                "oauthTokensRevoked": 2,
                "oauthCodesRevoked": 0,
                "transferDeviceTokensRevoked": 1
            }"#,
        )
        .expect("sweep report deserializes");
        assert_eq!(
            report,
            RevokedCredentials {
                sessions_revoked: 3,
                app_passwords_revoked: 1,
                oauth_tokens_revoked: 2,
                oauth_codes_revoked: 0,
                transfer_device_tokens_revoked: 1,
            }
        );
        // Re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&report).expect("serialize");
        assert_eq!(value.get("sessionsRevoked").unwrap(), 3);
        assert_eq!(value.get("transferDeviceTokensRevoked").unwrap(), 1);
    }

    // Pins the relay's usage/storage wire shapes by value (`UsageResponse` in
    // account_usage.rs, `StorageResponse` in account_storage.rs — binary-only crate,
    // so shared by value, not import) and their IPC re-serialization.
    #[test]
    fn account_metrics_deserialize_the_relay_shapes() {
        let usage: AccountUsage = serde_json::from_str(
            r#"{
                "recordsCount": 3,
                "commitsCount": 4,
                "blobsCount": 1,
                "storageBytes": 2048,
                "lastActive": "2026-07-01 12:00:00"
            }"#,
        )
        .expect("usage deserializes");
        assert_eq!(
            usage,
            AccountUsage {
                records_count: 3,
                commits_count: 4,
                blobs_count: 1,
                storage_bytes: 2048,
                last_active: "2026-07-01 12:00:00".to_string(),
            }
        );
        // Re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&usage).expect("serialize");
        assert_eq!(value.get("storageBytes").unwrap(), 2048);
        assert_eq!(value.get("lastActive").unwrap(), "2026-07-01 12:00:00");

        let storage: AccountStorage = serde_json::from_str(
            r#"{
                "blobCount": 2,
                "totalBytes": 1000,
                "quotaBytes": 1073741824,
                "quotaUsedPct": 0.0000931,
                "largestBlob": { "cid": "bafblobbig", "size": 900 },
                "uploadedBlobCount": 5,
                "uploadedBlobBytes": 4096
            }"#,
        )
        .expect("storage deserializes");
        assert_eq!(storage.blob_count, 2);
        assert_eq!(storage.quota_bytes, 1_073_741_824);
        // The uploader reading is independent of the ownership reading — content-addressed
        // blobs are shared, so the two legitimately disagree in both directions.
        assert_eq!(storage.uploaded_blob_count, Some(5));
        assert_eq!(storage.uploaded_blob_bytes, Some(4096));
        assert_eq!(
            storage.largest_blob,
            Some(LargestBlob {
                cid: "bafblobbig".to_string(),
                size: 900,
            })
        );

        // `largestBlob` is null for a blobless account — must stay Option, not default.
        let empty: AccountStorage = serde_json::from_str(
            r#"{
                "blobCount": 0,
                "totalBytes": 0,
                "quotaBytes": 1073741824,
                "quotaUsedPct": 0.0,
                "largestBlob": null
            }"#,
        )
        .expect("blobless storage deserializes");
        assert_eq!(empty.largest_blob, None);
        let value = serde_json::to_value(&empty).expect("serialize");
        assert_eq!(value.get("largestBlob").unwrap(), &serde_json::Value::Null);
        // A relay predating the uploader metrics omits both fields. They must arrive as
        // `None` — "not reported" — and never as a `0` the screen would render as a real
        // reading of "this account uploaded nothing".
        assert_eq!(empty.uploaded_blob_count, None);
        assert_eq!(empty.uploaded_blob_bytes, None);
        assert_eq!(
            value.get("uploadedBlobCount").unwrap(),
            &serde_json::Value::Null
        );
    }

    // Pins the wrapper envelopes around `AdminDevice` — `{"devices":[…]}` for the list
    // and `{"device":{…}}` for the revoke response — so a relay-side wrapper-key rename
    // breaks here, not as a runtime `BadResponse`.
    #[test]
    fn device_response_envelopes_deserialize() {
        let device_json = r#"{
            "id": "dev-1",
            "label": "Operator iPhone",
            "publicKey": "did:key:zDnaexample",
            "platform": "ios",
            "scopes": "full",
            "status": "active",
            "createdAt": "2026-07-01 12:00:00",
            "lastSeenAt": "2026-07-02 08:30:00",
            "revokedAt": null
        }"#;

        let list: ListDevicesResponseBody =
            serde_json::from_str(&format!(r#"{{"devices":[{device_json}]}}"#))
                .expect("list envelope deserializes");
        assert_eq!(list.devices.len(), 1);
        assert_eq!(list.devices[0].id, "dev-1");

        let revoke: RevokeDeviceResponseBody =
            serde_json::from_str(&format!(r#"{{"device":{device_json}}}"#))
                .expect("revoke envelope deserializes");
        assert_eq!(revoke.device.id, "dev-1");
    }

    #[test]
    fn self_revoke_not_allowed_serializes_with_its_screaming_snake_code() {
        let value =
            serde_json::to_value(RelayClientError::SelfRevokeNotAllowed).expect("serialize");
        assert_eq!(
            value.get("code").unwrap().as_str().unwrap(),
            "SELF_REVOKE_NOT_ALLOWED"
        );
    }

    #[test]
    fn no_such_pairing_serializes_with_its_screaming_snake_code() {
        // serde_json::to_value(RelayClientError::NoSuchPairing)["code"]
        //   == "NO_SUCH_PAIRING" — the IPC contract classifyRelayError keys on.
        let error = RelayClientError::NoSuchPairing;
        let value = serde_json::to_value(&error).expect("serialize");
        assert_eq!(
            value.get("code").unwrap().as_str().unwrap(),
            "NO_SUCH_PAIRING"
        );
    }

    #[test]
    fn join_url_tolerates_trailing_slash_and_rejects_garbage() {
        assert_eq!(
            join_url("https://relay.example/", "/v1/admin/devices").unwrap(),
            "https://relay.example/v1/admin/devices"
        );
        assert_eq!(
            join_url("https://relay.example", "/v1/admin/devices").unwrap(),
            "https://relay.example/v1/admin/devices"
        );
        assert!(matches!(
            join_url("not a url", "/x"),
            Err(RelayClientError::InvalidRelayUrl)
        ));
    }

    #[test]
    fn extract_error_message_reads_relay_envelope() {
        assert_eq!(
            extract_error_message(
                r#"{"error":{"code":"Unauthorized","message":"invalid admin request signature"}}"#
            ),
            "invalid admin request signature"
        );
        // Falls back to the raw body when it is not the expected envelope.
        assert_eq!(extract_error_message("plain text"), "plain text");
    }

    // The account listing signs the BARE path — the relay's guard verifies `uri.path()`
    // only — so paging/filter params ride in the URL after signing, and every page of
    // every filter reuses a signature the relay's own verifier accepts.
    #[test]
    fn list_accounts_request_signs_bare_path_and_appends_query_after() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-xyz", "https://relay.example");

        let query = ListAccountsQuery {
            limit: Some(25),
            cursor: Some("did:plc:lastpage".to_string()),
            status: Some("takendown".to_string()),
            q: Some("alice".to_string()),
        };
        let req = build_list_accounts_request(&pairing, &query, 1_700_000_000, "nonce-accounts")
            .expect("build list-accounts request");

        assert_eq!(
            req.url,
            "https://relay.example/v1/admin/accounts?limit=25&cursor=did%3Aplc%3Alastpage&status=takendown&q=alice"
        );
        assert_eq!(req.method, "GET");
        assert_eq!(req.body, b"");

        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/accounts",
            1_700_000_000,
            "nonce-accounts",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept the bare-path signature");

        // No params → no query string at all.
        let bare = build_list_accounts_request(
            &pairing,
            &ListAccountsQuery::default(),
            1_700_000_000,
            "n",
        )
        .expect("build bare request");
        assert_eq!(bare.url, "https://relay.example/v1/admin/accounts");
    }

    // Pins the relay's `ListAccountsResponse` wire shape by value (the `pds` crate is
    // binary-only, so the contract can't be shared by import). If the relay renames or
    // retypes a field, this literal — and the Accounts screen — must change together.
    #[test]
    fn account_list_deserializes_the_relay_shape() {
        let json = r#"{
            "accounts": [{
                "did": "did:plc:abc123",
                "handle": "alice.example.com",
                "createdAt": "2026-07-01 12:00:00",
                "status": "active",
                "totalBytes": 42000,
                "quotaUsedPct": 4.2,
                "didWebHosting": true,
                "flags": [{
                    "val": "spam",
                    "labelerDid": "did:plc:labeler",
                    "cts": "2026-07-01T00:00:00Z"
                }]
            }, {
                "did": "did:plc:def456",
                "handle": null,
                "createdAt": "2026-07-02 08:30:00",
                "status": "takendown",
                "totalBytes": 0,
                "quotaUsedPct": 0.0,
                "didWebHosting": false,
                "flags": []
            }],
            "quotaBytes": 1000000,
            "flaggedTotal": 1,
            "cursor": "1:did:plc:def456"
        }"#;
        let list: AccountList = serde_json::from_str(json).expect("deserialize");
        assert_eq!(list.quota_bytes, 1_000_000);
        assert_eq!(list.flagged_total, 1);
        assert_eq!(list.cursor.as_deref(), Some("1:did:plc:def456"));
        assert_eq!(
            list.accounts[0],
            AccountListEntry {
                did: "did:plc:abc123".to_string(),
                handle: Some("alice.example.com".to_string()),
                created_at: "2026-07-01 12:00:00".to_string(),
                status: "active".to_string(),
                total_bytes: 42_000,
                quota_used_pct: 4.2,
                did_web_hosting: Some(true),
                flags: vec![AccountFlag {
                    val: "spam".to_string(),
                    labeler_did: "did:plc:labeler".to_string(),
                    cts: "2026-07-01T00:00:00Z".to_string(),
                }],
            }
        );
        assert_eq!(list.accounts[1].handle, None);
        assert_eq!(list.accounts[1].status, "takendown");
        assert!(list.accounts[1].flags.is_empty());

        // The relay omits `cursor` entirely on the last page — that must read as None.
        // A pre-labeler-watching relay also omits `flaggedTotal` and per-row `flags`;
        // both must default rather than fail the whole page.
        let last_page: AccountList = serde_json::from_str(
            r#"{"accounts":[{
                "did": "did:plc:old",
                "handle": null,
                "createdAt": "2026-07-02 08:30:00",
                "status": "active",
                "totalBytes": 0,
                "quotaUsedPct": 0.0
            }],"quotaBytes":1000000}"#,
        )
        .expect("deserialize last page");
        assert_eq!(last_page.cursor, None);
        assert_eq!(last_page.flagged_total, 0);
        assert!(last_page.accounts[0].flags.is_empty());
        // That same older relay omits `didWebHosting`. `None` must not collapse into
        // `Some(false)`: the flag exists to tell "not hosted" apart from "broken", and a
        // fabricated `false` would answer that question wrongly with full confidence.
        assert_eq!(last_page.accounts[0].did_web_hosting, None);

        // And it re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&list).expect("serialize");
        assert_eq!(value["accounts"][0]["createdAt"], "2026-07-01 12:00:00");
        assert_eq!(value["accounts"][0]["quotaUsedPct"], 4.2);
        assert_eq!(
            value["accounts"][0]["flags"][0]["labelerDid"],
            "did:plc:labeler"
        );
        assert_eq!(value["quotaBytes"], 1_000_000);
        assert_eq!(value["flaggedTotal"], 1);
    }

    // Pins the relay's `HealthResponse` wire shape by value (the `pds` crate is
    // binary-only, so the contract can't be shared by import). If the relay renames or
    // retypes a field, this literal — and the Status screen — must change together.
    #[test]
    fn server_health_deserializes_the_relay_shape() {
        let json = r#"{
            "version": "0.4.1",
            "uptimeSeconds": 86400,
            "accounts": {"total": 5, "active": 3, "deactivated": 1, "suspended": 1, "takendown": 0, "flagged": 2},
            "storage": {"blobCount": 12, "blobBytes": 345678, "blockCount": 900, "blobUnownedCount": 2, "blobUnownedBytes": 4096},
            "firehose": {"currentSeq": 42, "subscribers": 2, "retainedEvents": 40, "backfillWindowSeconds": 3600},
            "sweeps": {
                "blobGc": {"completedAt": 1750000000, "swept": 7, "errors": 2},
                "firehoseGc": null,
                "accountReaper": null,
                "agentClaimSweep": {"completedAt": 1750000100, "swept": 0, "errors": 0}
            }
        }"#;
        let health: ServerHealth = serde_json::from_str(json).expect("deserialize");
        assert_eq!(health.version, "0.4.1");
        assert_eq!(health.uptime_seconds, 86_400);
        assert_eq!(health.accounts.total, 5);
        assert_eq!(health.accounts.takendown, 0);
        assert_eq!(health.accounts.flagged, 2);

        // A pre-labeler-watching relay omits `flagged`; it must default, not fail.
        let old_accounts: HealthAccounts = serde_json::from_str(
            r#"{"total": 1, "active": 1, "deactivated": 0, "suspended": 0, "takendown": 0}"#,
        )
        .expect("deserialize pre-flag accounts");
        assert_eq!(old_accounts.flagged, 0);
        assert_eq!(health.storage.blob_bytes, 345_678);
        assert_eq!(health.storage.blob_unowned_count, Some(2));
        assert_eq!(health.storage.blob_unowned_bytes, Some(4_096));

        // A relay predating the unowned-blob pair omits both. `None` is the only honest
        // reading: `Some(0)` is this readout's all-clear, and an old relay has not
        // cleared anything — it simply cannot see the condition.
        let old_storage: HealthStorage =
            serde_json::from_str(r#"{"blobCount": 1, "blobBytes": 2, "blockCount": 3}"#)
                .expect("deserialize pre-unowned-pair storage");
        assert_eq!(old_storage.blob_unowned_count, None);
        assert_eq!(old_storage.blob_unowned_bytes, None);

        assert_eq!(health.firehose.current_seq, 42);
        assert_eq!(health.firehose.backfill_window_seconds, Some(3_600));
        assert_eq!(
            health.sweeps.blob_gc,
            Some(HealthSweepRun {
                completed_at: 1_750_000_000,
                swept: 7,
                errors: 2,
            })
        );
        assert_eq!(health.sweeps.firehose_gc, None);
        assert_eq!(health.sweeps.agent_claim_sweep.unwrap().swept, 0);

        // One admin device pairs with several relays at once and they upgrade independently,
        // so a relay predating the sweep-error channel omits `errors`. It must default to
        // "no failures reported" rather than failing the parse and blanking the whole
        // Status screen for every relay in the pairing set.
        let old_run: HealthSweepRun =
            serde_json::from_str(r#"{"completedAt": 1750000000, "swept": 7}"#)
                .expect("deserialize pre-error-channel sweep run");
        assert_eq!(old_run.errors, 0);

        // An empty firehose log reports `null` — that must read as None.
        let empty_window: HealthFirehose = serde_json::from_str(
            r#"{"currentSeq": 0, "subscribers": 0, "retainedEvents": 0, "backfillWindowSeconds": null}"#,
        )
        .expect("deserialize empty window");
        assert_eq!(empty_window.backfill_window_seconds, None);

        // And it re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&health).expect("serialize");
        assert_eq!(value["uptimeSeconds"], 86_400);
        assert_eq!(value["firehose"]["backfillWindowSeconds"], 3_600);
        assert_eq!(value["sweeps"]["blobGc"]["completedAt"], 1_750_000_000i64);
        assert_eq!(value["sweeps"]["blobGc"]["errors"], 2);
        assert_eq!(value["sweeps"]["firehoseGc"], serde_json::Value::Null);
    }

    // The health readout signs the bare fixed path — prove the relay's own verifier
    // accepts a built request, without a live relay.
    #[test]
    fn server_health_request_is_verifiable() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-health", "https://relay.example");

        let req = build_server_health_request(&pairing, 1_700_000_000, "health-nonce")
            .expect("build request");
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://relay.example/v1/admin/health");
        assert_eq!(header(&req, signing::ADMIN_DEVICE_HEADER), "device-health");

        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/health",
            1_700_000_000,
            "health-nonce",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept the health readout");
    }

    #[test]
    fn relay_status_deserializes_the_relay_shape() {
        let json = r#"{
            "relayHost": "bsky.network",
            "reachable": true,
            "relayStatus": "active",
            "relaySeq": 1000,
            "accountCount": 3,
            "pdsHeadSeq": 1204,
            "gap": 204,
            "relayCursorAt": "2026-07-17T00:00:00.000Z",
            "detail": null,
            "checkedAt": "2026-07-17T00:00:10.000Z"
        }"#;
        let status: RelayStatus = serde_json::from_str(json).expect("deserialize");
        assert_eq!(status.relay_host.as_deref(), Some("bsky.network"));
        assert!(status.reachable);
        assert_eq!(status.relay_status.as_deref(), Some("active"));
        assert_eq!(status.relay_seq, Some(1000));
        assert_eq!(status.gap, Some(204));
        assert_eq!(status.pds_head_seq, 1204);
        assert_eq!(status.detail, None);

        // The "no relay configured" / unreachable shape: nullable fields read as None.
        let none_shape: RelayStatus = serde_json::from_str(
            r#"{"relayHost":null,"reachable":false,"relayStatus":null,"relaySeq":null,
                "accountCount":null,"pdsHeadSeq":0,"gap":null,"relayCursorAt":null,
                "detail":"no relay configured","checkedAt":"2026-07-17T00:00:00.000Z"}"#,
        )
        .expect("deserialize the no-relay shape");
        assert_eq!(none_shape.relay_host, None);
        assert_eq!(none_shape.gap, None);
        assert_eq!(none_shape.detail.as_deref(), Some("no relay configured"));

        // Re-serializes camelCase for IPC — the frontend sees the relay's names.
        let value = serde_json::to_value(&status).expect("serialize");
        assert_eq!(value["relayHost"], "bsky.network");
        assert_eq!(value["pdsHeadSeq"], 1204);
        assert_eq!(value["relayCursorAt"], "2026-07-17T00:00:00.000Z");
    }

    #[test]
    fn request_crawl_result_deserializes_the_relay_shape() {
        let json = r#"{
            "requested": 2,
            "accepted": 1,
            "relays": [
                {"host": "bsky.network", "accepted": true, "detail": null},
                {"host": "relay2.example", "accepted": false, "detail": "crawler did not accept after retries"}
            ]
        }"#;
        let result: RequestCrawlResult = serde_json::from_str(json).expect("deserialize");
        assert_eq!(result.requested, 2);
        assert_eq!(result.accepted, 1);
        assert_eq!(result.relays.len(), 2);
        assert!(result.relays[0].accepted);
        assert_eq!(result.relays[0].detail, None);
        assert!(!result.relays[1].accepted);
        assert_eq!(
            result.relays[1].detail.as_deref(),
            Some("crawler did not accept after retries")
        );

        // Re-serializes camelCase for IPC.
        let value = serde_json::to_value(&result).expect("serialize");
        assert_eq!(value["relays"][0]["host"], "bsky.network");
    }

    #[test]
    fn relay_status_request_is_verifiable() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-relay", "https://relay.example");

        let req = build_relay_status_request(&pairing, 1_700_000_000, "relay-nonce")
            .expect("build request");
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://relay.example/v1/admin/relay-status");

        let sign_string = signing::request_sign_string(
            "GET",
            "/v1/admin/relay-status",
            1_700_000_000,
            "relay-nonce",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept the relay-status readout");
    }

    #[test]
    fn request_crawl_request_is_verifiable() {
        keychain::clear_for_test();
        let key = device_key::get_or_create().expect("device key");
        let pairing = test_pairing("device-crawl", "https://relay.example");

        let req = build_request_crawl_request(&pairing, 1_700_000_000, "crawl-nonce")
            .expect("build request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://relay.example/v1/admin/request-crawl");

        let sign_string = signing::request_sign_string(
            "POST",
            "/v1/admin/request-crawl",
            1_700_000_000,
            "crawl-nonce",
            b"",
        );
        verify_p256_signature(
            &DidKeyUri(key.key_id),
            sign_string.as_bytes(),
            &decode_sig(header(&req, signing::ADMIN_SIGNATURE_HEADER)),
        )
        .expect("the relay's verifier must accept the request-crawl action");
    }
}
