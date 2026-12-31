// pattern: Imperative Shell

//! The "Recover existing identity" ceremony (9 Tauri IPC commands) — the consuming
//! inverse of `share_ceremony.rs`. Two shares of the 2-of-3 split reconstruct the
//! recovery seed; the seed re-derives the recovery rotation key (`rotationKeys[1]` in
//! the `[device, recovery, PDS]` layout); that key signs a PLC rotation op installing a
//! fresh per-DID device key at `rotationKeys[0]` on the new device. Neither of this
//! module's rotation ops (the anchor, and the epilogue's recovery-key swap) has a
//! separate pre-sign allowlist guard: both are built by copying `verificationMethods`,
//! `alsoKnownAs`, and `services` through from the authoritative current state unchanged,
//! with only the rotation-key change applied (`anchored_rotation_keys` /
//! `swapped_rotation_keys`), so the construction cannot express any other mutation —
//! and the anchor refuses to sign unless the derived recovery key is in the current
//! rotation set.
//!
//! Command spine: `start_share_recovery` (resolve handle/did:plc via plc.directory,
//! then auto-load Share 1 — synchronizable per-DID slot, then device-local per-DID,
//! then the legacy global slot, each tier validated independently so a damaged higher
//! tier cannot shadow a good lower one) → `add_recovery_share` (base32 or word-phrase
//! entry; `SHARE_CHECKSUM`, `SHARE_SET_MISMATCH` — carrying both set_ids — and
//! `DUPLICATE_SHARE` are distinct, pre-combine errors) →
//! `verify_recovery_shares` (combine → derive → compare against the **authoritative
//! plc.directory audit log**, never a cached DID document — the PLC-native shape is
//! the only one carrying `rotationKeys` — so `SHARES_DO_NOT_MATCH_IDENTITY` surfaces
//! BEFORE anything signs) → `recover_identity` (idempotent on retry; talks ONLY to
//! plc.directory — zero PDS requests until re-escrow, the credible-exit property —
//! and durably stages the epilogue before returning). The escrow-assisted Share 2
//! path is `initiate_escrow_release`/`request_escrow_release`, addressed to the
//! account's own PDS endpoint from the authoritative DID state: an OTP opens the
//! cancellable pending-delay window, OTP-less calls poll it, and the server's uniform
//! 401 maps to `RELEASE_UNAUTHORIZED`.
//!
//! The mandatory rotation epilogue (`run_recovery_epilogue`, resumable; `skip_escrow`
//! honored) swaps the new recovery key into `rotationKeys[1]` signed by the new device
//! key, re-escrows the new Share 2 over a stored-or-fresh sovereign session, and
//! rewrites the per-DID Share 1 slot with read-back verify — each step recorded in the
//! durable [`EPILOGUE_ACCOUNT`] record as it completes, so an app kill resumes on next
//! launch (`get_pending_recovery_epilogue`). The re-escrow leg is capability-gated by
//! `host_offers_escrow`: a host that answered and advertises no `escrow` records
//! `escrow_skipped`, while a host that could NOT be asked is still attempted (treating
//! an outage as "no escrow" would silently downgrade a Custos account's posture). The
//! record is fail-closed like `ceremony-staging` — `EPILOGUE_CORRUPT` preserves it,
//! since it may hold the only copy of a set the swap op already bound to the DID —
//! and `confirm_recovery_backup` is the teardown gate, destroying it only after the
//! NEW Share 1 is verified durable in the per-DID slot.
//!
//! Pre-anchor session state (`Core.share_recovery_state`) is in-memory by design:
//! that phase restarts from the entry screen, and only the epilogue persists.
//! `ShareRecoveryError` serializes as `{ code: "SCREAMING_SNAKE_CASE" }` with
//! camelCase fields.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::failure::SharedFailure;
use crate::handle_change::CurrentHandleState;
use crate::identity_store::IdentityStoreError;
use crate::pds_client::{PdsClient, PdsClientError};
use crate::sovereign_session;

/// Durable Keychain account for the in-flight rotation epilogue. Written before the
/// epilogue's first network step and deleted only by `confirm_recovery_backup`, so an
/// interrupted epilogue is resumable across app restarts.
pub const EPILOGUE_ACCOUNT: &str = "recovery-epilogue";

/// The legacy app-global Share 1 slot. Share 1 now lives in the per-DID slot
/// `recovery-share-1:{did}` (`crate::rekey::recovery_share1_account`); this literal is kept
/// only as the auto-load fallback for identities created before the per-DID unification,
/// whose Share 1 is still under this global account. Read-only: the launch backfill promotes
/// this slot's value into the per-DID slots rather than syncing it under this name.
pub const RECOVERY_SHARE1_ACCOUNT: &str = "recovery-share-1";

/// Decode bytes as an index-1 v2 share envelope, or `None` if they are non-UTF-8, not a valid
/// envelope, or not Share 1. A bare legacy share (pre-envelope format) or foreign bytes are
/// unusable for this ceremony and read as "not loaded" — manual entry covers the gap.
///
/// Also the launch backfill's validity test: only bytes this accepts are worth copying into
/// the iCloud-synchronizable slot, since only these can auto-load on a replacement device.
pub fn decode_share1_envelope(bytes: &[u8]) -> Option<crypto::ShareEnvelope> {
    let env = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| crypto::ShareEnvelope::decode_share(s).ok())?;
    (env.index() == 1).then_some(env)
}

/// Read a **device-local** Keychain slot as an index-1 v2 share envelope, or `None` if the
/// slot is absent, unreadable, or holds anything else.
fn load_share1_envelope(core: &crate::oauth::Core, account: &str) -> Option<crypto::ShareEnvelope> {
    // Sensitive key material — wipe the in-memory copy when this scope ends.
    let bytes = zeroize::Zeroizing::new(core.keys().get_item(account).ok()?);
    decode_share1_envelope(&bytes)
}

/// Read the **iCloud-synchronizable** slot as an index-1 v2 share envelope. This is the slot
/// that can arrive on a device that never ran the ceremony.
fn load_share1_envelope_synced(
    core: &crate::oauth::Core,
    account: &str,
) -> Option<crypto::ShareEnvelope> {
    // Sensitive key material — wipe the in-memory copy when this scope ends.
    let bytes = zeroize::Zeroizing::new(core.keys().get_item_synced(account).ok()?);
    decode_share1_envelope(&bytes)
}

/// Resolve this identity's Share 1 for the ceremony's auto-load, in descending order of how
/// far the slot can travel:
///
///   1. the DID's iCloud-synchronizable slot — the only one that can be present on a device
///      that never ran this identity's ceremony, and so the one the "lost phone, iCloud
///      intact" path depends on;
///   2. the same DID's device-local slot — populated on the device that onboarded before the
///      synchronizable write path existed, or before its launch backfill ran;
///   3. the deprecated app-global slot, for identities created before the per-DID unification.
///
/// Each tier is validated independently, so a damaged higher tier cannot shadow a good lower
/// one.
fn auto_load_share1(core: &crate::oauth::Core, did: &str) -> Option<crypto::ShareEnvelope> {
    let per_did = crate::rekey::recovery_share1_account(did);
    load_share1_envelope_synced(core, &per_did)
        .or_else(|| load_share1_envelope(core, &per_did))
        .or_else(|| load_share1_envelope(core, RECOVERY_SHARE1_ACCOUNT))
}

/// Bumped only on a breaking epilogue-record format change; a mismatched version reads
/// as corrupt and fails closed.
const EPILOGUE_VERSION: u32 = 1;

// ── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, thiserror::Error)]
#[serde(
    tag = "code",
    rename_all = "SCREAMING_SNAKE_CASE",
    rename_all_fields = "camelCase"
)]
pub enum ShareRecoveryError {
    /// The share is not a decodable v2 envelope (bad base32, bad word, wrong length).
    #[error("share envelope malformed: {message}")]
    ShareFormat { message: String },
    /// The envelope decoded but its checksum does not match — a corrupted or
    /// mistranscribed share. Distinct from a set mismatch by design.
    #[error("share envelope checksum mismatch")]
    ShareChecksum,
    #[error("share envelope has an unsupported version")]
    ShareVersion,
    /// The share is valid but belongs to a different split generation than the
    /// share(s) already collected — combining would reconstruct garbage.
    #[error("share belongs to a different share set")]
    ShareSetMismatch {
        expected_set_id: u32,
        got_set_id: u32,
    },
    /// A share with this index has already been collected.
    #[error("share {index} already collected")]
    DuplicateShare { index: u8 },
    #[error("two shares are required before verification")]
    SharesIncomplete,
    /// The combined seed derives a recovery key that is not in the DID's current
    /// rotationKeys — these shares do not match this identity.
    #[error("shares do not match this identity")]
    SharesDoNotMatchIdentity,
    #[error("no recovery session in progress")]
    NoRecoverySession,
    /// Only did:plc identities carry PLC rotation keys; did:web has no share-based
    /// recovery analogue.
    #[error("only did:plc identities support share recovery")]
    UnsupportedIdentity,
    #[error("handle not found")]
    HandleNotFound,
    #[error("DID not found")]
    DidNotFound,
    #[error("invalid audit log: {message}")]
    InvalidAuditLog { message: String },
    /// The escrow release was refused. The server answers uniformly (wrong/expired
    /// OTP, cancelled release, unknown account, escrow opted out) so the wallet cannot
    /// and does not distinguish — the screen copy explains the possibilities.
    #[error("escrow release could not be authorized")]
    ReleaseUnauthorized,
    #[error("escrow deposit failed: {message}")]
    EscrowDepositFailed { message: String },
    #[error("session bootstrap failed: {message}")]
    SessionFailed { message: String },
    #[error("signing failed: {message}")]
    SigningFailed { message: String },
    #[error("no rotation epilogue is pending")]
    NoPendingEpilogue,
    /// The epilogue record exists but cannot be read. Fail closed — it may hold the
    /// only copy of the new share set, so it is never overwritten with fresh material.
    #[error("epilogue record present but unreadable: {message}")]
    EpilogueCorrupt { message: String },
    /// See [`SharedFailure`].
    #[serde(untagged)]
    #[error(transparent)]
    Shared(#[from] SharedFailure),
}

fn map_pds_error(e: PdsClientError) -> ShareRecoveryError {
    match e {
        PdsClientError::HandleNotFound => ShareRecoveryError::HandleNotFound,
        PdsClientError::DidNotFound => ShareRecoveryError::DidNotFound,
        PdsClientError::RateLimited { retry_after, .. } => {
            ShareRecoveryError::Shared(SharedFailure::RateLimited { retry_after })
        }
        PdsClientError::NetworkError { message } => {
            ShareRecoveryError::Shared(SharedFailure::NetworkError { message })
        }
        other => ShareRecoveryError::Shared(SharedFailure::NetworkError {
            message: other.to_string(),
        }),
    }
}

fn map_decode_error(e: crypto::CryptoError) -> ShareRecoveryError {
    match e {
        crypto::CryptoError::ShareChecksum(_) => ShareRecoveryError::ShareChecksum,
        crypto::CryptoError::ShareVersion(_) => ShareRecoveryError::ShareVersion,
        other => ShareRecoveryError::ShareFormat {
            message: other.to_string(),
        },
    }
}

fn map_keychain_error(e: crate::keystore::KeyStoreError) -> ShareRecoveryError {
    ShareRecoveryError::Shared(SharedFailure::KeychainError {
        message: e.to_string(),
    })
}

// ── Session state (in-memory, Core) ──────────────────────────────────────

/// One collected share envelope, held encoded so the raw payload is only
/// materialized at combine time.
struct StoredShare {
    encoded: Zeroizing<String>,
    set_id: u32,
    index: u8,
}

impl StoredShare {
    fn from_envelope(env: &crypto::ShareEnvelope) -> Self {
        Self {
            encoded: env.encode_share(),
            set_id: env.set_id(),
            index: env.index(),
        }
    }

    fn decode(&self) -> Result<crypto::ShareEnvelope, ShareRecoveryError> {
        crypto::ShareEnvelope::decode_share(&self.encoded).map_err(map_decode_error)
    }
}

/// Verified reconstruction: the seed and the recovery key it derives. The seed is the
/// signing material for the re-anchor op; it never leaves this in-memory state.
struct VerifiedShares {
    seed: Zeroizing<[u8; 32]>,
    recovery_key_id: String,
}

/// The in-flight recovery ceremony (share collection through re-anchor). In-memory
/// only — the pre-anchor phase is safely restartable from the entry screen (the
/// escrow release state machine lives server-side, and Share 1 reloads from the
/// Keychain), so nothing here needs to survive an app kill. The rotation epilogue,
/// which is NOT safely restartable from scratch, persists its own durable record.
pub struct ShareRecoveryState {
    pub did: String,
    pub handle: Option<String>,
    /// The account's PDS endpoint from the authoritative DID state — the escrow
    /// release target for the assisted path.
    pub pds_url: Option<String>,
    shares: Vec<StoredShare>,
    verified: Option<VerifiedShares>,
}

// ── Result shapes ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectedShare {
    pub set_id: u32,
    pub index: u8,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryTarget {
    pub did: String,
    pub handle: Option<String>,
    /// Whether Share 1 auto-loaded from one of the Keychain slots `auto_load_share1` reads.
    /// False on a device the share never reached — with iCloud Keychain off, or for an
    /// identity onboarded before Share 1 was written to the synchronizable store.
    pub share1_loaded: bool,
    pub collected: Vec<CollectedShare>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EscrowReleaseStatus {
    /// `"pending"` (delay window open) or `"released"` (Share 2 collected).
    pub status: String,
    /// Server timestamp after which the share becomes collectable (pending only).
    pub available_at: Option<String>,
    /// The collected Share 2's metadata (released only).
    pub share: Option<CollectedShare>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredIdentity {
    pub did: String,
    pub handle: Option<String>,
    /// did:key the combined seed derives — verified present in the DID's current
    /// rotationKeys before this is returned.
    pub recovery_key_id: String,
    pub rotation_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAnchor {
    pub did: String,
    /// CID of the submitted re-anchor op, or None when a prior attempt already landed
    /// it (idempotent retry).
    pub op_cid: Option<String>,
    pub already_anchored: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EpilogueResult {
    /// The NEW Share 3 (base32 envelope, QR form).
    pub share3: String,
    /// The NEW Share 3 as the word phrase.
    pub share3_words: String,
    pub escrow_deposited: bool,
    pub escrow_skipped: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingEpilogue {
    pub did: String,
    pub op_submitted: bool,
    pub escrow_deposited: bool,
    pub escrow_skipped: bool,
    pub share1_written: bool,
}

type StateSlot = tokio::sync::Mutex<Option<ShareRecoveryState>>;

// ── Start: resolve the identity and auto-load Share 1 ────────────────────────

/// Begin a recovery ceremony for a handle or did:plc. Resolves the identifier,
/// reads the authoritative current state from plc.directory, and auto-loads Share 1
/// from the first Keychain slot holding a valid v2 envelope (see `auto_load_share1`).
pub async fn start_share_recovery(
    core: &crate::oauth::Core,
    identifier: String,
) -> Result<RecoveryTarget, ShareRecoveryError> {
    let pds = core.pds_client();
    let slot = &core.share_recovery_state;
    let identifier = identifier.trim();
    let did = if identifier.starts_with("did:plc:") {
        identifier.to_string()
    } else if identifier.starts_with("did:") {
        return Err(ShareRecoveryError::UnsupportedIdentity);
    } else {
        pds.resolve_handle(identifier)
            .await
            .map_err(map_pds_error)?
    };
    if !did.starts_with("did:plc:") {
        return Err(ShareRecoveryError::UnsupportedIdentity);
    }

    let current = fetch_current_state(pds, &did).await?;
    let handle = current
        .also_known_as
        .first()
        .map(|aka| aka.strip_prefix("at://").unwrap_or(aka).to_string());
    let pds_url = current
        .services
        .get("atproto_pds")
        .map(|s| s.endpoint.clone());

    // Share 1 auto-load across the three slots it may occupy (see `auto_load_share1`).
    // A valid v2 index-1 envelope joins the session.
    let mut shares = Vec::new();
    let share1_loaded = match auto_load_share1(core, &did) {
        Some(env) => {
            shares.push(StoredShare::from_envelope(&env));
            true
        }
        None => {
            tracing::warn!(
                "no usable v2 Share 1 envelope in the per-DID or legacy slot; falling back to manual entry"
            );
            false
        }
    };

    let collected = shares
        .iter()
        .map(|s| CollectedShare {
            set_id: s.set_id,
            index: s.index,
        })
        .collect();

    *slot.lock().await = Some(ShareRecoveryState {
        did: did.clone(),
        handle: handle.clone(),
        pds_url,
        shares,
        verified: None,
    });

    Ok(RecoveryTarget {
        did,
        handle,
        share1_loaded,
        collected,
    })
}

// ── Share collection ─────────────────────────────────────────────────────────

/// Add a manually entered share — base32 envelope or the Share 3 word phrase.
/// Surfaces checksum corruption and cross-set mixing as distinct errors BEFORE any
/// combine is attempted.
pub async fn add_recovery_share(
    state: &crate::oauth::Core,
    share: String,
) -> Result<CollectedShare, ShareRecoveryError> {
    let slot = &state.share_recovery_state;
    let share = share.as_str();
    let trimmed = share.trim();
    if trimmed.is_empty() {
        return Err(ShareRecoveryError::ShareFormat {
            message: "share is empty".to_string(),
        });
    }
    // A word phrase contains whitespace between words; the base32 form never does.
    let envelope = if trimmed.split_whitespace().nth(1).is_some() {
        crypto::ShareEnvelope::decode_share_words(trimmed).map_err(map_decode_error)?
    } else {
        crypto::ShareEnvelope::decode_share(trimmed).map_err(map_decode_error)?
    };

    let mut guard = slot.lock().await;
    let session = guard
        .as_mut()
        .ok_or(ShareRecoveryError::NoRecoverySession)?;

    if let Some(existing) = session.shares.first() {
        if existing.set_id != envelope.set_id() {
            return Err(ShareRecoveryError::ShareSetMismatch {
                expected_set_id: existing.set_id,
                got_set_id: envelope.set_id(),
            });
        }
    }
    if session.shares.iter().any(|s| s.index == envelope.index()) {
        return Err(ShareRecoveryError::DuplicateShare {
            index: envelope.index(),
        });
    }

    let collected = CollectedShare {
        set_id: envelope.set_id(),
        index: envelope.index(),
    };
    session.shares.push(StoredShare::from_envelope(&envelope));
    // Adding material invalidates any previous verification.
    session.verified = None;
    Ok(collected)
}

// ── Escrow release (assisted path) ───────────────────────────────────────────

/// Ask the account's PDS to email a release OTP. Always succeeds server-side for any
/// identifier (no enumeration), so success here only means "the request was sent".
pub async fn initiate_escrow_release(state: &crate::oauth::Core) -> Result<(), ShareRecoveryError> {
    let pds = state.pds_client();
    let slot = &state.share_recovery_state;
    let (did, pds_url) = escrow_target(slot).await?;
    let url = format!("{}/v1/recovery/initiate", pds_url.trim_end_matches('/'));
    let response = pds
        .client()
        .post(url)
        .json(&serde_json::json!({ "identifier": did }))
        .send()
        .await
        .map_err(|e| {
            ShareRecoveryError::Shared(SharedFailure::NetworkError {
                message: e.to_string(),
            })
        })?;
    match response.status().as_u16() {
        200 => Ok(()),
        429 => Err(rate_limited(&response)),
        status => Err(ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
            message: format!("initiate returned HTTP {status}"),
        })),
    }
}

/// Open (with the OTP) or poll (without it) the escrow release. A pending result
/// carries the server's `availableAt`; a released result decodes, validates, and
/// collects the Share 2 envelope. The server's uniform 401 — wrong/expired OTP,
/// cancelled release, unknown account — maps to `ReleaseUnauthorized`.
pub async fn request_escrow_release(
    state: &crate::oauth::Core,
    otp: Option<String>,
) -> Result<EscrowReleaseStatus, ShareRecoveryError> {
    let pds = state.pds_client();
    let slot = &state.share_recovery_state;
    let (did, pds_url) = escrow_target(slot).await?;
    let url = format!("{}/v1/recovery/release", pds_url.trim_end_matches('/'));
    let mut body = serde_json::json!({ "identifier": did });
    if let Some(otp) = otp {
        body["otp"] = serde_json::Value::String(otp);
    }
    let response = pds
        .client()
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            ShareRecoveryError::Shared(SharedFailure::NetworkError {
                message: e.to_string(),
            })
        })?;
    match response.status().as_u16() {
        200 => {}
        401 => return Err(ShareRecoveryError::ReleaseUnauthorized),
        429 => return Err(rate_limited(&response)),
        status => {
            return Err(ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
                message: format!("release returned HTTP {status}"),
            }))
        }
    }
    let release: ReleaseResponse = response.json().await.map_err(|e| {
        ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
            message: e.to_string(),
        })
    })?;

    match release.status.as_str() {
        "pending" => Ok(EscrowReleaseStatus {
            status: "pending".to_string(),
            available_at: release.available_at,
            share: None,
        }),
        "released" => {
            let share = release.share.ok_or_else(|| {
                ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
                    message: "released without a share".to_string(),
                })
            })?;
            let envelope = crypto::ShareEnvelope::decode_share(&share).map_err(map_decode_error)?;
            if envelope.index() != 2 {
                return Err(ShareRecoveryError::ShareFormat {
                    message: format!("escrow returned share index {}", envelope.index()),
                });
            }
            let mut guard = slot.lock().await;
            let session = guard
                .as_mut()
                .ok_or(ShareRecoveryError::NoRecoverySession)?;
            if let Some(existing) = session.shares.iter().find(|s| s.index != 2) {
                if existing.set_id != envelope.set_id() {
                    // The escrowed share is from a different generation than the
                    // locally held one — surfaced before any combine.
                    return Err(ShareRecoveryError::ShareSetMismatch {
                        expected_set_id: existing.set_id,
                        got_set_id: envelope.set_id(),
                    });
                }
            }
            let collected = CollectedShare {
                set_id: envelope.set_id(),
                index: envelope.index(),
            };
            // Replace-if-present keeps a re-poll after a completed release idempotent.
            session.shares.retain(|s| s.index != 2);
            session.shares.push(StoredShare::from_envelope(&envelope));
            session.verified = None;
            Ok(EscrowReleaseStatus {
                status: "released".to_string(),
                available_at: None,
                share: Some(collected),
            })
        }
        other => Err(ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
            message: format!("unknown release status {other:?}"),
        })),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleaseResponse {
    status: String,
    available_at: Option<String>,
    share: Option<String>,
}

async fn escrow_target(slot: &StateSlot) -> Result<(String, String), ShareRecoveryError> {
    let guard = slot.lock().await;
    let session = guard
        .as_ref()
        .ok_or(ShareRecoveryError::NoRecoverySession)?;
    let pds_url = session.pds_url.clone().ok_or_else(|| {
        ShareRecoveryError::Shared(SharedFailure::InvalidResponse {
            message: "the identity's DID document lists no PDS endpoint".to_string(),
        })
    })?;
    Ok((session.did.clone(), pds_url))
}

fn rate_limited(response: &reqwest::Response) -> ShareRecoveryError {
    ShareRecoveryError::Shared(SharedFailure::RateLimited {
        retry_after: response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    })
}

// ── Verify: combine → derive → compare against plc.directory ─────────────────

/// Combine the two collected shares, derive the recovery keypair, and verify the
/// derived public key against the DID's authoritative current `rotationKeys` from
/// plc.directory. Nothing is signed before this check passes.
pub async fn verify_recovery_shares(
    core: &crate::oauth::Core,
) -> Result<RecoveredIdentity, ShareRecoveryError> {
    let pds = core.pds_client();
    let slot = &core.share_recovery_state;
    // Derive under the lock, then drop it for the network fetch.
    let (did, handle, seed, recovery_key_id) = {
        let guard = slot.lock().await;
        let session = guard
            .as_ref()
            .ok_or(ShareRecoveryError::NoRecoverySession)?;
        if session.shares.len() < 2 {
            return Err(ShareRecoveryError::SharesIncomplete);
        }
        let a = session.shares[0].decode()?;
        let b = session.shares[1].decode()?;
        let seed = crypto::combine_envelopes(&a, &b).map_err(|e| match e {
            crypto::CryptoError::ShareVersion(_) => ShareRecoveryError::ShareVersion,
            other => ShareRecoveryError::ShareFormat {
                message: other.to_string(),
            },
        })?;
        let keypair = crypto::derive_recovery_keypair(&seed).map_err(|e| {
            ShareRecoveryError::SigningFailed {
                message: e.to_string(),
            }
        })?;
        (
            session.did.clone(),
            session.handle.clone(),
            seed,
            keypair.key_id.0,
        )
    };

    let current = fetch_current_state(pds, &did).await?;
    if !current.rotation_keys.iter().any(|k| k == &recovery_key_id) {
        return Err(ShareRecoveryError::SharesDoNotMatchIdentity);
    }

    // Provision the identity for child (agent) accounts. Verification is the one point
    // in this flow where the account's ORIGINAL recovery seed is in memory alongside a
    // DID whose rotation keys have just been confirmed to match it — the epilogue below
    // replaces that seed, so deriving anywhere later would yield a different delegation
    // seed and orphan every child already minted. Doubles as the "Enable agent accounts"
    // provisioning path for an identity created before the delegation seed existed.
    //
    // Never fatal. A `DelegationSeedConflict` means these shares reconstruct a
    // superseded seed (a re-key installed a newer set); the stored delegation seed wins
    // because it is the one the DID's existing children were minted against, and
    // recovery's job is to give the user their identity back either way.
    let delegation_seed = crypto::derive_delegation_seed(&seed);
    if let Err(e) = core
        .identities()
        .store_delegation_seed(&did, &delegation_seed)
    {
        tracing::warn!(did = %did, error = %e, "delegation seed not persisted during share verification");
    }

    let mut guard = slot.lock().await;
    let session = guard
        .as_mut()
        .ok_or(ShareRecoveryError::NoRecoverySession)?;
    session.verified = Some(VerifiedShares {
        seed,
        recovery_key_id: recovery_key_id.clone(),
    });

    Ok(RecoveredIdentity {
        did,
        handle,
        recovery_key_id,
        rotation_keys: current.rotation_keys,
    })
}

// ── Re-anchor: recovery key signs in a fresh device key ──────────────────────

/// Generate a fresh device key on this device and submit the recovery-key-signed PLC
/// rotation op replacing `rotationKeys[0]` with it. Idempotent: a retry that finds
/// the new device key already at the root slot skips the submission. On success the
/// rotation epilogue is staged durably so it cannot be skipped.
///
/// This command talks only to plc.directory — the sovereign-session bootstrap against
/// the PDS happens in the epilogue's re-escrow step, keeping the fully-sovereign path
/// free of PDS contact until then.
pub async fn recover_identity(
    core: &crate::oauth::Core,
) -> Result<RecoveryAnchor, ShareRecoveryError> {
    let pds = core.pds_client();
    let slot = &core.share_recovery_state;
    let (did, seed, recovery_key_id) = {
        let guard = slot.lock().await;
        let session = guard
            .as_ref()
            .ok_or(ShareRecoveryError::NoRecoverySession)?;
        let verified = session
            .verified
            .as_ref()
            .ok_or(ShareRecoveryError::SharesIncomplete)?;
        (
            session.did.clone(),
            verified.seed.clone(),
            verified.recovery_key_id.clone(),
        )
    };

    let store = core.identities();
    match store.add_identity(&did) {
        Ok(()) | Err(IdentityStoreError::IdentityAlreadyExists) => {}
        Err(e) => return Err(SharedFailure::from(e).into()),
    }
    let device = store
        .get_or_create_device_key(&did)
        .map_err(SharedFailure::from)?;

    let current = fetch_current_state(pds, &did).await?;

    let (op_cid, already_anchored) = if current.rotation_keys.first() == Some(&device.key_id) {
        // A prior attempt's op already landed; nothing to sign.
        (None, true)
    } else {
        if !current.rotation_keys.iter().any(|k| k == &recovery_key_id) {
            // The doc changed since verification (or verification was skipped).
            return Err(ShareRecoveryError::SharesDoNotMatchIdentity);
        }
        let new_keys = anchored_rotation_keys(&current.rotation_keys, &device.key_id);

        let sign = recovery_sign_closure(seed);
        let op = crypto::build_did_plc_rotation_op(
            &current.prev_cid,
            new_keys,
            current.verification_methods.clone(),
            current.also_known_as.clone(),
            current.services.clone(),
            sign,
        )
        .map_err(|e| ShareRecoveryError::SigningFailed {
            message: e.to_string(),
        })?;
        let op_json: serde_json::Value = serde_json::from_str(&op.signed_op_json).map_err(|e| {
            ShareRecoveryError::SigningFailed {
                message: format!("signed op is not valid JSON: {e}"),
            }
        })?;
        pds.post_plc_operation(&did, &op_json).await.map_err(|e| {
            ShareRecoveryError::Shared(SharedFailure::PlcDirectoryError {
                message: e.to_string(),
            })
        })?;
        (Some(op.cid), false)
    };

    refresh_identity_cache(core, &did, &recovery_key_id).await?;

    // Stage the mandatory rotation epilogue durably BEFORE returning: from here on
    // the lost device's share world must be voided even if the app dies right now.
    stage_epilogue(core, &did, &recovery_key_id)?;

    Ok(RecoveryAnchor {
        did,
        op_cid,
        already_anchored,
    })
}

/// The rotation-key list after the re-anchor: the fresh device key takes the root
/// slot (replacing the lost device's key); every other key keeps its position.
fn anchored_rotation_keys(current: &[String], device_key: &str) -> Vec<String> {
    let mut new_keys: Vec<String> = current
        .iter()
        .filter(|k| k.as_str() != device_key)
        .cloned()
        .collect();
    if new_keys.is_empty() {
        new_keys.push(device_key.to_string());
    } else {
        new_keys[0] = device_key.to_string();
    }
    new_keys
}

/// The rotation-key list after the epilogue swap: the new recovery key replaces the
/// old one in place; if the old key vanished (external rotation), the new key is
/// installed at the recovery slot position without displacing other keys.
fn swapped_rotation_keys(current: &[String], old_key: &str, new_key: &str) -> Vec<String> {
    let mut new_keys = current.to_vec();
    if let Some(pos) = new_keys.iter().position(|k| k == old_key) {
        new_keys[pos] = new_key.to_string();
    } else {
        let pos = 1.min(new_keys.len());
        new_keys.insert(pos, new_key.to_string());
    }
    new_keys
}

/// Signing closure over the reconstructed recovery seed. Mirrors the device-key
/// closures: raw 64-byte r||s, low-S normalized (plc.directory rejects high-S).
fn recovery_sign_closure(
    seed: Zeroizing<[u8; 32]>,
) -> impl FnOnce(&[u8]) -> Result<Vec<u8>, crypto::CryptoError> {
    move |message: &[u8]| {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        let keypair = crypto::derive_recovery_keypair(&seed)?;
        let signing_key = SigningKey::from_slice(keypair.private_key_bytes.as_slice())
            .map_err(|e| crypto::CryptoError::KeyGeneration(e.to_string()))?;
        let signature: Signature = signing_key.sign(message);
        let signature = signature.normalize_s();
        Ok(signature.to_bytes().to_vec())
    }
}

async fn fetch_current_state(
    pds: &PdsClient,
    did: &str,
) -> Result<CurrentHandleState, ShareRecoveryError> {
    crate::handle_change::fetch_current_state(pds, did, map_pds_error, |message| {
        ShareRecoveryError::InvalidAuditLog { message }
    })
    .await
}

/// The operation in `log_json` that put this device's key first, signed by the recovery key:
/// the one step of a recovery the device key can't sign, so the PLC monitor has to be told.
/// Read from the log rather than remembered, so a retry finds an anchor that already landed.
fn recovery_anchor(log_json: &str, device_key: &str, recovery_key_id: &str) -> Vec<String> {
    let log = crypto::parse_audit_log(log_json).unwrap_or_default();
    let recovery_key = crypto::DidKeyUri(recovery_key_id.to_string());
    let device_first = |e: &crypto::AuditEntry| e.operation["rotationKeys"][0] == device_key;
    log.windows(2)
        .filter(|pair| !device_first(&pair[0]) && device_first(&pair[1]))
        .filter(|pair| {
            let op = pair[1].operation.to_string();
            crypto::verify_plc_operation(&op, std::slice::from_ref(&recovery_key)).is_ok()
        })
        .map(|pair| pair[1].cid.clone())
        .collect()
}

/// Refresh the per-identity caches with the PLC *data* document (never the W3C form,
/// which carries no `rotationKeys` and degrades the home badge to "Unknown").
async fn refresh_identity_cache(
    core: &crate::oauth::Core,
    did: &str,
    recovery_key_id: &str,
) -> Result<(), ShareRecoveryError> {
    let updated_log = core
        .pds_client()
        .fetch_audit_log(did)
        .await
        .map_err(map_pds_error)?;
    let device_key = core
        .identities()
        .get_or_create_device_key(did)
        .map_err(SharedFailure::from)?
        .key_id;
    let anchor = recovery_anchor(&updated_log, &device_key, recovery_key_id);
    crate::plc_monitor::absorb_log(core, did, &updated_log, &anchor);
    let did_doc = core
        .pds_client()
        .fetch_plc_data_document(did)
        .await
        .map_err(map_pds_error)?;
    core.identities()
        .store_did_doc(did, &serde_json::to_string(&did_doc).unwrap_or_default())
        .map_err(SharedFailure::from)?;
    Ok(())
}

// ── Rotation epilogue (durable, resumable) ───────────────────────────────────

/// The durable epilogue record. The share fields are share material held in plain
/// `String`s only while (de)serialized — wiped on drop, same rule as the ceremony
/// staging record.
#[derive(Serialize, Deserialize)]
struct EpilogueRecord {
    version: u32,
    did: String,
    /// The recovery key the shares reconstructed — replaced by the swap op.
    old_recovery_key_id: String,
    /// did:key derived from the NEW seed.
    new_recovery_key_id: String,
    share1: String,
    share2: String,
    share3: String,
    op_submitted: bool,
    escrow_deposited: bool,
    escrow_skipped: bool,
    share1_written: bool,
}

impl Drop for EpilogueRecord {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.share1.zeroize();
        self.share2.zeroize();
        self.share3.zeroize();
    }
}

/// Generate the epilogue's fresh share world (new seed, new set_id, new recovery
/// key) and persist it durably. Reuses an existing record for the same DID (a retry
/// must not orphan an already-escrowed set); refuses to clobber one for another DID.
fn stage_epilogue(
    core: &crate::oauth::Core,
    did: &str,
    old_recovery_key_id: &str,
) -> Result<(), ShareRecoveryError> {
    if let Some(existing) = load_epilogue(core)? {
        if existing.did == did {
            return Ok(());
        }
        return Err(ShareRecoveryError::EpilogueCorrupt {
            message: format!(
                "a rotation epilogue is already pending for {}",
                existing.did
            ),
        });
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|e| ShareRecoveryError::SigningFailed {
            message: format!("OS RNG unavailable: {e}"),
        })?;
    let mut set_id_bytes = [0u8; 4];
    OsRng
        .try_fill_bytes(&mut set_id_bytes)
        .map_err(|e| ShareRecoveryError::SigningFailed {
            message: format!("OS RNG unavailable: {e}"),
        })?;
    let set_id = u32::from_be_bytes(set_id_bytes);

    let envelopes = crypto::split_secret_into_envelopes(&seed, set_id).map_err(|e| {
        ShareRecoveryError::SigningFailed {
            message: e.to_string(),
        }
    })?;
    let new_recovery =
        crypto::derive_recovery_keypair(&seed).map_err(|e| ShareRecoveryError::SigningFailed {
            message: e.to_string(),
        })?;

    let record = EpilogueRecord {
        version: EPILOGUE_VERSION,
        did: did.to_string(),
        old_recovery_key_id: old_recovery_key_id.to_string(),
        new_recovery_key_id: new_recovery.key_id.0,
        share1: envelopes[0].encode_share().to_string(),
        share2: envelopes[1].encode_share().to_string(),
        share3: envelopes[2].encode_share().to_string(),
        op_submitted: false,
        escrow_deposited: false,
        escrow_skipped: false,
        share1_written: false,
    };
    save_epilogue(core, &record)
}

#[allow(
    clippy::expect_used,
    reason = "serde_json serializes a plain derive(Serialize) struct infallibly"
)]
fn save_epilogue(
    core: &crate::oauth::Core,
    record: &EpilogueRecord,
) -> Result<(), ShareRecoveryError> {
    let json = Zeroizing::new(
        serde_json::to_string(record).expect("epilogue record serialization cannot fail"),
    );
    core.keys()
        .store_item(EPILOGUE_ACCOUNT, json.as_bytes())
        .map_err(map_keychain_error)
}

/// Read the epilogue record. Fail-closed contract: only a genuinely absent slot is
/// `Ok(None)`; a present-but-unreadable record errors and is preserved — it may hold
/// the only copy of a share set the swap op already bound to the DID.
fn load_epilogue(core: &crate::oauth::Core) -> Result<Option<EpilogueRecord>, ShareRecoveryError> {
    let bytes = match core.keys().get_item(EPILOGUE_ACCOUNT) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if crate::keystore::is_not_found(&e) => return Ok(None),
        Err(e) => {
            return Err(ShareRecoveryError::EpilogueCorrupt {
                message: format!("keychain read failed: {e}"),
            })
        }
    };
    let record: EpilogueRecord =
        serde_json::from_slice(&bytes).map_err(|e| ShareRecoveryError::EpilogueCorrupt {
            message: format!("unparseable epilogue record: {e}"),
        })?;
    if record.version != EPILOGUE_VERSION {
        return Err(ShareRecoveryError::EpilogueCorrupt {
            message: format!("unsupported epilogue record version {}", record.version),
        });
    }
    Ok(Some(record))
}

/// Report a pending (interrupted) rotation epilogue, if any — the launch-time resume
/// hook. A corrupt record errors (and stays put) rather than reading as absent.
pub fn get_pending_recovery_epilogue(
    core: &crate::oauth::Core,
) -> Result<Option<PendingEpilogue>, ShareRecoveryError> {
    Ok(load_epilogue(core)?.map(|record| PendingEpilogue {
        did: record.did.clone(),
        op_submitted: record.op_submitted,
        escrow_deposited: record.escrow_deposited,
        escrow_skipped: record.escrow_skipped,
        share1_written: record.share1_written,
    }))
}

/// Run (or resume) the rotation epilogue: swap the new recovery key into the doc
/// (signed by the new device key), re-escrow the new Share 2 over a sovereign
/// session, and rewrite the Keychain Share 1. Every step is idempotent and recorded
/// durably as it completes, so this command can be re-invoked after any failure or
/// an app restart. `skip_escrow` records an explicit opt-out of the re-escrow step
/// (the fully-sovereign posture when the PDS is gone or untrusted).
pub async fn run_recovery_epilogue(
    core: &crate::oauth::Core,
    skip_escrow: Option<bool>,
) -> Result<EpilogueResult, ShareRecoveryError> {
    let pds = core.pds_client();
    let skip_escrow: bool = skip_escrow.unwrap_or(false);
    let mut record = load_epilogue(core)?.ok_or(ShareRecoveryError::NoPendingEpilogue)?;

    // Step 1 — swap the recovery slot. The new device key (rotationKeys[0] after the
    // re-anchor) signs. A doc already carrying the new recovery key marks the step
    // complete without re-submitting.
    if !record.op_submitted {
        let current = fetch_current_state(pds, &record.did).await?;
        if current
            .rotation_keys
            .iter()
            .any(|k| k == &record.new_recovery_key_id)
        {
            record.op_submitted = true;
        } else {
            let new_keys = swapped_rotation_keys(
                &current.rotation_keys,
                &record.old_recovery_key_id,
                &record.new_recovery_key_id,
            );
            let sign = crate::identity_store::per_did_sign_closure(core.signer(), &record.did)
                .map_err(|e| e.classify(|message| ShareRecoveryError::SigningFailed { message }))?;
            let op = crypto::build_did_plc_rotation_op(
                &current.prev_cid,
                new_keys,
                current.verification_methods.clone(),
                current.also_known_as.clone(),
                current.services.clone(),
                sign,
            )
            .map_err(|e| ShareRecoveryError::SigningFailed {
                message: e.to_string(),
            })?;
            let op_json: serde_json::Value =
                serde_json::from_str(&op.signed_op_json).map_err(|e| {
                    ShareRecoveryError::SigningFailed {
                        message: format!("signed op is not valid JSON: {e}"),
                    }
                })?;
            pds.post_plc_operation(&record.did, &op_json)
                .await
                .map_err(|e| {
                    ShareRecoveryError::Shared(SharedFailure::PlcDirectoryError {
                        message: e.to_string(),
                    })
                })?;
            record.op_submitted = true;
        }
        save_epilogue(core, &record)?;
        refresh_identity_cache(core, &record.did, &record.old_recovery_key_id).await?;
    }

    // Step 2 — re-escrow the new Share 2 over a sovereign session. This is the first
    // PDS contact of the fully-sovereign path; skipping it records an explicit
    // opt-out rather than silently losing the escrow leg.
    if !record.escrow_deposited && !record.escrow_skipped {
        if skip_escrow || !host_offers_escrow(pds, &record.did).await? {
            record.escrow_skipped = true;
            save_epilogue(core, &record)?;
        } else {
            let (pds_url, access_jwt) = ensure_session(core, &record.did).await?;
            deposit_escrow_share(pds, &pds_url, &access_jwt, &record.share2).await?;
            record.escrow_deposited = true;
            save_epilogue(core, &record)?;
        }
    }

    // Step 3 — rewrite the recovered DID's per-DID Share 1 slot in the iCloud-synchronizable
    // store, with a read-back verify of that same slot (the teardown in
    // `confirm_recovery_backup` re-checks it before destroying the record, mirroring the
    // create-flow ceremony's invariant). Recovery is exactly when the new Share 1 must be able
    // to outlive this device, so it is written synchronizable from the start.
    if !record.share1_written {
        crate::rekey::store_share1(core, &record.did, record.share1.as_bytes())
            .map_err(map_keychain_error)?;
        let read_back =
            crate::rekey::read_share1_synced(core, &record.did).map_err(map_keychain_error)?;
        if read_back != record.share1.as_bytes() {
            return Err(ShareRecoveryError::Shared(SharedFailure::KeychainError {
                message: "Share 1 read-back verification failed".to_string(),
            }));
        }
        record.share1_written = true;
        save_epilogue(core, &record)?;
    }

    let envelope3 =
        crypto::ShareEnvelope::decode_share(&record.share3).map_err(map_decode_error)?;
    Ok(EpilogueResult {
        share3: record.share3.clone(),
        share3_words: envelope3.encode_share_words().to_string(),
        escrow_deposited: record.escrow_deposited,
        escrow_skipped: record.escrow_skipped,
    })
}

/// Does the recovered identity's current host actually offer escrow?
///
/// A self-held identity (the escrow-less kit, or any account on a spec-compliant non-Custos
/// PDS) has no `/v1/recovery/escrow-share` route to deposit into. Attempting it there fails the
/// epilogue on a leg that was never going to succeed, stranding the resumable record and
/// blocking the Share 1 write that follows — so the epilogue reads the host's advertised
/// capabilities and skips the leg as a fact about the server rather than a failure.
///
/// A host that could NOT be asked (`reached == false`) is deliberately not skipped: that is a
/// transient outage, and silently dropping the escrow leg because the network blinked would
/// quietly downgrade a Custos account's recovery posture. The deposit is attempted, and its own
/// failure is retryable.
async fn host_offers_escrow(pds: &PdsClient, did: &str) -> Result<bool, ShareRecoveryError> {
    let current = fetch_current_state(pds, did).await?;
    let Some(pds_url) = current
        .services
        .get("atproto_pds")
        .map(|service| service.endpoint.clone())
        .filter(|endpoint| !endpoint.is_empty())
    else {
        return Ok(false);
    };
    let capabilities = crate::pds_capabilities::probe(pds, &pds_url).await;
    Ok(!capabilities.reached || capabilities.escrow())
}

/// A usable full-access session for the epilogue's escrow deposit: a persisted
/// record with a live access token, else a fresh device-key sovereign login (the new
/// device key is a current rotation key the moment the re-anchor op lands, so the
/// recovered wallet authenticates passwordlessly).
async fn ensure_session(
    core: &crate::oauth::Core,
    did: &str,
) -> Result<(String, String), ShareRecoveryError> {
    let now = u64::try_from(core.unix_timestamp()).unwrap_or(0);
    if let Ok(Some(record)) = core.identities().load_oauth_tokens(did) {
        if record
            .access_expires_at
            .is_some_and(|exp| exp > now.saturating_add(60))
        {
            return Ok((record.pds_url, record.access_jwt));
        }
    }
    sovereign_session::sovereign_login(core, did.to_string())
        .await
        .map_err(|e| ShareRecoveryError::SessionFailed {
            message: e.to_string(),
        })?;
    let record = core
        .identities()
        .load_oauth_tokens(did)
        .map_err(SharedFailure::from)?
        .ok_or_else(|| ShareRecoveryError::SessionFailed {
            message: "sovereign login succeeded but no session was persisted".to_string(),
        })?;
    Ok((record.pds_url, record.access_jwt))
}

async fn deposit_escrow_share(
    pds: &PdsClient,
    pds_url: &str,
    access_jwt: &str,
    share2: &str,
) -> Result<(), ShareRecoveryError> {
    let url = format!("{}/v1/recovery/escrow-share", pds_url.trim_end_matches('/'));
    let response = pds
        .client()
        .put(url)
        .bearer_auth(access_jwt)
        .json(&serde_json::json!({ "share": share2 }))
        .send()
        .await
        .map_err(|e| {
            ShareRecoveryError::Shared(SharedFailure::NetworkError {
                message: e.to_string(),
            })
        })?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(ShareRecoveryError::EscrowDepositFailed {
            message: format!("escrow deposit returned HTTP {}", status.as_u16()),
        })
    }
}

/// Teardown gate for the recovered wallet's backup: verifies the NEW Share 1 is
/// durably in its slot, then destroys the epilogue record (the new seed material's
/// last transient home) and the in-memory ceremony session. Idempotent.
pub async fn confirm_recovery_backup(state: &crate::oauth::Core) -> Result<(), ShareBackupError> {
    confirm_backup_core(state, &state.share_recovery_state).await
}

pub async fn confirm_backup_core(
    core: &crate::oauth::Core,
    slot: &StateSlot,
) -> Result<(), ShareBackupError> {
    let record = match load_epilogue(core) {
        Ok(Some(record)) => record,
        // Already confirmed (or never staged) — nothing to tear down.
        Ok(None) => {
            *slot.lock().await = None;
            return Ok(());
        }
        Err(_) => return Err(ShareBackupError::KeychainError),
    };
    match crate::rekey::load_share1(core, &record.did) {
        Ok(bytes) if bytes == record.share1.as_bytes() => {}
        Ok(_) => return Err(ShareBackupError::ShareNotStored),
        // A missing slot means the durable write never landed; an operational Keychain
        // failure (e.g. a locked device) is not evidence the share is absent — surface it
        // as retryable rather than the misleading "not saved yet" (mirrors confirm_share_backup).
        Err(ref e) if crate::keystore::is_not_found(e) => {
            return Err(ShareBackupError::ShareNotStored)
        }
        Err(_) => return Err(ShareBackupError::KeychainError),
    }
    match core.keys().delete_item(EPILOGUE_ACCOUNT) {
        Ok(()) => {}
        Err(e) if crate::keystore::is_not_found(&e) => {}
        Err(_) => return Err(ShareBackupError::KeychainError),
    }
    *slot.lock().await = None;
    Ok(())
}

/// Error returned by `confirm_share_backup`.
#[derive(Debug, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ShareBackupError {
    /// Share 1 is not present in its durable Keychain slot — the staging material must
    /// not be destroyed while it is the only home of the seed.
    #[error("recovery share 1 is not durably stored")]
    ShareNotStored,
    #[error("keychain operation failed")]
    KeychainError,
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::MockServer;

    const DID: &str = "did:plc:recoverytest0123456789ab";

    /// Generate a real 2-of-3 split plus the recovery key its seed derives.
    fn make_split(set_id: u32) -> ([crypto::ShareEnvelope; 3], String) {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(seed.as_mut()).unwrap();
        let envelopes = crypto::split_secret_into_envelopes(&seed, set_id).unwrap();
        let keypair = crypto::derive_recovery_keypair(&seed).unwrap();
        (envelopes, keypair.key_id.0)
    }

    /// A `Core` over `core`'s fakes, talking to `pds`, with a ceremony already started for `did`.
    fn fresh_slot(
        core: &crate::oauth::Core,
        pds: &PdsClient,
        did: &str,
        pds_url: Option<String>,
    ) -> crate::oauth::Core {
        let slot = core.with_pds_client(pds.clone());
        *slot.share_recovery_state.try_lock().unwrap() = Some(ShareRecoveryState {
            did: did.to_string(),
            handle: Some("alice.example.com".to_string()),
            pds_url,
            shares: Vec::new(),
            verified: None,
        });
        slot
    }

    async fn push_share(slot: &crate::oauth::Core, env: &crypto::ShareEnvelope) {
        add_recovery_share(slot, env.encode_share().to_string())
            .await
            .unwrap();
    }

    fn audit_log_json(rotation_keys: &[&str], pds_endpoint: &str, prev_cid: &str) -> String {
        serde_json::json!([{
            "did": DID,
            "cid": prev_cid,
            "createdAt": "2026-07-01T00:00:00.000Z",
            "nullified": false,
            "operation": {
                "type": "plc_operation",
                "rotationKeys": rotation_keys,
                "alsoKnownAs": ["at://alice.example.com"],
                "verificationMethods": { "atproto": "did:key:zPdsSigning" },
                "services": {
                    "atproto_pds": {
                        "type": "AtprotoPersonalDataServer",
                        "endpoint": pds_endpoint
                    }
                }
            }
        }])
        .to_string()
    }

    // ── Share 1 auto-load: which slot answers ─────────────────────────────────

    /// The synchronizable slot is the only one that can be present on a replacement device,
    /// so it must win over a device-local slot of the same name whenever both exist.
    #[test]
    fn auto_load_prefers_the_synchronizable_slot() {
        let core = &crate::test_support::core();
        let (synced, _) = make_split(0xAAAA_AAAA);
        let (local, _) = make_split(0xBBBB_BBBB);
        let account = crate::rekey::recovery_share1_account(DID);

        core.keys()
            .store_item(&account, local[0].encode_share().as_bytes())
            .unwrap();
        core.keys()
            .store_item_synced(&account, synced[0].encode_share().as_bytes())
            .unwrap();

        assert_eq!(
            auto_load_share1(core, DID).unwrap().set_id(),
            synced[0].set_id()
        );
    }

    /// The lower tiers still answer on the device that holds them: a device-local slot when
    /// the backfill has not run, and the deprecated app-global slot for a pre-unification
    /// identity. A damaged higher tier must not shadow a good lower one.
    #[test]
    fn auto_load_falls_through_to_local_then_global() {
        let core = &crate::test_support::core();
        let (local, _) = make_split(0xCCCC_CCCC);
        let (global, _) = make_split(0xDDDD_DDDD);
        let account = crate::rekey::recovery_share1_account(DID);

        core.keys()
            .store_item(RECOVERY_SHARE1_ACCOUNT, global[0].encode_share().as_bytes())
            .unwrap();
        assert_eq!(
            auto_load_share1(core, DID).unwrap().set_id(),
            global[0].set_id()
        );

        core.keys()
            .store_item(&account, local[0].encode_share().as_bytes())
            .unwrap();
        assert_eq!(
            auto_load_share1(core, DID).unwrap().set_id(),
            local[0].set_id()
        );

        // A synchronizable slot holding unusable bytes falls through rather than blocking.
        core.keys()
            .store_item_synced(&account, b"NOTANENVELOPE")
            .unwrap();
        assert_eq!(
            auto_load_share1(core, DID).unwrap().set_id(),
            local[0].set_id()
        );
    }

    /// Nothing anywhere, or a Share 2/3 envelope in the slot, reads as "not loaded" — the
    /// ceremony falls back to manual entry rather than seeding a wrong share.
    #[test]
    fn auto_load_reports_nothing_when_no_slot_holds_a_share1_envelope() {
        let core = &crate::test_support::core();
        assert!(auto_load_share1(core, DID).is_none());

        let (set, _) = make_split(0xEEEE_EEEE);
        core.keys()
            .store_item_synced(
                &crate::rekey::recovery_share1_account(DID),
                set[1].encode_share().as_bytes(),
            )
            .unwrap();
        assert!(auto_load_share1(core, DID).is_none());
    }

    // ── Share collection: distinct, human-legible failures before any combine ──

    #[tokio::test]
    async fn add_share_surfaces_checksum_set_mismatch_and_duplicate_distinctly() {
        let core = &crate::test_support::core();
        let (set_a, _) = make_split(0x1111_1111);
        let (set_b, _) = make_split(0x2222_2222);
        let slot = fresh_slot(core, core.pds_client(), DID, None);

        // Word-phrase entry works and reports metadata.
        let collected = add_recovery_share(&slot, set_a[2].encode_share_words().to_string())
            .await
            .unwrap();
        assert_eq!(collected.index, 3);
        assert_eq!(collected.set_id, 0x1111_1111);

        // A corrupted share fails the checksum — distinct from a format error. Flip a
        // character in the payload region (char 20 ≈ byte 12): the leading character
        // encodes the version byte, whose corruption is a ShareVersion error instead.
        let share1 = set_a[0].encode_share();
        let flipped = if &share1[20..21] == "A" { "B" } else { "A" };
        let mut corrupt = share1.to_string();
        corrupt.replace_range(20..21, flipped);
        assert!(matches!(
            add_recovery_share(&slot, corrupt.clone()).await,
            Err(ShareRecoveryError::ShareChecksum)
        ));

        // Garbage is a format error, not a checksum error.
        assert!(matches!(
            add_recovery_share(&slot, "not-a-share".to_string()).await,
            Err(ShareRecoveryError::ShareFormat { .. })
        ));

        // A share from another split generation is a set mismatch, named by set_id.
        match add_recovery_share(&slot, set_b[0].encode_share().to_string()).await {
            Err(ShareRecoveryError::ShareSetMismatch {
                expected_set_id,
                got_set_id,
            }) => {
                assert_eq!(expected_set_id, 0x1111_1111);
                assert_eq!(got_set_id, 0x2222_2222);
            }
            other => panic!("expected ShareSetMismatch, got {other:?}"),
        }

        // The same index twice is a duplicate.
        assert!(matches!(
            add_recovery_share(&slot, set_a[2].encode_share().to_string()).await,
            Err(ShareRecoveryError::DuplicateShare { index: 3 })
        ));
    }

    // ── Verification against the authoritative doc ─────────────────────────────

    #[tokio::test]
    async fn verify_accepts_matching_shares_and_rejects_foreign_ones() {
        let core = &crate::test_support::core();
        let (set_a, recovery_key) = make_split(0x3333_3333);

        let plc = MockServer::start();
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit_log_json(
                &["did:key:zOldDevice", recovery_key.as_str(), "did:key:zPds"],
                "https://pds.example.com",
                "bafyprev1",
            ));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        let slot = fresh_slot(core, &pds, DID, None);
        push_share(&slot, &set_a[0]).await;
        push_share(&slot, &set_a[2]).await;

        let verified = verify_recovery_shares(&slot).await.unwrap();
        assert_eq!(verified.recovery_key_id, recovery_key);
        assert_eq!(verified.did, DID);

        // Different shares (a different identity's split) fail the pubkey check
        // loudly, before anything would be signed.
        let (foreign, _) = make_split(0x4444_4444);
        let slot2 = fresh_slot(core, &pds, DID, None);
        push_share(&slot2, &foreign[0]).await;
        push_share(&slot2, &foreign[2]).await;
        assert!(matches!(
            verify_recovery_shares(&slot2).await,
            Err(ShareRecoveryError::SharesDoNotMatchIdentity)
        ));
    }

    #[tokio::test]
    async fn verify_persists_the_delegation_seed_derived_from_the_recovered_seed() {
        let core = &crate::test_support::core();
        let (set_a, recovery_key) = make_split(0x7777_0001);

        let plc = MockServer::start();
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit_log_json(
                &["did:key:zOldDevice", recovery_key.as_str(), "did:key:zPds"],
                "https://pds.example.com",
                "bafyprev1",
            ));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        assert!(!core.identities().is_delegation_provisioned(DID).unwrap());

        let slot = fresh_slot(core, &pds, DID, None);
        push_share(&slot, &set_a[0]).await;
        push_share(&slot, &set_a[2]).await;
        verify_recovery_shares(&slot).await.unwrap();

        // Provisioning is a pure function of the shares the user just supplied.
        let seed = crypto::combine_envelopes(&set_a[0], &set_a[2]).unwrap();
        assert_eq!(
            core.identities()
                .load_delegation_seed(DID)
                .unwrap()
                .unwrap()
                .as_slice(),
            crypto::derive_delegation_seed(&seed).as_slice()
        );

        // Re-verifying the same shares is idempotent, not a conflict.
        let slot2 = fresh_slot(core, &pds, DID, None);
        push_share(&slot2, &set_a[0]).await;
        push_share(&slot2, &set_a[1]).await;
        verify_recovery_shares(&slot2).await.unwrap();
    }

    /// A re-key installs a new recovery seed. Verifying against the *newer* share set
    /// must leave the stored delegation seed alone — it is the root the DID's existing
    /// children were minted from — and must still hand the user their identity back.
    #[tokio::test]
    async fn verify_keeps_the_stored_delegation_seed_when_shares_are_from_a_newer_set() {
        let core = &crate::test_support::core();
        let (set_a, recovery_key) = make_split(0x7777_0002);

        let plc = MockServer::start();
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit_log_json(
                &["did:key:zOldDevice", recovery_key.as_str(), "did:key:zPds"],
                "https://pds.example.com",
                "bafyprev1",
            ));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        let incumbent = [0xab_u8; 32];
        core.identities()
            .store_delegation_seed(DID, &incumbent)
            .unwrap();

        let slot = fresh_slot(core, &pds, DID, None);
        push_share(&slot, &set_a[0]).await;
        push_share(&slot, &set_a[2]).await;
        verify_recovery_shares(&slot)
            .await
            .expect("recovery is never blocked by the conflict");

        assert_eq!(
            core.identities()
                .load_delegation_seed(DID)
                .unwrap()
                .unwrap()
                .as_slice(),
            incumbent
        );
    }

    #[tokio::test]
    async fn verify_requires_two_shares() {
        let core = &crate::test_support::core();
        let pds = crate::pds_client::new_for_test("http://127.0.0.1:1".to_string());
        let (set_a, _) = make_split(1);
        let slot = fresh_slot(core, &pds, DID, None);
        push_share(&slot, &set_a[0]).await;
        assert!(matches!(
            verify_recovery_shares(&slot).await,
            Err(ShareRecoveryError::SharesIncomplete)
        ));
    }

    // ── Escrow release client (assisted path) ──────────────────────────────────

    #[tokio::test]
    async fn release_flow_handles_pending_released_and_unauthorized() {
        let core = &crate::test_support::core();
        let (set_a, _) = make_split(0x5555_5555);
        let custos = MockServer::start();

        // Opening with the OTP enters the pending window.
        let mut pending = custos.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/v1/recovery/release")
                .body_includes("\"otp\"");
            then.status(200).json_body(serde_json::json!({
                "status": "pending",
                "availableAt": "2026-07-19 00:00:00"
            }));
        });

        let pds = crate::pds_client::new_for_test(custos.base_url());
        let slot = fresh_slot(core, &pds, DID, Some(custos.base_url()));
        push_share(&slot, &set_a[0]).await;

        let status = request_escrow_release(&slot, Some("123456".to_string()))
            .await
            .unwrap();
        assert_eq!(status.status, "pending");
        assert_eq!(status.available_at.as_deref(), Some("2026-07-19 00:00:00"));
        assert_eq!(pending.calls(), 1);
        pending.delete();

        // A later poll (no OTP) returns the share, which joins the session.
        let mut released = custos.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/v1/recovery/release");
            then.status(200).json_body(serde_json::json!({
                "status": "released",
                "share": set_a[1].encode_share().to_string()
            }));
        });
        let status = request_escrow_release(&slot, None).await.unwrap();
        assert_eq!(status.status, "released");
        assert_eq!(status.share.as_ref().unwrap().index, 2);
        assert_eq!(released.calls(), 1);
        released.delete();
        {
            let guard = slot.share_recovery_state.lock().await;
            let session = guard.as_ref().unwrap();
            assert_eq!(session.shares.len(), 2);
        }

        // The server's uniform 401 (wrong OTP / cancelled / expired) maps to one
        // typed error — the wallet cannot distinguish, by server design.
        custos.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/v1/recovery/release");
            then.status(401)
                .json_body(serde_json::json!({ "error": "Unauthorized" }));
        });
        assert!(matches!(
            request_escrow_release(&slot, None).await,
            Err(ShareRecoveryError::ReleaseUnauthorized)
        ));
    }

    #[tokio::test]
    async fn released_share_from_wrong_set_is_a_set_mismatch() {
        let core = &crate::test_support::core();
        let (set_a, _) = make_split(0x6666_6666);
        let (set_b, _) = make_split(0x7777_7777);
        let custos = MockServer::start();
        custos.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path("/v1/recovery/release");
            then.status(200).json_body(serde_json::json!({
                "status": "released",
                "share": set_b[1].encode_share().to_string()
            }));
        });
        let pds = crate::pds_client::new_for_test(custos.base_url());
        let slot = fresh_slot(core, &pds, DID, Some(custos.base_url()));
        push_share(&slot, &set_a[0]).await;
        assert!(matches!(
            request_escrow_release(&slot, Some("123456".to_string())).await,
            Err(ShareRecoveryError::ShareSetMismatch { .. })
        ));
    }

    // ── Re-anchor: zero PDS contact, device key takes the root slot ────────────

    #[tokio::test]
    async fn recover_identity_is_zero_custos_and_stages_the_epilogue() {
        let core = &crate::test_support::core();
        let (set_a, recovery_key) = make_split(0x8888_8888);

        // A PDS mock with a catch-all: the sovereign path must never touch it
        // before the epilogue's re-escrow step.
        let custos = MockServer::start();
        // No `when` criteria: matches every request, so `calls()` counts all contact.
        let custos_any = custos.mock(|_when, then| {
            then.status(500);
        });

        let plc = MockServer::start();
        let audit = audit_log_json(
            &["did:key:zLostDevice", recovery_key.as_str(), "did:key:zPds"],
            &custos.base_url(),
            "bafyprev1",
        );
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit.clone());
        });
        let post_op = plc.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{DID}"));
            then.status(200).json_body(serde_json::json!({}));
        });
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/data"));
            then.status(200).json_body(serde_json::json!({
                "did": DID,
                "rotationKeys": ["did:key:zNewDevice", recovery_key, "did:key:zPds"],
                "alsoKnownAs": ["at://alice.example.com"],
                "verificationMethods": {},
                "services": {}
            }));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        let slot = fresh_slot(core, &pds, DID, Some(custos.base_url()));
        push_share(&slot, &set_a[0]).await;
        push_share(&slot, &set_a[2]).await;
        verify_recovery_shares(&slot).await.unwrap();

        let anchor = recover_identity(&slot).await.unwrap();
        assert!(!anchor.already_anchored);
        assert!(anchor.op_cid.is_some());
        assert_eq!(post_op.calls(), 1, "exactly one re-anchor op submitted");
        assert_eq!(
            custos_any.calls(),
            0,
            "the fully sovereign path must make zero PDS requests up to re-escrow"
        );

        // The mandatory rotation epilogue is staged durably before returning.
        let pending = get_pending_recovery_epilogue(core).unwrap().unwrap();
        assert_eq!(pending.did, DID);
        assert!(!pending.op_submitted);
    }

    #[tokio::test]
    async fn recover_identity_retry_after_landed_op_is_idempotent() {
        let core = &crate::test_support::core();
        let (set_a, recovery_key) = make_split(0x9999_9999);

        // Register the identity first so the device key exists and can be read back
        // as the already-anchored rotationKeys[0].
        let store = core.identities();
        store.add_identity(DID).unwrap();
        let device = store.get_or_create_device_key(DID).unwrap();

        let plc = MockServer::start();
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit_log_json(
                &[
                    device.key_id.as_str(),
                    recovery_key.as_str(),
                    "did:key:zPds",
                ],
                "https://pds.example.com",
                "bafyprev2",
            ));
        });
        let post_op = plc.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{DID}"));
            then.status(200).json_body(serde_json::json!({}));
        });
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/data"));
            then.status(200)
                .json_body(serde_json::json!({ "did": DID }));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        let slot = fresh_slot(core, &pds, DID, None);
        push_share(&slot, &set_a[0]).await;
        push_share(&slot, &set_a[2]).await;
        verify_recovery_shares(&slot).await.unwrap();

        let anchor = recover_identity(&slot).await.unwrap();
        assert!(anchor.already_anchored);
        assert!(anchor.op_cid.is_none());
        assert_eq!(
            post_op.calls(),
            0,
            "an already-landed op is never re-submitted"
        );
    }

    // ── Rotation-key construction ──────────────────────────────────────────────

    #[test]
    fn anchored_rotation_keys_replaces_the_root_slot_only() {
        let current = vec![
            "did:key:zLost".to_string(),
            "did:key:zRecovery".to_string(),
            "did:key:zPds".to_string(),
        ];
        assert_eq!(
            anchored_rotation_keys(&current, "did:key:zNew"),
            vec!["did:key:zNew", "did:key:zRecovery", "did:key:zPds"]
        );
        // A somehow-already-present device key is deduped, not duplicated.
        assert_eq!(
            anchored_rotation_keys(&current, "did:key:zRecovery"),
            vec!["did:key:zRecovery", "did:key:zPds"]
        );
    }

    #[test]
    fn swapped_rotation_keys_replaces_in_place_or_inserts_at_recovery_slot() {
        let current = vec![
            "did:key:zDevice".to_string(),
            "did:key:zOldRecovery".to_string(),
            "did:key:zPds".to_string(),
        ];
        assert_eq!(
            swapped_rotation_keys(&current, "did:key:zOldRecovery", "did:key:zNewRecovery"),
            vec!["did:key:zDevice", "did:key:zNewRecovery", "did:key:zPds"]
        );
        // Old key externally rotated away: install at the recovery slot position.
        let without_old = vec!["did:key:zDevice".to_string(), "did:key:zPds".to_string()];
        assert_eq!(
            swapped_rotation_keys(&without_old, "did:key:zOldRecovery", "did:key:zNewRecovery"),
            vec!["did:key:zDevice", "did:key:zNewRecovery", "did:key:zPds"]
        );
    }

    // ── Epilogue: interruption, resume, escrow deposit, teardown ───────────────

    /// Register the identity + device key and stage an epilogue, returning the plc
    /// mock preloaded with the swap-op surface.
    fn stage_for_epilogue(core: &crate::oauth::Core, recovery_key: &str) -> (MockServer, String) {
        stage_for_epilogue_hosted_at(core, recovery_key, None)
    }

    /// Stage an epilogue whose DID document points at `host` (default: the plc mock itself,
    /// which answers no `describeServer` — so the capability probe reports "could not ask" and
    /// the escrow leg is attempted, the historical behavior — and, unlike a public hostname,
    /// resolves nothing over the network).
    fn stage_for_epilogue_hosted_at(
        core: &crate::oauth::Core,
        recovery_key: &str,
        host: Option<&str>,
    ) -> (MockServer, String) {
        crate::pds_capabilities::clear_for_test();
        let store = core.identities();
        store.add_identity(DID).unwrap();
        let device = store.get_or_create_device_key(DID).unwrap();
        stage_epilogue(core, DID, recovery_key).unwrap();

        let plc = MockServer::start();
        let audit = audit_log_json(
            &[device.key_id.as_str(), recovery_key, "did:key:zPds"],
            host.unwrap_or(&plc.base_url()),
            "bafyprev3",
        );
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/log/audit"));
            then.status(200).body(audit);
        });
        plc.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path(format!("/{DID}/data"));
            then.status(200)
                .json_body(serde_json::json!({ "did": DID }));
        });
        (plc, device.key_id)
    }

    #[tokio::test]
    async fn interrupted_epilogue_resumes_without_resubmitting_or_regenerating() {
        let core = &crate::test_support::core();
        let (_, old_recovery_key) = make_split(0xaaaa_aaaa);
        let (plc, _) = stage_for_epilogue(core, &old_recovery_key);
        let post_op = plc.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{DID}"));
            then.status(200).json_body(serde_json::json!({}));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        let staged_before = load_epilogue(core).unwrap().unwrap();
        let new_key_before = staged_before.new_recovery_key_id.clone();
        let share1_before = staged_before.share1.clone();

        // First run: the swap op lands, then the escrow step fails (no session and
        // no reachable PDS) — the interruption case.
        let err = run_recovery_epilogue(&core.with_pds_client(pds.clone()), Some(false))
            .await
            .unwrap_err();
        assert!(matches!(err, ShareRecoveryError::SessionFailed { .. }));
        assert_eq!(post_op.calls(), 1);
        let pending = get_pending_recovery_epilogue(core).unwrap().unwrap();
        assert!(pending.op_submitted, "swap-op progress must be durable");
        assert!(!pending.share1_written);

        // Resume (as after an app restart): same record, no re-submit, no
        // regeneration — and the user may explicitly skip escrow.
        let result = run_recovery_epilogue(&core.with_pds_client(pds.clone()), Some(true))
            .await
            .unwrap();
        assert!(result.escrow_skipped);
        assert!(!result.escrow_deposited);
        assert!(!result.share3_words.is_empty());
        assert_eq!(post_op.calls(), 1, "resume must not re-submit the swap op");

        let staged_after = load_epilogue(core).unwrap().unwrap();
        assert_eq!(
            staged_after.new_recovery_key_id, new_key_before,
            "resume must reuse the staged share set, not regenerate"
        );
        assert_eq!(staged_after.share1, share1_before);

        // The new Share 1 reached the per-DID slot in the iCloud-synchronizable store — the
        // only store that can carry it to a replacement device — and the teardown verifies it.
        assert_eq!(
            crate::rekey::read_share1_synced(core, DID).unwrap(),
            share1_before.as_bytes()
        );
        assert!(
            core.keys()
                .get_item(&crate::rekey::recovery_share1_account(DID))
                .is_err_and(|e| crate::keystore::is_not_found(&e)),
            "the epilogue writes the synchronizable slot, not the device-local one"
        );
        let slot = fresh_slot(core, &pds, DID, None);
        confirm_backup_core(core, &slot.share_recovery_state)
            .await
            .unwrap();
        assert!(get_pending_recovery_epilogue(core).unwrap().is_none());
        // Idempotent re-confirm.
        confirm_backup_core(core, &slot.share_recovery_state)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn epilogue_deposits_new_share2_over_the_stored_session() {
        let core = &crate::test_support::core();
        let (_, old_recovery_key) = make_split(0xbbbb_bbbb);
        let (plc, _) = stage_for_epilogue(core, &old_recovery_key);
        plc.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{DID}"));
            then.status(200).json_body(serde_json::json!({}));
        });
        let pds = crate::pds_client::new_for_test(plc.base_url());

        // A persisted sovereign session pointing at the PDS mock (the restart-resume
        // seam: the epilogue reuses it instead of re-minting).
        let custos = MockServer::start();
        let record = crate::identity_store::SovereignTokenRecord {
            version: crate::identity_store::SovereignTokenRecord::VERSION,
            access_jwt: "test-access".to_string(),
            refresh_jwt: "test-refresh".to_string(),
            pds_url: custos.base_url(),
            server_did: "did:web:custos.test".to_string(),
            access_expires_at: Some(u64::MAX),
            refresh_expires_at: Some(u64::MAX),
            stored_at: 0,
        };
        core.identities().store_oauth_tokens(DID, &record).unwrap();

        let staged = load_epilogue(core).unwrap().unwrap();
        let share2 = staged.share2.clone();
        let deposit = custos.mock(move |when, then| {
            when.method(httpmock::Method::PUT)
                .path("/v1/recovery/escrow-share")
                .header("authorization", "Bearer test-access")
                .body_includes(&share2);
            then.status(200)
                .json_body(serde_json::json!({ "status": "deposited" }));
        });

        let result = run_recovery_epilogue(&core.with_pds_client(pds.clone()), Some(false))
            .await
            .unwrap();
        assert!(result.escrow_deposited);
        assert!(!result.escrow_skipped);
        assert_eq!(deposit.calls(), 1, "the NEW Share 2 must be re-escrowed");
    }

    /// A self-held identity on a spec-compliant non-Custos host has no escrow route. The
    /// epilogue must read that off the host's advertised capabilities and skip the leg as a
    /// fact — not attempt a deposit that fails and strands the resumable record short of the
    /// Share 1 write.
    #[tokio::test]
    async fn epilogue_skips_reescrow_on_a_host_without_the_escrow_capability() {
        let core = &crate::test_support::core();
        let host = MockServer::start();
        let describe = host.mock(|when, then| {
            when.method(httpmock::Method::GET)
                .path("/xrpc/com.atproto.server.describeServer");
            // A strictly spec-conformant answer: no `custos` object at all.
            then.status(200).json_body(serde_json::json!({
                "did": "did:web:foreign.example",
                "availableUserDomains": [".foreign.example"],
            }));
        });

        let (_, old_recovery_key) = make_split(0xcccc_cccc);
        let (plc, _) =
            stage_for_epilogue_hosted_at(core, &old_recovery_key, Some(&host.base_url()));
        plc.mock(|when, then| {
            when.method(httpmock::Method::POST).path(format!("/{DID}"));
            then.status(200).json_body(serde_json::json!({}));
        });
        // A live, unexpired session record exists — so the skip is decided by the host's
        // capabilities, not by the absence of a session to deposit with.
        core.identities()
            .store_oauth_tokens(
                DID,
                &crate::identity_store::SovereignTokenRecord {
                    version: crate::identity_store::SovereignTokenRecord::VERSION,
                    access_jwt: "test-access".to_string(),
                    refresh_jwt: "test-refresh".to_string(),
                    pds_url: host.base_url(),
                    server_did: "did:web:foreign.example".to_string(),
                    access_expires_at: Some(u64::MAX),
                    refresh_expires_at: Some(u64::MAX),
                    stored_at: 0,
                },
            )
            .unwrap();

        let result = run_recovery_epilogue(
            &core.with_pds_client(crate::pds_client::new_for_test(plc.base_url())),
            Some(false),
        )
        .await
        .unwrap();
        assert!(result.escrow_skipped, "no escrow route means no escrow leg");
        assert!(!result.escrow_deposited);
        assert!(describe.calls() >= 1, "the host must actually be asked");

        // The skip is not a stall: the epilogue ran to completion and Share 1 is durable, so
        // the recovered identity ends fully re-anchored on shares it holds itself.
        assert!(!result.share3_words.is_empty());
        assert!(!crate::rekey::read_share1_synced(core, DID)
            .unwrap()
            .is_empty());
    }

    /// Recovering on a phone that already tracks the identity: the anchor signed by the
    /// recovery key is expected, the hostile operation that prompted the recovery is not.
    #[tokio::test]
    async fn the_recovery_anchor_is_expected_but_an_earlier_change_alarms() {
        use crate::plc_history::{PlcHistory, PlcKey};
        let core = &crate::test_support::core();
        let did = "did:plc:anchored";
        let (device, host) = (PlcKey::device(core, did), PlcKey::generate());
        let recovery = PlcKey::generate();
        let mut history = PlcHistory::new(did);
        history.push(&[&device, &recovery, &host], "a.test", &device);
        crate::plc_monitor::absorb_log(core, did, &history.json(), &[]);
        let hostile = history.push(&[&host, &recovery], "a.test", &host);
        history.push(&[&device, &recovery, &host], "a.test", &recovery);

        let (_server, core) = history.serve(core);
        refresh_identity_cache(&core, did, &recovery.id)
            .await
            .expect("refresh");

        let alerts = core.identities().get_plc_alerts(did).unwrap().unwrap();
        let alerts: Vec<serde_json::Value> = serde_json::from_str(&alerts).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["cid"], hostile);
    }
}
