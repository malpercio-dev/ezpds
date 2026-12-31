// pattern: Mixed (Functional Core types + Imperative Shell commands)

//! The recovery override: a counter-operation that undoes an unauthorized PLC op inside
//! plc.directory's 72-hour recovery window. Types and the fork-point/diff logic are
//! Functional Core; the build/submit commands are Imperative Shell.
//!
//! `build_recovery_override` fetches the audit log, identifies the fork point
//! ([`find_fork_point`] — the nearest earlier live operation that isn't itself an open alarm,
//! so several chained unauthorized ops are all undone), builds a counter-op restoring that
//! operation's state with `prev` at its CID (so submission nullifies everything after the
//! fork), and signs it with the per-DID device key.
//!
//! The directory accepts a counter-op only from a key ranked above the one that signed the
//! first operation it undoes, and only within 72 hours of that operation. Both are read from
//! the log and checked before signing; if the signer can't be determined, nothing is signed.
//!
//! `submit_recovery_override` POSTs the signed op to plc.directory and updates the cached
//! audit log and DID document. There is no separate pre-sign allowlist guard here: the
//! counter-op's contents are the fork point's state, whose recomputed CID must match the
//! `prev` being signed. So a false log can't get other contents signed onto a real operation:
//! that is the mutation bound an allowlist would otherwise assert. The Tauri commands are `build_recovery_override_cmd` /
//! `submit_recovery_override_cmd`; [`RecoveryState`] `{ did, signed_op }` rides
//! `Core.recovery_state` between them (`tokio::sync::Mutex`, held across `.await`).
//!
//! The window (`RECOVERY_WINDOW_HOURS` = 72, computed locally with `chrono` from the
//! unauthorized op's `created_at`) is *enforced* by plc.directory; the local check exists
//! to fail early with `RecoveryWindowExpired`. The frontend mirrors it as
//! `RECOVERY_WINDOW_MS` in `deadline.ts`.
//!
//! [`RecoveryError`] serializes as `{ code: "SCREAMING_SNAKE_CASE" }` and
//! [`SignedRecoveryOp`] as camelCase; TypeScript counterparts must match.

use crate::claim::{ChangeType, ClaimResult, OpDiff, ServiceChange};
use crate::identity_store::PerDidSignError;
use chrono::{DateTime, Duration, Utc};
use crypto::{AuditEntry, DidKeyUri, PlcService};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Result of building a recovery override operation.
/// Mirrors `VerifiedClaimOp` from `claim.rs` but without `warnings`.
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SignedRecoveryOp {
    /// Human-readable diff of what the recovery operation changes.
    pub diff: OpDiff,
    /// What it changes that `diff` doesn't cover.
    #[serde(flatten)]
    pub details: ChangeDetails,
    /// The signed PLC operation JSON, ready to POST to plc.directory.
    pub signed_op: serde_json::Value,
}

/// The parts of an operation's before/after that [`OpDiff`] has no field for.
#[derive(Debug, Default, PartialEq, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ChangeDetails {
    /// The handle, if it changes.
    pub handle_change: Option<ValueChange>,
    /// Verification methods (the signing key among them) that change.
    pub changed_verification_methods: Vec<ValueChange>,
    /// Rotation keys present before and after swap rank.
    pub key_order_changed: bool,
}

/// One value before and after. `None` means absent.
#[derive(Debug, PartialEq, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ValueChange {
    pub id: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

/// State for a pending recovery override, held between build and submit.
#[derive(Debug, Clone)]
pub struct RecoveryState {
    /// The DID being recovered.
    pub did: String,
    /// The signed PLC operation, ready for submission.
    pub signed_op: serde_json::Value,
}

/// Errors from recovery override operations.
///
/// Every `message` field here is a wrapped diagnostic chain — diagnostic only (ADR-0031). The
/// screen keys on `code` for its sentence and may show `message` in its subordinate detail slot.
#[derive(Debug, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoveryError {
    #[error("Recovery window has expired (72 hours elapsed)")]
    RecoveryWindowExpired,
    #[error("Signing failed: {message}")]
    SigningFailed { message: String },
    #[error("PLC directory error: {message}")]
    PlcDirectoryError { message: String },
    #[error("Network error: {message}")]
    NetworkError { message: String },
    #[error("Identity not found: {message}")]
    IdentityNotFound { message: String },
    #[error("No unauthorized changes found for the given CID")]
    UnauthorizedChangeNotFound,
    /// Undoing this change also undoes an earlier one, whose window has closed.
    #[error("The recovery window of an earlier unauthorized change has expired")]
    EarlierChangeExpired,
    /// The directory would refuse the override: this device's key doesn't rank above the signer's.
    #[error("This device's key does not outrank the key that signed the change")]
    DeviceKeyOutranked,
    /// The log doesn't show what to restore or who signed the change, so nothing was signed.
    #[error("Cannot determine how to undo the change: {message}")]
    UndoUndetermined { message: String },
}

/// Where an override forks the log.
#[derive(Debug)]
pub struct ForkPoint<'a> {
    /// The operation to go back to. Its CID becomes the counter-op's `prev`.
    pub entry: &'a AuditEntry,
    /// The state to restore, as read from `entry`.
    pub state: crypto::VerifiedPlcOp,
    /// The earliest operation the override undoes: the one the directory judges it against.
    pub first_undone: &'a AuditEntry,
}

/// Identifies the fork point: the nearest live operation before the disputed one that isn't an
/// open alarm (`open_alarms`, by CID). Refuses unless the device key outranks, in the fork
/// point's `rotationKeys`, the signer of the first operation being undone.
pub fn find_fork_point<'a>(
    audit_log: &'a [AuditEntry],
    disputed_cid: &str,
    open_alarms: &[String],
    device_key: &DidKeyUri,
) -> Result<ForkPoint<'a>, RecoveryError> {
    let undetermined = |message: &str| RecoveryError::UndoUndetermined {
        message: message.to_string(),
    };
    // Nullified operations are no part of the chain: each live one builds on the live one before.
    let live: Vec<&AuditEntry> = audit_log.iter().filter(|e| !e.nullified).collect();
    let disputed = live
        .iter()
        .position(|e| e.cid == disputed_cid)
        .ok_or(RecoveryError::UnauthorizedChangeNotFound)?;
    let fork = live[..disputed]
        .iter()
        .rposition(|e| !open_alarms.contains(&e.cid))
        .ok_or_else(|| undetermined("no accepted operation before the change"))?;
    let (entry, first_undone) = (live[fork], live[fork + 1]);

    let state = read_operation(&live, fork)
        .map_err(|e| undetermined(&format!("could not read the operation to go back to: {e}")))?;

    let signer = crate::plc_monitor::signer_rank(first_undone, &state.rotation_keys)
        .ok_or_else(|| undetermined("could not tell which key signed the change"))?;
    match state.rotation_keys.iter().position(|k| *k == device_key.0) {
        Some(device) if device < signer => Ok(ForkPoint {
            entry,
            state,
            first_undone,
        }),
        _ => Err(RecoveryError::DeviceKeyOutranked),
    }
}

/// The state set by the operation at `index` of a log's `live` operations, checked: signed by a key
/// the one before lists, and served under its own CID.
pub(crate) fn read_operation(
    live: &[&AuditEntry],
    index: usize,
) -> Result<crypto::VerifiedPlcOp, String> {
    // Only the identity's first operation is signed by a key it lists itself.
    let signers: Vec<DidKeyUri> = rotation_keys(live[index.saturating_sub(1)])
        .into_iter()
        .map(DidKeyUri)
        .collect();
    let state = crypto::verify_plc_operation(&live[index].operation.to_string(), &signers)
        .map_err(|e| e.to_string())?;
    if state.cid != live[index].cid {
        return Err("it does not match its CID".to_string());
    }
    Ok(state)
}

/// An operation's rotation keys, highest rank first. The legacy `create` genesis names its two
/// in separate fields; the directory ranks them in this order.
fn rotation_keys(entry: &AuditEntry) -> Vec<String> {
    let op = &entry.operation;
    let keys = match op["rotationKeys"].as_array() {
        Some(keys) => keys.iter().collect(),
        None => vec![&op["recoveryKey"], &op["signingKey"]],
    };
    keys.into_iter()
        .filter_map(|k| k.as_str().map(String::from))
        .collect()
}

const RECOVERY_WINDOW_HOURS: i64 = 72;

/// The state of a single PLC operation, as a diff compares it.
#[derive(Default)]
pub struct OpState {
    pub rotation_keys: Vec<String>,
    pub services: BTreeMap<String, PlcService>,
    pub also_known_as: Vec<String>,
    pub verification_methods: BTreeMap<String, String>,
}

impl From<crypto::VerifiedPlcOp> for OpState {
    fn from(op: crypto::VerifiedPlcOp) -> Self {
        Self {
            rotation_keys: op.rotation_keys,
            services: op.services,
            also_known_as: op.also_known_as,
            verification_methods: op.verification_methods,
        }
    }
}

/// Reads the current (unauthorized) state from the tip of the audit log.
///
/// A recovery counter-op has `prev` pointing at the fork point, so submitting it
/// nullifies every operation after the fork — the state the user is actually
/// living with, and the honest "before" for the diff, is the latest non-nullified
/// entry (the tip), not just the single flagged operation.
///
/// This is display-only (the signed op is built independently from the fork-point
/// state), so malformed fields degrade to empty rather than failing the recovery.
pub fn current_state_from_audit_log(audit_log: &[AuditEntry]) -> OpState {
    let Some(tip) = audit_log.iter().rev().find(|e| !e.nullified) else {
        return OpState::default();
    };
    fn field<T: serde::de::DeserializeOwned + Default>(tip: &AuditEntry, name: &str) -> T {
        serde_json::from_value(tip.operation[name].clone()).unwrap_or_default()
    }

    OpState {
        rotation_keys: field(tip, "rotationKeys"),
        services: field(tip, "services"),
        also_known_as: field(tip, "alsoKnownAs"),
        verification_methods: field(tip, "verificationMethods"),
    }
}

/// Computes a true before/after diff between the current unauthorized state and
/// the fork-point state that the recovery operation restores.
///
/// The diff is expressed from the current state's perspective: a key present in
/// the fork point but missing now is `added` (the recovery restores it), a key
/// present now but not in the fork point is `removed` (the recovery drops the
/// attacker's key), and a service is reported only when it is genuinely added,
/// removed, or its endpoint changes — unchanged services are omitted.
///
/// [`crate::change_confirmation`] uses it the other way round, with the state before an
/// unrecognised operation as `current` and the operation itself as `fork_point_state`.
///
/// `current`: the current (unauthorized) state, from the tip of the audit log
/// `fork_point_state`: the VerifiedPlcOp at the fork point (state to restore)
/// `fork_point_cid`: the CID of the fork point operation (becomes `prev` in counter-op)
pub fn build_op_diff(
    current: &OpState,
    fork_point_state: &crypto::VerifiedPlcOp,
    fork_point_cid: &str,
) -> OpDiff {
    let current_keys: BTreeSet<&String> = current.rotation_keys.iter().collect();
    let restored_keys: BTreeSet<&String> = fork_point_state.rotation_keys.iter().collect();

    // Restored but not currently present → the recovery adds it back.
    let added_keys = fork_point_state
        .rotation_keys
        .iter()
        .filter(|k| !current_keys.contains(*k))
        .cloned()
        .collect();
    // Currently present but not in the fork point → the recovery removes it.
    let removed_keys = current
        .rotation_keys
        .iter()
        .filter(|k| !restored_keys.contains(*k))
        .cloned()
        .collect();

    // Walk the union of service IDs so we catch additions, removals, and endpoint
    // changes; a service with an identical endpoint on both sides is unchanged and
    // dropped from the diff.
    let service_ids: BTreeSet<&String> = current
        .services
        .keys()
        .chain(fork_point_state.services.keys())
        .collect();
    let changed_services = service_ids
        .into_iter()
        .filter_map(|id| {
            let old = current.services.get(id).map(|s| s.endpoint.clone());
            let new = fork_point_state
                .services
                .get(id)
                .map(|s| s.endpoint.clone());
            let change_type = match (&old, &new) {
                (Some(o), Some(n)) if o == n => return None, // unchanged
                (Some(_), Some(_)) => ChangeType::Modified,
                (None, Some(_)) => ChangeType::Added,
                (Some(_), None) => ChangeType::Removed,
                (None, None) => return None, // unreachable: id came from a key set
            };
            Some(ServiceChange {
                id: id.clone(),
                change_type,
                old_endpoint: old,
                new_endpoint: new,
            })
        })
        .collect();

    OpDiff {
        added_keys,
        removed_keys,
        changed_services,
        prev_cid: Some(fork_point_cid.to_string()),
    }
}

/// The rest of the before/after: handle, verification methods and rotation-key order.
pub fn change_details(
    current: &OpState,
    fork_point_state: &crypto::VerifiedPlcOp,
) -> ChangeDetails {
    let change = |id: &str, old: Option<String>, new: Option<String>| {
        (old != new).then(|| ValueChange {
            id: id.to_string(),
            old,
            new,
        })
    };
    let handle = |aka: &[String]| {
        let names: Vec<&str> = aka
            .iter()
            .map(|a| a.strip_prefix("at://").unwrap_or(a))
            .collect();
        (!names.is_empty()).then(|| names.join(", "))
    };
    let (old_methods, new_methods) = (
        &current.verification_methods,
        &fork_point_state.verification_methods,
    );
    let ids: BTreeSet<&String> = old_methods.keys().chain(new_methods.keys()).collect();
    let (old_keys, new_keys) = (&current.rotation_keys, &fork_point_state.rotation_keys);

    ChangeDetails {
        handle_change: change(
            "handle",
            handle(&current.also_known_as),
            handle(&fork_point_state.also_known_as),
        ),
        changed_verification_methods: ids
            .into_iter()
            .filter_map(|id| {
                change(
                    id,
                    old_methods.get(id).cloned(),
                    new_methods.get(id).cloned(),
                )
            })
            .collect(),
        key_order_changed: old_keys
            .iter()
            .filter(|k| new_keys.contains(k))
            .ne(new_keys.iter().filter(|k| old_keys.contains(k))),
    }
}

/// Checks whether the 72-hour recovery window is still open for an unauthorized operation.
///
/// Returns `Ok(())` if recovery is still possible, or `Err(RecoveryWindowExpired)` if
/// the 72-hour deadline has passed.
pub fn check_recovery_window(
    core: &crate::oauth::Core,
    unauthorized_op_created_at: &str,
) -> Result<(), RecoveryError> {
    let op_time = DateTime::parse_from_rfc3339(unauthorized_op_created_at)
        .map_err(|e| RecoveryError::SigningFailed {
            message: format!("Failed to parse operation timestamp: {e}"),
        })?
        .with_timezone(&Utc);

    let deadline = op_time + Duration::hours(RECOVERY_WINDOW_HOURS);

    if core.utc_now() > deadline {
        return Err(RecoveryError::RecoveryWindowExpired);
    }

    Ok(())
}

/// Builds a signed recovery override operation.
///
/// Fetches the full audit log, identifies the fork point ([`find_fork_point`]), builds a PLC
/// rotation op that restores its state, and signs it with the per-DID device key.
pub async fn build_recovery_override(
    core: &crate::oauth::Core,
    did: &str,
    unauthorized_op_cid: &str,
) -> Result<SignedRecoveryOp, RecoveryError> {
    let store = core.identities();

    // 1. Fetch the current full audit log from plc.directory.
    let audit_log_json =
        core.pds_client()
            .fetch_audit_log(did)
            .await
            .map_err(|e| RecoveryError::NetworkError {
                message: format!("Failed to fetch audit log: {e}"),
            })?;

    let audit_log =
        crypto::parse_audit_log(&audit_log_json).map_err(|e| RecoveryError::PlcDirectoryError {
            message: format!("Failed to parse audit log: {e}"),
        })?;

    // 2. Find the unauthorized operation and check the recovery window.
    let unauthorized_entry = audit_log
        .iter()
        .find(|e| e.cid == unauthorized_op_cid)
        .ok_or(RecoveryError::UnauthorizedChangeNotFound)?;

    check_recovery_window(core, &unauthorized_entry.created_at)?;

    // 3. Get the device key for this DID.
    let device_pub =
        store
            .get_or_create_device_key(did)
            .map_err(|e| RecoveryError::IdentityNotFound {
                message: format!("Failed to get device key: {e}"),
            })?;
    let device_key_uri = DidKeyUri(device_pub.key_id.clone());

    // 4. Identify the fork point. The log is classified first, so an unauthorized operation
    //    no sweep has seen yet can't be mistaken for accepted history.
    let open_alarms: Vec<String> = crate::plc_monitor::open_alarms(core, did, &audit_log_json)
        .map_err(|e| RecoveryError::UndoUndetermined {
            message: format!("Failed to classify the audit log: {e}"),
        })?
        .into_iter()
        .map(|c| c.cid)
        .collect();
    let fork = find_fork_point(
        &audit_log,
        unauthorized_op_cid,
        &open_alarms,
        &device_key_uri,
    )?;
    check_recovery_window(core, &fork.first_undone.created_at).map_err(|e| match e {
        RecoveryError::RecoveryWindowExpired => RecoveryError::EarlierChangeExpired,
        other => other,
    })?;

    // 5. Build the counter-operation restoring the fork-point state.
    //    The `prev` field points to the fork point's CID. Diff the current
    //    (unauthorized) tip state against the fork-point state so the UI shows a
    //    true before/after rather than the whole restored state as "added".
    let current_state = current_state_from_audit_log(&audit_log);
    let diff = build_op_diff(&current_state, &fork.state, &fork.entry.cid);
    let details = change_details(&current_state, &fork.state);

    // 6. Sign with the per-DID device key.
    //    On macOS/simulator: read private key bytes from Keychain, sign with P-256.
    //    On real iOS: use Secure Enclave via the app label in Keychain.
    let signed_op = sign_recovery_op(core, did, &fork.entry.cid, &fork.state)?;

    Ok(SignedRecoveryOp {
        diff,
        details,
        signed_op: serde_json::from_str(&signed_op.signed_op_json).map_err(|e| {
            RecoveryError::SigningFailed {
                message: format!("Failed to parse signed op JSON: {e}"),
            }
        })?,
    })
}

/// Signs a recovery operation using the per-DID device key.
///
/// Uses the same `#[cfg]` dispatch pattern as `identity_store.rs`:
/// - macOS/simulator: reads private key bytes from Keychain, creates P-256 signing closure
/// - Real iOS: reads SE app label from Keychain, signs via Secure Enclave
fn sign_recovery_op(
    core: &crate::oauth::Core,
    did: &str,
    prev_cid: &str,
    fork_state: &crypto::VerifiedPlcOp,
) -> Result<crypto::SignedPlcOperation, RecoveryError> {
    let sign_closure =
        crate::identity_store::per_did_sign_closure(core.signer(), did).map_err(|e| match e {
            PerDidSignError::DeviceKeyNotFound { message } => {
                RecoveryError::IdentityNotFound { message }
            }
            other @ (PerDidSignError::DeviceKeyUnusable
            | PerDidSignError::SigningSetupFailed { .. }) => RecoveryError::SigningFailed {
                message: other.to_string(),
            },
        })?;

    crypto::build_did_plc_rotation_op(
        prev_cid,
        fork_state.rotation_keys.clone(),
        fork_state.verification_methods.clone(),
        fork_state.also_known_as.clone(),
        fork_state.services.clone(),
        sign_closure,
    )
    .map_err(|e| RecoveryError::SigningFailed {
        message: format!("Failed to build rotation op: {e}"),
    })
}

/// Submits the pending recovery override operation to plc.directory.
///
/// Reads the signed op from RecoveryState (set by build_recovery_override),
/// POSTs it to plc.directory, and updates the cached PLC audit log.
pub async fn submit_recovery_override(
    core: &crate::oauth::Core,
    did: &str,
    signed_op: &serde_json::Value,
) -> Result<ClaimResult, RecoveryError> {
    let store = core.identities();

    // 1. POST the signed operation to plc.directory.
    core.pds_client()
        .post_plc_operation(did, signed_op)
        .await
        .map_err(|e| RecoveryError::PlcDirectoryError {
            message: format!("PLC directory rejected the operation: {e}"),
        })?;

    // 2. Re-fetch the audit log to update the cache.
    let updated_log =
        core.pds_client()
            .fetch_audit_log(did)
            .await
            .map_err(|e| RecoveryError::NetworkError {
                message: format!("Failed to fetch updated audit log: {e}"),
            })?;

    crate::plc_monitor::absorb_log(core, did, &updated_log, &[]);

    // 3. Re-fetch the DID document (it should now reflect the recovered state).
    // Fetch the PLC *data* document, not the W3C DID document: the per-identity
    // cache expects the PLC shape (`rotationKeys`, `services` map) — the W3C form
    // has neither, and caching it degrades the home card's custody badge to
    // "Unknown".
    let did_doc = core
        .pds_client()
        .fetch_plc_data_document(did)
        .await
        .map_err(|e| RecoveryError::NetworkError {
            message: format!("Failed to fetch DID document: {e}"),
        })?;

    store
        .store_did_doc(did, &serde_json::to_string(&did_doc).unwrap_or_default())
        .map_err(|e| RecoveryError::SigningFailed {
            message: format!("Failed to cache updated DID document in Keychain: {e}"),
        })?;

    Ok(ClaimResult {
        updated_did_doc: did_doc,
    })
}

/// Tauri command: Build a recovery override operation.
///
/// Stores the built operation in RecoveryState for subsequent submission.
pub async fn build_recovery_override_cmd(
    state: &crate::oauth::Core,
    did: String,
    operation_cid: String,
) -> Result<SignedRecoveryOp, RecoveryError> {
    let result = build_recovery_override(state, &did, &operation_cid).await?;

    // Store in RecoveryState for submit_recovery_override_cmd.
    let mut recovery = state.recovery_state.lock().await;
    *recovery = Some(RecoveryState {
        did: did.clone(),
        signed_op: result.signed_op.clone(),
    });

    Ok(result)
}

/// Tauri command: Submit the pending recovery override to plc.directory.
pub async fn submit_recovery_override_cmd(
    state: &crate::oauth::Core,
    did: String,
) -> Result<ClaimResult, RecoveryError> {
    let recovery = state.recovery_state.lock().await;
    let recovery_state = recovery.as_ref().ok_or(RecoveryError::SigningFailed {
        message: "No pending recovery operation. Call build_recovery_override first.".to_string(),
    })?;

    if recovery_state.did != did {
        return Err(RecoveryError::SigningFailed {
            message: format!(
                "Recovery state DID mismatch: expected {}, got {}",
                recovery_state.did, did
            ),
        });
    }

    let signed_op = recovery_state.signed_op.clone();
    drop(recovery); // Release lock before network calls.

    let result = submit_recovery_override(state, &did, &signed_op).await?;

    // Clear recovery state on success.
    let mut recovery = state.recovery_state.lock().await;
    *recovery = None;

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plc_history::{PlcHistory, PlcKey};

    #[test]
    fn test_recovery_error_serialization() {
        let err = RecoveryError::RecoveryWindowExpired;
        let serialized = serde_json::to_value(&err).unwrap();
        assert_eq!(
            serialized.get("code").map(|v| v.as_str()),
            Some(Some("RECOVERY_WINDOW_EXPIRED"))
        );

        let err2 = RecoveryError::SigningFailed {
            message: "test error".to_string(),
        };
        let serialized2 = serde_json::to_value(&err2).unwrap();
        assert_eq!(
            serialized2.get("code").map(|v| v.as_str()),
            Some(Some("SIGNING_FAILED"))
        );
    }

    #[test]
    fn test_check_recovery_window_expired() {
        let core = &crate::test_support::core();
        // Create a timestamp 73 hours in the past (beyond the 72-hour window)
        let expired_time = chrono::Utc::now() - Duration::hours(73);
        let expired_timestamp = expired_time.to_rfc3339();

        let result = check_recovery_window(core, &expired_timestamp);
        assert!(matches!(result, Err(RecoveryError::RecoveryWindowExpired)));
    }

    #[test]
    fn test_check_recovery_window_at_boundary() {
        let core = &crate::test_support::core();
        // Create a timestamp 71.5 hours in the past (well within the window)
        // We use 71.5 hours instead of exactly 72 to avoid race conditions
        // in the test where the calculation happens between two system calls
        let boundary_time = chrono::Utc::now() - Duration::hours(71) - Duration::minutes(30);
        let boundary_timestamp = boundary_time.to_rfc3339();

        // Should be OK since we're within the 72-hour window
        let result = check_recovery_window(core, &boundary_timestamp);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_recovery_window_valid() {
        let core = &crate::test_support::core();
        // Create a timestamp 1 hour in the past (well within the window)
        let valid_time = chrono::Utc::now() - Duration::hours(1);
        let valid_timestamp = valid_time.to_rfc3339();

        let result = check_recovery_window(core, &valid_timestamp);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_recovery_window_very_recent() {
        let core = &crate::test_support::core();
        // Create a timestamp just 1 minute in the past
        let recent_time = chrono::Utc::now() - Duration::minutes(1);
        let recent_timestamp = recent_time.to_rfc3339();

        let result = check_recovery_window(core, &recent_timestamp);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_recovery_window_invalid_timestamp() {
        let core = &crate::test_support::core();
        let result = check_recovery_window(core, "not a valid timestamp");
        assert!(matches!(result, Err(RecoveryError::SigningFailed { .. })));
    }

    #[test]
    fn test_check_recovery_window_malformed_rfc3339() {
        let core = &crate::test_support::core();
        let result = check_recovery_window(core, "2026-03-31T12:00");
        assert!(matches!(result, Err(RecoveryError::SigningFailed { .. })));
    }

    /// Helper: a verified genesis op used as the fork-point state in diff tests.
    /// Genesis produces `rotationKeys = [rotation_key]` and a single `atproto_pds`
    /// service pointing at `pds_endpoint`.
    fn fork_point_verified(
        rotation_key: &DidKeyUri,
        device_key: &crypto::P256Keypair,
        pds_endpoint: &str,
    ) -> crypto::VerifiedPlcOp {
        let genesis_op = crypto::build_did_plc_genesis_op(
            rotation_key,
            &device_key.key_id,
            &device_key.private_key_bytes,
            "test.bsky.social",
            pds_endpoint,
        )
        .expect("build genesis op");
        crypto::verify_plc_operation(
            &genesis_op.signed_op_json,
            std::slice::from_ref(&device_key.key_id),
        )
        .expect("verify genesis op")
    }

    fn op_state(keys: &[&str], services: &[(&str, &str)]) -> OpState {
        OpState {
            rotation_keys: keys.iter().map(|k| k.to_string()).collect(),
            services: services
                .iter()
                .map(|(id, endpoint)| {
                    (
                        id.to_string(),
                        PlcService {
                            service_type: "AtprotoPersonalDataServer".to_string(),
                            endpoint: endpoint.to_string(),
                        },
                    )
                })
                .collect(),
            ..OpState::default()
        }
    }

    /// build_op_diff includes fork-point CID as prev
    #[test]
    fn test_build_op_diff_includes_fork_cid() {
        let device_key = crypto::generate_p256_keypair().expect("device key gen");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key gen");
        let verified = fork_point_verified(&rotation_key.key_id, &device_key, "https://pds.test");

        // Current tip is some unauthorized state; the diff's prev must be the fork CID.
        let current = op_state(&["did:key:zAttacker"], &[]);
        let diff = build_op_diff(&current, &verified, "bafy_genesis");
        assert_eq!(
            diff.prev_cid.as_deref(),
            Some("bafy_genesis"),
            "OpDiff.prev_cid should be the fork point CID"
        );
    }

    /// A recovery that swaps the attacker's rotation key back to the legitimate set
    /// reports the true delta: the fork-point keys added, the attacker key removed.
    /// (A genesis op's rotationKeys are `[rotation_key, signing_key]` — two keys.)
    #[test]
    fn test_build_op_diff_true_key_delta() {
        let device_key = crypto::generate_p256_keypair().expect("device key gen");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key gen");
        let verified = fork_point_verified(&rotation_key.key_id, &device_key, "https://pds.test");

        // Attacker replaced the rotation key set with their own key.
        let current = op_state(
            &["did:key:zAttacker"],
            &[("atproto_pds", "https://pds.test")],
        );
        let diff = build_op_diff(&current, &verified, "bafy_genesis");

        // added_keys: the fork-point keys being restored (not already present).
        let mut added = diff.added_keys.clone();
        added.sort();
        let mut expected = vec![rotation_key.key_id.0.clone(), device_key.key_id.0.clone()];
        expected.sort();
        assert_eq!(
            added, expected,
            "added_keys should be exactly the restored fork-point keys"
        );
        // removed_keys: the attacker key currently present but not in the fork point.
        assert_eq!(
            diff.removed_keys,
            vec!["did:key:zAttacker".to_string()],
            "removed_keys should be exactly the attacker key being dropped"
        );
    }

    /// Keys already present in both current and fork-point state are NOT reported as
    /// added or removed — only the genuine delta shows.
    #[test]
    fn test_build_op_diff_omits_unchanged_keys() {
        let device_key = crypto::generate_p256_keypair().expect("device key gen");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key gen");
        let verified = fork_point_verified(&rotation_key.key_id, &device_key, "https://pds.test");

        // Current state already contains both fork-point rotation keys plus an extra
        // attacker key. Only the attacker key should be reported as removed.
        let current = op_state(
            &[
                &rotation_key.key_id.0,
                &device_key.key_id.0,
                "did:key:zAttacker",
            ],
            &[("atproto_pds", "https://pds.test")],
        );
        let diff = build_op_diff(&current, &verified, "bafy_genesis");

        assert!(
            diff.added_keys.is_empty(),
            "no keys to add when the fork-point keys are already present, got {:?}",
            diff.added_keys
        );
        assert_eq!(
            diff.removed_keys,
            vec!["did:key:zAttacker".to_string()],
            "only the attacker key should be removed"
        );
    }

    /// An unchanged service endpoint is omitted, while a genuinely modified endpoint
    /// is reported as Modified with both old and new endpoints populated.
    #[test]
    fn test_build_op_diff_service_changes() {
        let device_key = crypto::generate_p256_keypair().expect("device key gen");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key gen");
        let verified = fork_point_verified(&rotation_key.key_id, &device_key, "https://real.pds");

        // Attacker repointed the PDS service to their own endpoint.
        let current = op_state(
            &[&rotation_key.key_id.0],
            &[("atproto_pds", "https://evil.pds")],
        );
        let diff = build_op_diff(&current, &verified, "bafy_genesis");

        let svc = diff
            .changed_services
            .iter()
            .find(|s| s.id == "atproto_pds")
            .expect("atproto_pds service change present");
        assert_eq!(svc.change_type, ChangeType::Modified);
        assert_eq!(svc.old_endpoint.as_deref(), Some("https://evil.pds"));
        assert_eq!(svc.new_endpoint.as_deref(), Some("https://real.pds"));
    }

    /// When current and fork-point states are identical, the diff is empty — the
    /// recovery visibly changes nothing rather than re-listing the whole state.
    #[test]
    fn test_build_op_diff_identical_states_empty() {
        let device_key = crypto::generate_p256_keypair().expect("device key gen");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key gen");
        let verified = fork_point_verified(&rotation_key.key_id, &device_key, "https://pds.test");

        let current = op_state(
            &[&rotation_key.key_id.0, &device_key.key_id.0],
            &[("atproto_pds", "https://pds.test")],
        );
        let diff = build_op_diff(&current, &verified, "bafy_genesis");

        assert!(diff.added_keys.is_empty(), "no key additions expected");
        assert!(diff.removed_keys.is_empty(), "no key removals expected");
        assert!(
            diff.changed_services.is_empty(),
            "identical service endpoints should be omitted, got {:?}",
            diff.changed_services
        );
    }

    /// current_state_from_audit_log reads the tip (latest non-nullified entry),
    /// skipping any nullified tail.
    #[test]
    fn test_current_state_from_audit_log_reads_tip() {
        let audit_log_json = serde_json::json!([
            {
                "did": "did:plc:test",
                "cid": "bafy_genesis",
                "createdAt": "2026-03-29T00:00:00Z",
                "nullified": false,
                "operation": {
                    "type": "plc_operation",
                    "rotationKeys": ["did:key:zLegit"],
                    "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://real.pds" } }
                }
            },
            {
                "did": "did:plc:test",
                "cid": "bafy_unauth",
                "createdAt": "2026-03-29T01:00:00Z",
                "nullified": false,
                "operation": {
                    "type": "plc_operation",
                    "rotationKeys": ["did:key:zAttacker"],
                    "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://evil.pds" } }
                }
            },
            {
                "did": "did:plc:test",
                "cid": "bafy_nullified",
                "createdAt": "2026-03-29T02:00:00Z",
                "nullified": true,
                "operation": {
                    "type": "plc_operation",
                    "rotationKeys": ["did:key:zNullified"],
                    "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://nullified.pds" } }
                }
            }
        ]);
        let audit_log =
            crypto::parse_audit_log(&audit_log_json.to_string()).expect("parse audit log");

        // The nullified tail must be skipped — the tip is the latest non-nullified
        // entry, not the newest entry outright.
        let state = current_state_from_audit_log(&audit_log);
        assert_eq!(state.rotation_keys, vec!["did:key:zAttacker".to_string()]);
        assert_eq!(
            state
                .services
                .get("atproto_pds")
                .map(|s| s.endpoint.as_str()),
            Some("https://evil.pds")
        );
    }

    /// SignedRecoveryOp serializes correctly with camelCase
    #[test]
    fn test_signed_recovery_op_serializes_camel_case() {
        let signed_op = SignedRecoveryOp {
            diff: OpDiff {
                added_keys: vec!["did:key:z6MkhaXgBZDvotzL".to_string()],
                removed_keys: vec![],
                changed_services: vec![],
                prev_cid: Some("bafy_cid".to_string()),
            },
            details: ChangeDetails::default(),
            signed_op: serde_json::json!({
                "type": "plc_operation",
                "sig": "test_sig"
            }),
        };

        let json = serde_json::to_value(&signed_op).expect("serialize");

        // Verify camelCase serialization: "signed_op" -> "signedOp"
        assert!(
            json.get("signedOp").is_some(),
            "signed_op should be serialized as signedOp"
        );

        assert!(
            json.get("keyOrderChanged").is_some(),
            "details are flattened"
        );

        // Verify the diff is included
        assert!(json.get("diff").is_some(), "diff should be present");
    }

    /// submit_recovery_override POSTs to plc.directory and updates cached log
    /// Uses httpmock::MockServer to verify the submission flow.
    ///
    /// This test requires socket binding which is blocked in sandboxed environments.
    /// Run with: cargo test -p identity-wallet test_submit_recovery_override -- --ignored
    #[tokio::test]
    #[ignore] // Requires socket binding; ignore in sandboxed environments
    async fn test_submit_recovery_override() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:ac74submit";

        // Setup identity with device key
        let store = core.identities();
        let _ = store.remove_identity(did);
        store.add_identity(did).expect("add_identity");
        let device_pub = store
            .get_or_create_device_key(did)
            .expect("device key generation failed");

        // Start mock server
        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client);

        // Generate a test genesis operation
        let device_priv_bytes = core
            .keys()
            .get_item(&format!("{did}:device-key"))
            .expect("device key retrieval");
        let device_priv_array: [u8; 32] =
            device_priv_bytes.try_into().expect("device key 32 bytes");
        let rotation_key = crypto::generate_p256_keypair().expect("rotation key generation");

        let genesis_op = crypto::build_did_plc_genesis_op(
            &rotation_key.key_id,
            &crypto::DidKeyUri(device_pub.key_id.clone()),
            &device_priv_array,
            "test.bsky.social",
            "https://pds.test",
        )
        .expect("build genesis op");

        let genesis_operation: serde_json::Value =
            serde_json::from_str(&genesis_op.signed_op_json).expect("parse genesis op json");

        // Create a recovery operation (restored state matches genesis)
        use std::collections::BTreeMap;
        let mut verification_methods = BTreeMap::new();
        verification_methods.insert(
            "atproto".to_string(),
            crypto::DidKeyUri(device_pub.key_id.clone()).0,
        );

        let recovery_op = crypto::build_did_plc_rotation_op(
            "bafy_genesis",
            genesis_operation
                .get("rotationKeys")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            verification_methods,
            vec![],
            BTreeMap::new(),
            |data: &[u8]| -> Result<Vec<u8>, crypto::CryptoError> {
                use p256::ecdsa::signature::Signer;
                use p256::ecdsa::{Signature, SigningKey};
                let signing_key = SigningKey::from_slice(&device_priv_array)
                    .map_err(|_| crypto::CryptoError::KeyGeneration("Invalid key".into()))?;
                let signature: Signature = signing_key.sign(data);
                let signature = signature.normalize_s();
                Ok(signature.to_bytes().to_vec())
            },
        )
        .expect("build recovery op");

        let recovery_signed_op_value: serde_json::Value =
            serde_json::from_str(&recovery_op.signed_op_json).expect("parse recovery op json");

        // Updated audit log (after recovery operation is applied)
        let genesis_time = (chrono::Utc::now() - Duration::hours(2)).to_rfc3339();

        let updated_audit_log_json = serde_json::json!([
            {
                "did": did,
                "cid": "bafy_genesis",
                "createdAt": genesis_time,
                "nullified": false,
                "operation": genesis_operation
            }
        ]);

        // DID document reflecting recovered state — the PLC *data* shape (with
        // rotationKeys), which is what the per-identity cache expects.
        let recovered_did_doc = serde_json::json!({
            "did": did,
            "alsoKnownAs": [],
            "rotationKeys": ["did:key:zRecoveredDeviceKey"],
            "verificationMethods": {},
            "services": {
                "atproto_pds": {
                    "type": "AtprotoPersonalDataServer",
                    "endpoint": "https://pds.test"
                }
            }
        });

        // Setup mock expectations:
        // 1. POST /{did} - submit recovery operation
        mock_server.mock(|when, then| {
            when.method(POST).path(format!("/{did}"));
            then.status(200).json_body(serde_json::json!({}));
        });

        // 2. GET /{did}/log/audit - fetch updated audit log
        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(updated_audit_log_json.clone());
        });

        // 3. GET /{did}/data - fetch updated DID document (PLC data shape; the
        //    cache's readers need rotationKeys)
        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/data"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(recovered_did_doc.clone());
        });

        // Execute submit_recovery_override
        let result = submit_recovery_override(core, did, &recovery_signed_op_value)
            .await
            .expect("submit_recovery_override should succeed");

        // Verify the cache was updated with the new audit log
        let cached_log = store.get_plc_log(did).expect("get_plc_log should succeed");
        assert!(
            cached_log.is_some(),
            "PLC log should be cached after submission"
        );

        // Verify the DID document was stored
        let cached_did_doc = store.get_did_doc(did).expect("get_did_doc should succeed");
        assert!(
            cached_did_doc.is_some(),
            "DID document should be cached after submission"
        );

        // Verify the result contains the updated DID doc
        assert_eq!(
            result.updated_did_doc, recovered_did_doc,
            "Result should contain the recovered DID document"
        );
    }

    // ── What an override goes back to ──────────────────────────────────────────

    const DID: &str = "did:plc:undo";

    /// An hour after [`PlcHistory`]'s operations, with this device's key and the host's.
    fn claimed() -> (crate::oauth::Core, PlcKey, PlcKey) {
        let core = crate::test_support::core_at(
            DateTime::parse_from_rfc3339("2026-12-30T01:00:00Z")
                .unwrap()
                .timestamp() as u64,
        );
        let (device, host) = (PlcKey::device(&core, DID), PlcKey::generate());
        (core, device, host)
    }

    /// A genesis and a claim, both signed by the host. Returns the claim's CID.
    fn claim(history: &mut PlcHistory, device: &PlcKey, host: &PlcKey) -> String {
        history.push(&[host], "a.test", host);
        history.push(&[device, host], "a.test", host)
    }

    async fn undo(
        core: &crate::oauth::Core,
        history: &PlcHistory,
        cid: &str,
    ) -> Result<SignedRecoveryOp, RecoveryError> {
        let (_server, core) = history.serve(core);
        build_recovery_override(&core, DID, cid).await
    }

    /// The device has signed nothing on a newly claimed identity, and can still undo.
    #[tokio::test]
    async fn a_claimed_identity_goes_back_to_the_claim() {
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        let claim = claim(&mut history, &device, &host);
        let accepted = history.head();
        let hostile = history.push(&[&device, &host], "evil.test", &host);

        let undo = undo(&core, &history, &hostile).await.expect("override");
        assert_eq!(undo.signed_op["prev"], claim);
        for field in [
            "rotationKeys",
            "alsoKnownAs",
            "services",
            "verificationMethods",
        ] {
            assert_eq!(undo.signed_op[field], accepted[field], "{field}");
        }
        crypto::verify_plc_operation(&undo.signed_op.to_string(), &[DidKeyUri(device.id)])
            .expect("signed by the device key");
        assert_eq!(
            undo.details,
            ChangeDetails {
                handle_change: Some(ValueChange {
                    id: "handle".into(),
                    old: Some("evil.test".into()),
                    new: Some("a.test".into()),
                }),
                ..ChangeDetails::default()
            }
        );
    }

    /// Disputing the last of a chain undoes all of it, whether or not a sweep saw it before.
    #[tokio::test]
    async fn chained_hostile_operations_are_all_undone() {
        let (core, device, host) = claimed();
        let attacker = PlcKey::generate();
        let mut history = PlcHistory::new(DID);
        claim(&mut history, &device, &host);
        let own = history.push(&[&device, &host], "b.test", &device);
        crate::plc_monitor::absorb_log(&core, DID, &history.json(), &[]);
        history.push(&[&attacker, &device], "b.test", &host);
        crate::plc_monitor::absorb_log(&core, DID, &history.json(), &[]);
        let last = history.push(&[&attacker], "evil.test", &attacker);

        let undo = undo(&core, &history, &last).await.expect("override");
        assert_eq!(undo.signed_op["prev"], own);
        assert_eq!(undo.diff.removed_keys, [attacker.id]);
    }

    /// An operation the directory already nullified is neither gone back to nor disputable.
    #[tokio::test]
    async fn a_nullified_operation_is_never_the_fork_point() {
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        let claim = claim(&mut history, &device, &host);
        let nullified = history.push(&[&device, &host], "old.test", &device);
        history.nullify(&nullified);
        let hostile = history.push(&[&device, &host], "evil.test", &host);

        let built = undo(&core, &history, &hostile).await.expect("override");
        assert_eq!(built.signed_op["prev"], claim);
        assert!(matches!(
            undo(&core, &history, &nullified).await,
            Err(RecoveryError::UnauthorizedChangeNotFound)
        ));
    }

    /// Retiring the identity is an operation of another type; its signer still has to be read.
    #[tokio::test]
    async fn a_hostile_tombstone_can_be_undone() {
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        let claim = claim(&mut history, &device, &host);
        let tombstone = history.push_tombstone(&host);

        let undo = undo(&core, &history, &tombstone).await.expect("override");
        assert_eq!(undo.signed_op["prev"], claim);
    }

    /// The directory would refuse these, so nothing is signed and the error says why.
    #[tokio::test]
    async fn an_override_the_directory_would_refuse_is_not_signed() {
        // The host's key ranks above the device's.
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        history.push(&[&host], "a.test", &host);
        history.push(&[&host, &device], "a.test", &host);
        let hostile = history.push(&[&host, &device], "evil.test", &host);
        assert!(matches!(
            undo(&core, &history, &hostile).await,
            Err(RecoveryError::DeviceKeyOutranked)
        ));

        // An earlier change in the chain is past its 72 hours.
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        claim(&mut history, &device, &host);
        let early = history.push(&[&device, &host], "evil.test", &host);
        history.set_created_at(&early, "2026-12-26T00:00:00Z");
        let late = history.push(&[&device, &host], "worse.test", &host);
        assert!(matches!(
            undo(&core, &history, &late).await,
            Err(RecoveryError::EarlierChangeExpired)
        ));
    }

    /// Who signed the change, or what to restore, can't be read from the log.
    #[tokio::test]
    async fn an_unreadable_log_is_refused() {
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        claim(&mut history, &device, &host);
        let unknown = history.push(&[&device, &host], "evil.test", &PlcKey::generate());
        assert!(matches!(
            undo(&core, &history, &unknown).await,
            Err(RecoveryError::UndoUndetermined { .. })
        ));

        // A state that isn't the one its CID commits to.
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        let claimed = claim(&mut history, &device, &host);
        let hostile = history.push(&[&device, &host], "evil.test", &host);
        history.relabel(&claimed, "bafy_other");
        assert!(matches!(
            undo(&core, &history, &hostile).await,
            Err(RecoveryError::UndoUndetermined { .. })
        ));

        // The first operation of all has nothing before it.
        let log = crypto::parse_audit_log(&history.json()).unwrap();
        assert!(matches!(
            find_fork_point(&log, &log[0].cid, &[], &DidKeyUri(device.id)),
            Err(RecoveryError::UndoUndetermined { .. })
        ));
    }

    /// An account from the directory's early days starts with a differently shaped operation.
    #[test]
    fn a_claim_on_a_legacy_genesis_can_be_restored() {
        let (_core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        let claim = claim(&mut history, &device, &host);
        let hostile = history.push(&[&device, &host], "evil.test", &host);
        let mut log = crypto::parse_audit_log(&history.json()).unwrap();
        log[0].operation = serde_json::json!({
            "type": "create", "signingKey": host.id, "recoveryKey": PlcKey::generate().id,
            "handle": "a.test", "service": "https://pds.test", "prev": null, "sig": "x",
        });

        let fork = find_fork_point(&log, &hostile, &[], &DidKeyUri(device.id)).expect("fork");
        assert_eq!(fork.entry.cid, claim);
    }

    /// A demoted device key and a swapped signing key both show in the before/after.
    #[tokio::test]
    async fn key_order_and_signing_key_changes_are_shown() {
        let (core, device, host) = claimed();
        let mut history = PlcHistory::new(DID);
        claim(&mut history, &device, &host);
        let hostile = history.push(&[&host, &device], "a.test", &host);

        let undo = undo(&core, &history, &hostile).await.expect("override");
        assert!(undo.details.key_order_changed);
        assert_eq!(undo.details.handle_change, None);
        assert_eq!(
            undo.details.changed_verification_methods,
            [ValueChange {
                id: "atproto".into(),
                old: Some(host.id),
                new: Some(device.id),
            }]
        );
    }
}
