// pattern: Mixed (Functional Core types + Imperative Shell commands)

//! PLC monitoring: detect directory operations the device key did not sign.
//! [`PlcMonitor`] borrows the `Core` `PdsClient` singleton and is constructed fresh
//! each cycle, avoiding long-lived borrows across async boundaries.
//!
//! **The monitorable set.** `check_all` sweeps only `did:plc:` identities
//! (`is_monitorable`). A `did:web` — anchored by domain control, with no PLC audit log to
//! fetch — is *omitted* from the returned `Vec<IdentityStatus>` entirely, never reported
//! with a verdict: `check_failed: true` would spend a round trip to assert something
//! untrue. That omission is load-bearing downstream: frontend consumers read an absent DID
//! as "no news" (`IdentityScreen`'s `absorb`, `IdentityListHome`'s `toAlertMap`), and
//! `$lib/identity-status`'s `isVerified` must short-circuit `did:web` to verified or the
//! screen's pessimistic initial `plcVerified = false` is never corrected. The browser
//! harness's `check_identity_status` fake mirrors the omission. An identity whose claim or
//! recovery hasn't finished is omitted too, which leaves its screen unverified.
//!
//! **Degradation contract.** `check_for_changes` returns `Err` when plc.directory is
//! unreachable or the log unparseable; `check_all` absorbs it — `tracing::warn`, that
//! identity reported `check_failed: true`, sweep continues. One unreachable identity never
//! costs the others their check, and a failed check never masquerades as a clean one.
//! `check_for_changes` diffs the current audit log against the Keychain-cached copy
//! (advanced only by [`classify_log`], for sweeps and for the wallet's own flows alike)
//! and classifies each new entry by verifying its signature against the per-DID device
//! key: device-key-signed entries are authorized and silently consumed, anything else is
//! an [`UnauthorizedChange`] (signer identified best-effort by `identify_signing_key`).
//! An unauthorized change then *stands*, kept in the per-DID `plc-alerts` record and reported
//! by every sweep until the directory nullifies it ([`standing_changes`]) or the user confirms it
//! ([`crate::change_confirmation`]; the record keeps it, reporting leaves it out); the
//! frontend's launch takeover is built on that.
//!
//! **Cadence.** `run_monitoring_loop` is spawned once in `lib.rs::setup()`: skips the
//! first immediate tick, then every [`MONITOR_INTERVAL_SECS`] (15 min) with
//! `MissedTickBehavior::Delay` so iOS suspension cannot burst-fire missed ticks; emits the
//! `"plc_alert"` Tauri event (`Vec<IdentityStatus>`) when unauthorized changes are found.
//! While the app is closed the same sweep runs as the
//! [`PlcCheck`](crate::scheduler::BackgroundJob::PlcCheck) job (requested by
//! [`schedule_background_check`], at most every [`BACKGROUND_CHECK_AFTER`]). Every sweep also
//! raises a system notification ([`PLC_ALERT_TITLE`]) on an unauthorized change.
//! `check_identity_status` is the synchronous foreground IPC check over the same set.
//!
//! **Sweep history.** Every completed pass — either trigger — is folded by the pure,
//! tested [`fold_sweep`] into the global `monitor-history` Keychain record, read back by
//! `get_monitor_history`. The fold keeps the log honest: counts cover only identities the
//! sweep actually examined; a *failed* check leaves the identity's previous
//! `last_verified_at` standing (the last verification is still a fact); only identities
//! present in the sweep survive (a removed DID leaves on the next pass and can never be
//! resurrected); and identical *foreground* passes within five minutes coalesce, so
//! ordinary navigation — which checks on launch, on foreground, and on entering the
//! identity screen — cannot evict the background sweeps the log exists to evidence. Reads
//! are **fail-open** (a corrupt record is an empty log), the inverse of
//! `ceremony-staging`: this record holds counts and timestamps, and erroring on it would
//! cost the sweep running now to preserve a readout of sweeps already past.
//!
//! Serialization: the status/history types are camelCase, `MonitorError` is
//! `SCREAMING_SNAKE_CASE`, `SweepTrigger` is lowercase; TypeScript counterparts must match.

use crate::change_confirmation::{split_confirmed, stored_confirmations, ChangeReview};
use chrono::{DateTime, SecondsFormat, Utc};
use crypto::{
    diff_audit_logs, parse_audit_log, verify_plc_operation, verify_plc_tombstone_op, AuditEntry,
    DidKeyUri,
};
use serde::{Deserialize, Serialize};

/// An unauthorized PLC operation detected by the monitor. Stored per identity while it
/// stands (see [`standing_changes`]), so the UI keeps reporting it after the sweep that found it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnauthorizedChange {
    /// CID of the unauthorized operation.
    pub cid: String,
    /// ISO 8601 timestamp when plc.directory accepted the operation.
    /// Frontend computes recovery deadline from this timestamp.
    pub created_at: String,
    /// did:key URI of the key that signed this operation, if identified.
    /// None if the signing key could not be determined from known rotation keys.
    pub signing_key: Option<String>,
    /// The raw PLC operation JSON for display in alert detail.
    pub operation: serde_json::Value,
    /// Found by this sweep rather than an earlier one: what raises the system notification.
    /// Never serialized, so a change read back from the store is not new.
    #[serde(skip)]
    pub is_new: bool,
    /// What it changed. Worked out from the current log on every read, never stored; `None` if
    /// the log doesn't show it.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub review: Option<ChangeReview>,
}

/// Result of checking a single identity's PLC status.
///
/// Only monitored identities appear. A DID whose method has no PLC audit log is absent
/// from the sweep entirely rather than present with a verdict — see [`is_monitorable`].
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityStatus {
    pub did: String,
    /// True when the monitor could not reach plc.directory or parse the audit log.
    /// The frontend should show a degraded-monitoring indicator instead of "all clear."
    ///
    /// This means what it says: a question was asked and went unanswered. It is never set
    /// for an identity the monitor had no business asking about.
    pub check_failed: bool,
    pub unauthorized_changes: Vec<UnauthorizedChange>,
}

/// Errors from PLC monitoring operations.
#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MonitorError {
    #[error("Network error: {message}")]
    NetworkError { message: String },
    #[error("Identity store error: {message}")]
    IdentityStoreError { message: String },
    #[error("Failed to parse audit log: {message}")]
    ParseError { message: String },
}

/// Whether this monitor has anything to say about `did`.
///
/// What the monitor does is diff an identity's PLC audit log, which lives at
/// `plc.directory/{did}/log/audit` and exists only for a `did:plc:`. A `did:web` is anchored
/// by control of a domain, and the directory holds no record of it to fetch, diff, or find a
/// forged operation in — the fetch 404s every pass.
///
/// So a non-`did:plc:` identity is skipped rather than checked-and-failed. Reporting
/// `check_failed` for one would spend a mobile round trip on a question with no answer and
/// then state something untrue: not "the directory was unreachable" but "we asked the wrong
/// registry". The wallet's honest position on a `did:web` is that it has nothing to report,
/// which the sweep expresses by leaving it out — both frontend consumers already treat an
/// absent DID as "no news", where a `check_failed` verdict would have to be explained away.
fn is_monitorable(did: &str) -> bool {
    did.starts_with("did:plc:")
}

pub struct PlcMonitor<'a> {
    core: &'a crate::oauth::Core,
}

impl<'a> PlcMonitor<'a> {
    pub fn new(core: &'a crate::oauth::Core) -> Self {
        Self { core }
    }

    pub async fn check_all(&self) -> Result<Vec<IdentityStatus>, MonitorError> {
        let store = self.core.identities();
        let dids = store
            .list_identities()
            .map_err(|e| MonitorError::IdentityStoreError {
                message: e.to_string(),
            })?;

        let mut statuses = Vec::new();
        for did in &dids {
            if !is_monitorable(did) {
                tracing::debug!(
                    did = did.as_str(),
                    "identity has no PLC audit log; omitted from the sweep"
                );
                continue;
            }
            match self.check_for_changes(did).await {
                Ok(None) => {
                    tracing::debug!(
                        did = did.as_str(),
                        "claim or recovery unfinished; omitted from the sweep"
                    );
                }
                Ok(Some(unauthorized)) => {
                    statuses.push(IdentityStatus {
                        did: did.clone(),
                        check_failed: false,
                        unauthorized_changes: unauthorized,
                    });
                }
                Err(e) => {
                    tracing::warn!(did = did.as_str(), error = %e, "check failed for identity, continuing with remaining");
                    statuses.push(IdentityStatus {
                        did: did.clone(),
                        check_failed: true,
                        unauthorized_changes: vec![],
                    });
                }
            }
        }
        Ok(statuses)
    }

    /// The unauthorized changes standing for `did`, or `None` if this device never held the
    /// identity (see [`classify_log`]).
    pub async fn check_for_changes(
        &self,
        did: &str,
    ) -> Result<Option<Vec<UnauthorizedChange>>, MonitorError> {
        // Fetch current audit log
        let current_log_json = self
            .core
            .pds_client()
            .fetch_audit_log(did)
            .await
            .map_err(|e| {
                tracing::warn!(did, error = %e, "failed to fetch audit log, will retry next cycle");
                // A background identity check that can't reach the directory fails silently to
                // the user. Record the transport case so an exported diagnostics log shows it —
                // server verdicts are already captured at the XRPC classification seam, so this
                // is gated to transport failures to avoid double-counting.
                if matches!(e, crate::pds_client::PdsClientError::NetworkError { .. }) {
                    crate::diagnostics::record_transport(
                        "plc_monitor.fetch_audit_log",
                        None,
                        "unreachable",
                    );
                }
                MonitorError::NetworkError {
                    message: e.to_string(),
                }
            })?;

        classify_log(self.core, did, &current_log_json, &[])
    }
}

/// Advance the cached audit log after one of the wallet's own operations, classifying what is
/// new first, so a hostile operation that landed just before ours still raises its alarm. Every
/// flow that re-reads the log goes through here. `expected` names (by CID) operations this
/// device asked for but didn't sign.
///
/// Never fails the caller, whose operation has already landed: on an error the cache stays
/// where it was, so the next sweep classifies the same entries.
pub(crate) fn absorb_log(
    core: &crate::oauth::Core,
    did: &str,
    log_json: &str,
    expected: &[String],
) {
    if let Err(e) = classify_and_notify(core, did, log_json, expected) {
        tracing::warn!(did, error = %e, "could not classify the audit log after an operation; left for the next sweep");
    }
}

/// `did`'s open alarms, oldest first, once `log_json` is classified. For a caller about to sign
/// on the strength of the answer, so unlike [`absorb_log`] it fails.
pub(crate) fn open_alarms(
    core: &crate::oauth::Core,
    did: &str,
    log_json: &str,
) -> Result<Vec<UnauthorizedChange>, MonitorError> {
    classify_and_notify(core, did, log_json, &[])
}

/// [`classify_log`] outside a sweep. Notifies at once: the next sweep reports the change as
/// standing, not new.
fn classify_and_notify(
    core: &crate::oauth::Core,
    did: &str,
    log_json: &str,
    expected: &[String],
) -> Result<Vec<UnauthorizedChange>, MonitorError> {
    let changes = classify_log(core, did, log_json, expected)?.unwrap_or_default();
    if changes.iter().any(|c| c.is_new) {
        core.notify(PLC_ALERT_TITLE, PLC_ALERT_BODY);
    }
    Ok(changes)
}

/// Classify the entries of `log_json` missing from the cached log, fold them into the standing
/// record, then advance the cache. The only writer of either. Returns the standing changes the
/// user hasn't confirmed ([`crate::change_confirmation`]).
///
/// With nothing cached yet, the history up to the operation that brought in this device's key
/// (a claim or a recovery) is accepted: it predates this device. If no operation ever listed the
/// key, a claim or recovery is unfinished or abandoned. There is nothing to protect yet, so the
/// result is `None` and nothing is stored.
fn classify_log(
    core: &crate::oauth::Core,
    did: &str,
    log_json: &str,
    expected: &[String],
) -> Result<Option<Vec<UnauthorizedChange>>, MonitorError> {
    let store_error =
        |e: crate::identity_store::IdentityStoreError| MonitorError::IdentityStoreError {
            message: e.to_string(),
        };
    let current_entries = parse_audit_log(log_json).map_err(|e| {
        tracing::warn!(did, error = %e, "failed to parse audit log");
        MonitorError::ParseError {
            message: e.to_string(),
        }
    })?;

    // A sweep and a flow can get here together; interleaved writes could pair one's advanced
    // cache with the other's alerts, losing a change.
    let _guard = core.plc_log_lock();
    let store = core.identities();
    // Read only when there is something to classify: a sweep with nothing new must keep reporting
    // standing changes even if the device key is unusable.
    let device_key = || {
        store
            .get_or_create_device_key(did)
            .map(|key| DidKeyUri(key.key_id))
            .map_err(store_error)
    };

    let cached = store.get_plc_log(did).map_err(store_error)?;
    let new_entries = match &cached {
        Some(json) => {
            let cached_entries = parse_audit_log(json).unwrap_or_else(|e| {
                tracing::warn!(did, error = %e, "Failed to parse cached audit log, treating as empty");
                Vec::new()
            });
            diff_audit_logs(&cached_entries, &current_entries)
        }
        None if current_entries.is_empty() => Vec::new(),
        None => {
            let key = device_key()?;
            match current_entries
                .iter()
                .position(|e| lists_rotation_key(e, &key.0))
            {
                // The identity started with this device's key: nothing predates it.
                Some(0) => current_entries.clone(),
                Some(enrolled) => current_entries[enrolled + 1..].to_vec(),
                None => return Ok(None),
            }
        }
    };
    let found = if new_entries.is_empty() {
        Vec::new()
    } else {
        unauthorized_changes(&new_entries, &current_entries, &device_key()?, expected)?
    };

    let reported = |standing| {
        // The alarm shows unless a confirmation is there and verifies.
        let confirmations = stored_confirmations(core, did).unwrap_or_else(|e| {
            tracing::warn!(did, error = %e, "couldn't read confirmed changes, reporting them all");
            Vec::new()
        });
        split_confirmed(core, did, standing, &current_entries, &confirmations).0
    };
    let previous = stored_changes(core, did).map_err(store_error)?;
    let standing = standing_changes(&previous, found, &current_entries);

    // The standing set is written before the cache advances: a change the cache has
    // consumed but the store never held would never be reported again. So if the write
    // fails, the cache stays put and the next sweep finds the change afresh.
    if standing != previous {
        let stored = serde_json::to_string(&standing)
            .map_err(|e| e.to_string())
            .and_then(|json| {
                store
                    .store_plc_alerts(did, &json)
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = stored {
            tracing::warn!(did, error = %e, "failed to store standing PLC alerts; audit-log cache left unchanged");
            return Ok(Some(reported(standing)));
        }
    }

    if !new_entries.is_empty() || (cached.is_none() && !current_entries.is_empty()) {
        if let Err(e) = store.store_plc_log(did, log_json) {
            tracing::warn!(did, error = %e, "failed to update cached audit log, changes may be re-detected next cycle");
        }
    }

    Ok(Some(reported(standing)))
}

/// The standing record as stored, confirmed changes included. An unreadable one is empty.
pub(crate) fn stored_changes(
    core: &crate::oauth::Core,
    did: &str,
) -> Result<Vec<UnauthorizedChange>, crate::identity_store::IdentityStoreError> {
    Ok(match core.identities().get_plc_alerts(did)? {
        Some(json) => serde_json::from_str(&json).unwrap_or_else(|e| {
            tracing::warn!(did, error = %e, "unreadable standing PLC alerts, treating as none");
            Vec::new()
        }),
        None => Vec::new(),
    })
}

fn lists_rotation_key(entry: &AuditEntry, key: &str) -> bool {
    entry.operation["rotationKeys"]
        .as_array()
        .is_some_and(|keys| keys.iter().any(|k| k == key))
}

/// The new entries neither signed by the device key nor `expected`, each marked new.
fn unauthorized_changes(
    new_entries: &[AuditEntry],
    current_entries: &[AuditEntry],
    device_key: &DidKeyUri,
    expected: &[String],
) -> Result<Vec<UnauthorizedChange>, MonitorError> {
    let mut unauthorized = Vec::new();
    for entry in new_entries {
        let op_json =
            serde_json::to_string(&entry.operation).map_err(|e| MonitorError::ParseError {
                message: e.to_string(),
            })?;

        if expected.contains(&entry.cid)
            || verify_plc_operation(&op_json, std::slice::from_ref(device_key)).is_ok()
        {
            continue;
        }

        unauthorized.push(UnauthorizedChange {
            cid: entry.cid.clone(),
            created_at: entry.created_at.clone(),
            signing_key: identify_signing_key(current_entries, entry),
            operation: entry.operation.clone(),
            is_new: true,
            review: None,
        });
    }
    Ok(unauthorized)
}

/// The unauthorized changes standing for one identity after a sweep: the earlier ones, then
/// this sweep's `found`, keeping each until the directory's `log` shows its operation nullified.
/// A successful override nullifies the operation, which is what ends an alarm; an expired
/// recovery window does not, and neither does a `log` fetched before the operation landed. A
/// found change already standing stays as it was, not new.
fn standing_changes(
    previous: &[UnauthorizedChange],
    found: Vec<UnauthorizedChange>,
    log: &[AuditEntry],
) -> Vec<UnauthorizedChange> {
    let live = |cid: &str| !log.iter().any(|e| e.cid == cid && e.nullified);
    let mut standing: Vec<UnauthorizedChange> =
        previous.iter().filter(|c| live(&c.cid)).cloned().collect();
    for change in found {
        if live(&change.cid) && !standing.iter().any(|c| c.cid == change.cid) {
            standing.push(change);
        }
    }
    standing
}

/// Try each rotation key from the previous operation to identify who signed this entry.
fn identify_signing_key(all_entries: &[AuditEntry], target: &AuditEntry) -> Option<String> {
    // Find the entry just before target in the full log
    let prev_entry = all_entries
        .iter()
        .take_while(|e| e.cid != target.cid)
        .last()?;

    // Extract rotationKeys from previous operation
    let rotation_keys: Vec<String> = match prev_entry.operation.get("rotationKeys") {
        Some(v) => serde_json::from_value(v.clone()).unwrap_or_else(|e| {
            tracing::debug!(cid = target.cid, error = %e, "failed to parse rotationKeys from previous operation");
            vec![]
        }),
        None => vec![],
    };

    signer_rank(target, &rotation_keys).map(|rank| rotation_keys[rank].clone())
}

/// The position in `rotation_keys` of the key that signed `entry` (a tombstone included), or
/// `None` if none of them did. A lower position outranks a higher one.
pub(crate) fn signer_rank(entry: &AuditEntry, rotation_keys: &[String]) -> Option<usize> {
    let op_json = entry.operation.to_string();
    rotation_keys.iter().position(|key| {
        let key = [DidKeyUri(key.clone())];
        verify_plc_operation(&op_json, &key).is_ok()
            || verify_plc_tombstone_op(&op_json, &key).is_ok()
    })
}

pub const MONITOR_INTERVAL_SECS: u64 = 15 * 60; // 15 minutes

// ── Sweep history ───────────────────────────────────────────────────────────
//
// The monitor is the wallet's one continuously-running defence, and until now a
// *successful* pass left no trace: only detections were recorded (the cached audit log,
// the `plc_alert` event). So the app could assert that it was watching the public record
// but could never show it, which wastes the trust the work is actually earning. This
// records what each pass did, so the Protection surface can show protection happening.
//
// Nothing here is secret — it is counts and timestamps about DIDs the Keychain already
// indexes in plaintext under `managed-dids`.

/// What started a sweep. The distinction is the point of the log: a user asking "is this
/// thing actually running?" is asking about the background timer specifically, and a burst
/// of foreground checks must not be able to answer for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SweepTrigger {
    /// The unattended timer (`MONITOR_INTERVAL_SECS`).
    Background,
    /// A check the app asked for — opening the app, foregrounding it, opening a screen.
    Foreground,
}

/// One completed pass over every managed identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepRecord {
    /// ISO 8601 (UTC, second resolution) — when the pass finished.
    pub at: String,
    pub trigger: SweepTrigger,
    /// Identities the sweep asked plc.directory about.
    pub identities_checked: u32,
    /// Of those, the ones the directory did not answer for.
    pub identities_failed: u32,
    /// Unauthorized changes standing at the end of the pass, across all identities.
    pub unauthorized_found: u32,
}

/// When the directory last answered for one identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityLastChecked {
    pub did: String,
    /// ISO 8601 of the most recent sweep in which the directory answered for this DID, or
    /// `None` if it never has. A failed sweep leaves the previous value standing — the last
    /// verification is still a fact, and overwriting it with the failure would erase the
    /// only thing the row can honestly say.
    pub last_verified_at: Option<String>,
}

/// The whole user-visible record of the monitor's work.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorHistory {
    /// Newest first, capped at `MAX_SWEEP_RECORDS`.
    pub sweeps: Vec<SweepRecord>,
    /// One entry per identity in the most recent sweep, in that sweep's order.
    pub identities: Vec<IdentityLastChecked>,
    /// How often the unattended sweep runs. Filled from `MONITOR_INTERVAL_SECS` on every
    /// read rather than trusted from the stored record: the constant is the truth, and a
    /// record written by an older build must not report a cadence the app no longer keeps.
    #[serde(default)]
    pub interval_secs: u64,
}

/// Keychain account holding the serialized [`MonitorHistory`].
pub const HISTORY_ACCOUNT: &str = "monitor-history";

/// Roughly five hours of unattended sweeps — enough to show a cadence without turning the
/// Protection surface into a scroll.
const MAX_SWEEP_RECORDS: usize = 20;

/// Foreground checks closer together than this collapse into one entry.
///
/// The app checks on launch, on foreground, and on entering the identity screen, so a
/// minute of ordinary navigation can fire half a dozen identical passes. Left alone they
/// would push every background sweep out of a 20-entry log — the log would stop answering
/// the one question it exists for. Background sweeps are 15 minutes apart and so never
/// collapse into each other.
const COALESCE_SECS: i64 = 5 * 60;

/// Fold a completed sweep into the history. Pure — the Keychain round trip is the caller's.
pub fn fold_sweep(
    prev: MonitorHistory,
    statuses: &[IdentityStatus],
    trigger: SweepTrigger,
    at: DateTime<Utc>,
) -> MonitorHistory {
    let at_iso = at.to_rfc3339_opts(SecondsFormat::Secs, true);

    let record = SweepRecord {
        at: at_iso.clone(),
        trigger,
        identities_checked: statuses.len() as u32,
        identities_failed: statuses.iter().filter(|s| s.check_failed).count() as u32,
        unauthorized_found: statuses
            .iter()
            .map(|s| s.unauthorized_changes.len() as u32)
            .sum(),
    };

    // Only the entries for identities in THIS sweep survive, so a removed identity leaves
    // the log the moment the next sweep runs — the managed-DIDs index stays the one source
    // of which identities exist, and this record can never resurrect a forgotten DID.
    let identities = statuses
        .iter()
        .map(|s| IdentityLastChecked {
            did: s.did.clone(),
            last_verified_at: if s.check_failed {
                prev.identities
                    .iter()
                    .find(|e| e.did == s.did)
                    .and_then(|e| e.last_verified_at.clone())
            } else {
                Some(at_iso.clone())
            },
        })
        .collect();

    let mut sweeps = prev.sweeps;
    if coalesces_into(sweeps.first(), &record, at) {
        sweeps[0] = record;
    } else {
        sweeps.insert(0, record);
        sweeps.truncate(MAX_SWEEP_RECORDS);
    }

    MonitorHistory {
        sweeps,
        identities,
        interval_secs: MONITOR_INTERVAL_SECS,
    }
}

/// Whether `next` is a repeat of the newest entry close enough in time to replace it
/// rather than be listed beside it. Identical outcome and trigger only — a sweep that
/// found something new, or failed where the last one didn't, is a different event and is
/// always listed, however quickly it followed.
fn coalesces_into(newest: Option<&SweepRecord>, next: &SweepRecord, at: DateTime<Utc>) -> bool {
    let Some(newest) = newest else { return false };
    if newest.trigger != next.trigger
        || newest.identities_checked != next.identities_checked
        || newest.identities_failed != next.identities_failed
        || newest.unauthorized_found != next.unauthorized_found
    {
        return false;
    }
    // An unparseable stored timestamp is treated as too old to coalesce with: listing one
    // extra line is the harmless direction, silently swallowing a sweep is not.
    match DateTime::parse_from_rfc3339(&newest.at) {
        Ok(prev_at) => (at - prev_at.with_timezone(&Utc)).num_seconds() < COALESCE_SECS,
        Err(_) => false,
    }
}

/// Read the stored history. Best-effort by design.
///
/// A missing, unreadable, or corrupt record reads as empty. This is the opposite of the
/// fail-closed contract on `ceremony-staging` and `recovery-epilogue`, and deliberately so:
/// those records may hold the only copy of recovery material, so refusing to proceed
/// protects the user. This one holds counts and timestamps. Erroring on it would cost the
/// user the sweep that is running right now to preserve a readout of sweeps already past.
fn load_history(core: &crate::oauth::Core) -> MonitorHistory {
    match core.keys().get_item(HISTORY_ACCOUNT) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "monitor history unreadable, starting a fresh log");
            MonitorHistory::default()
        }),
        Err(_) => MonitorHistory::default(),
    }
}

/// Serializes the load → fold → store round trip.
///
/// The unattended timer and a foreground check are separate tasks on a multi-threaded
/// runtime, and each resumes from an awaited `check_all` — so two passes can reach this
/// function at the same moment. Interleaved, the later store would be built from a history
/// read before the earlier one landed, silently dropping a pass from the log and rolling an
/// identity's `last_verified_at` backwards. Fail-soft is right for a write that *fails*; a
/// lost update leaves no trace at all, which on the surface that exists to evidence the
/// background sweep is the one loss worth a lock.
///
/// Same unit-of-global shape as `pds_capabilities` and `diagnostics`. Nothing awaits while
/// it is held, so a `std::sync::Mutex` is the right primitive.
static HISTORY_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();

/// Fold a completed sweep into the stored history. Never fails a sweep: a write failure is
/// logged and dropped, because losing the readout must not lose the protection.
fn record_sweep(core: &crate::oauth::Core, statuses: &[IdentityStatus], trigger: SweepTrigger) {
    // A poisoned lock guards no invariant worth preserving here — the record is rebuilt
    // from the Keychain on every call — so recover rather than propagate a panic into the
    // monitor.
    let _guard = HISTORY_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let next = fold_sweep(load_history(core), statuses, trigger, core.utc_now());
    match serde_json::to_vec(&next) {
        Ok(bytes) => {
            if let Err(e) = core.keys().store_item(HISTORY_ACCOUNT, &bytes) {
                tracing::warn!(error = %e, "failed to store monitor history");
            }
        }
        Err(e) => tracing::warn!(error = %e, "failed to serialize monitor history"),
    }
}

/// Tauri IPC command: what the monitor has been doing.
///
/// Synchronous like the other `IdentityStore`-adjacent reads — the Keychain is a blocking API
/// and there is no network here.
pub fn get_monitor_history(core: &crate::oauth::Core) -> MonitorHistory {
    MonitorHistory {
        interval_secs: MONITOR_INTERVAL_SECS,
        ..load_history(core)
    }
}

/// Run a single monitoring cycle. Extracted from the loop for testability.
/// Returns the list of identity statuses with any alerts.
pub async fn run_monitoring_cycle(monitor: &PlcMonitor<'_>) -> Vec<IdentityStatus> {
    match monitor.check_all().await {
        Ok(statuses) => {
            // Recorded only on a completed pass. A `check_all` that could not even list the
            // managed identities did not sweep anything, and logging it as a zero-identity
            // sweep would read as "nothing to check" — the reassuring inverse of the truth.
            record_sweep(monitor.core, &statuses, SweepTrigger::Background);
            statuses
        }
        Err(e) => {
            tracing::warn!(error = %e, "Monitoring cycle check_all failed");
            vec![]
        }
    }
}

/// One unattended sweep: check every managed identity, record it, and send `plc_alert` to the
/// UI if anything changed without authorization. The shell decides when to run it (every
/// [`MONITOR_INTERVAL_SECS`] today).
pub async fn run_monitoring_cycle_and_alert(state: &crate::oauth::Core) {
    let monitor = PlcMonitor::new(state);
    let statuses = run_monitoring_cycle(&monitor).await;
    emit_if_alerts(state, &statuses);
}

/// The floor between background sweeps. iOS picks the moment and may run it less often; a
/// few hours still leaves many chances inside did:plc's 72-hour window for nullifying a
/// hostile operation with a higher-priority rotation key.
pub const BACKGROUND_CHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(4 * 60 * 60);

/// Ask the platform to run [`run_monitoring_cycle_and_alert`] while the app is closed. Called
/// once at startup; the platform re-arms it each time it fires. Not configurable: the monitor
/// is always on, and the foreground timer keeps running alongside it.
pub fn schedule_background_check(core: &crate::oauth::Core) {
    core.schedule(crate::scheduler::JobRequest {
        job: crate::scheduler::BackgroundJob::PlcCheck,
        earliest_after: BACKGROUND_CHECK_AFTER,
        requires_network: true,
        requires_external_power: false,
        // A sweep is a few small fetches per identity; a security check shouldn't wait for Wi-Fi.
        unmetered_only: false,
    });
}

/// The system notification a sweep with an unauthorized change raises. Lock-screen text, so it
/// names no identity. It promises no recovery window: that exists only when this device's key
/// outranks the signer's.
pub const PLC_ALERT_TITLE: &str = "Unapproved change to your identity";
pub const PLC_ALERT_BODY: &str =
    "This device didn't approve a recent change. Open Obsign soon to review it.";

/// If any identity has an unauthorized change standing, emit "plc_alert" to the UI; if this
/// sweep found a new one, also raise a system notification. A standing change notifies once.
fn emit_if_alerts(core: &crate::oauth::Core, statuses: &[IdentityStatus]) {
    let changes = || statuses.iter().flat_map(|s| &s.unauthorized_changes);
    if changes().next().is_some() {
        core.emit("plc_alert", statuses);
    }
    if changes().any(|c| c.is_new) {
        core.notify(PLC_ALERT_TITLE, PLC_ALERT_BODY);
    }
}

/// Tauri IPC command: check all managed identities for unauthorized PLC operations.
/// Also emits "plc_alert" event so IdentityListHome's event listener receives updates.
pub async fn check_identity_status(
    state: &crate::oauth::Core,
) -> Result<Vec<IdentityStatus>, MonitorError> {
    let monitor = PlcMonitor::new(state);
    let statuses = monitor.check_all().await?;
    record_sweep(state, &statuses, SweepTrigger::Foreground);
    emit_if_alerts(state, &statuses);
    Ok(statuses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plc_history::{PlcHistory, PlcKey};

    /// The UI hears about every sweep with an operation the device key did not sign standing;
    /// the system notification, only about one that found a new one.
    #[test]
    fn only_a_sweep_with_unauthorized_changes_alerts() {
        let (core, fakes) = crate::test_support::core_with_fakes();
        let status = |changes: Vec<UnauthorizedChange>| IdentityStatus {
            did: "did:plc:alerted".to_string(),
            check_failed: false,
            unauthorized_changes: changes,
        };

        emit_if_alerts(&core, &[status(Vec::new())]);
        assert!(fakes.events.events().is_empty());
        assert!(fakes.events.notifications().is_empty());

        let change = |is_new| UnauthorizedChange {
            cid: "bafyunauthorized".to_string(),
            created_at: "2026-11-07T00:00:00Z".to_string(),
            signing_key: None,
            operation: serde_json::json!({}),
            is_new,
            review: None,
        };

        // A change already reported: the UI still hears it stands, the user isn't re-notified.
        emit_if_alerts(&core, &[status(vec![change(false)])]);
        assert_eq!(fakes.events.events().len(), 1);
        assert!(fakes.events.notifications().is_empty());

        emit_if_alerts(&core, &[status(vec![change(true)])]);
        let events = fakes.events.events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].0, "plc_alert");
        assert_eq!(events[1].1[0]["did"], "did:plc:alerted");
        assert_eq!(
            fakes.events.notifications(),
            vec![(PLC_ALERT_TITLE.to_string(), PLC_ALERT_BODY.to_string())]
        );
    }

    /// Test UnauthorizedChange serialization to ensure camelCase conversion.
    #[test]
    fn test_unauthorized_change_serializes_camel_case() {
        let change = UnauthorizedChange {
            cid: "bafy123".to_string(),
            created_at: "2026-03-29T00:00:00Z".to_string(),
            signing_key: Some("did:key:z6Mkhello".to_string()),
            operation: serde_json::json!({"type": "plc_operation"}),
            is_new: false,
            review: None,
        };

        let json = serde_json::to_value(&change).expect("serialize");
        assert_eq!(json["cid"], "bafy123");
        assert_eq!(json["createdAt"], "2026-03-29T00:00:00Z");
        assert_eq!(json["signingKey"], "did:key:z6Mkhello");
        assert_eq!(json["operation"]["type"], "plc_operation");
        assert!(
            json.get("isNew").is_none(),
            "newness is the core's, not the UI's"
        );
    }

    /// Test UnauthorizedChange with no signing key.
    #[test]
    fn test_unauthorized_change_no_signing_key() {
        let change = UnauthorizedChange {
            cid: "bafy456".to_string(),
            created_at: "2026-03-30T00:00:00Z".to_string(),
            signing_key: None,
            operation: serde_json::json!({"type": "plc_operation"}),
            is_new: false,
            review: None,
        };

        let json = serde_json::to_value(&change).expect("serialize");
        assert_eq!(json["cid"], "bafy456");
        assert!(json["signingKey"].is_null());
    }

    /// Test IdentityStatus serialization to ensure camelCase conversion.
    #[test]
    fn test_identity_status_serializes_camel_case() {
        let status = IdentityStatus {
            did: "did:plc:test".to_string(),
            check_failed: false,
            unauthorized_changes: vec![],
        };

        let json = serde_json::to_value(&status).expect("serialize");
        assert_eq!(json["did"], "did:plc:test");
        assert_eq!(json["checkFailed"], false);
        assert!(json["unauthorizedChanges"].is_array());
    }

    /// Test IdentityStatus with unauthorized changes.
    #[test]
    fn test_identity_status_with_changes() {
        let change = UnauthorizedChange {
            cid: "bafy123".to_string(),
            created_at: "2026-03-29T00:00:00Z".to_string(),
            signing_key: Some("did:key:z6Mk".to_string()),
            operation: serde_json::json!({"type": "plc_operation"}),
            is_new: false,
            review: None,
        };

        let status = IdentityStatus {
            did: "did:plc:test".to_string(),
            check_failed: false,
            unauthorized_changes: vec![change],
        };

        let json = serde_json::to_value(&status).expect("serialize");
        assert_eq!(json["unauthorizedChanges"].as_array().unwrap().len(), 1);
        assert_eq!(json["checkFailed"], false);
    }

    /// Test MonitorError serialization with correct error tag.
    #[test]
    fn test_monitor_error_network_error() {
        let err = MonitorError::NetworkError {
            message: "connection failed".to_string(),
        };

        let json = serde_json::to_value(&err).expect("serialize");
        assert_eq!(json["code"], "NETWORK_ERROR");
        assert_eq!(json["message"], "connection failed");
    }

    /// Test MonitorError IdentityStoreError.
    #[test]
    fn test_monitor_error_identity_store_error() {
        let err = MonitorError::IdentityStoreError {
            message: "keychain error".to_string(),
        };

        let json = serde_json::to_value(&err).expect("serialize");
        assert_eq!(json["code"], "IDENTITY_STORE_ERROR");
        assert_eq!(json["message"], "keychain error");
    }

    /// Test MonitorError ParseError.
    #[test]
    fn test_monitor_error_parse_error() {
        let err = MonitorError::ParseError {
            message: "invalid json".to_string(),
        };

        let json = serde_json::to_value(&err).expect("serialize");
        assert_eq!(json["code"], "PARSE_ERROR");
        assert_eq!(json["message"], "invalid json");
    }

    // ── Sweep history (pure fold) ──────────────────────────────────────────

    fn at(iso: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(iso)
            .expect("test timestamp")
            .with_timezone(&Utc)
    }

    fn status(did: &str, check_failed: bool, alerts: usize) -> IdentityStatus {
        IdentityStatus {
            did: did.to_string(),
            check_failed,
            unauthorized_changes: (0..alerts)
                .map(|n| UnauthorizedChange {
                    cid: format!("bafy{n}"),
                    created_at: "2026-07-26T00:00:00Z".to_string(),
                    signing_key: None,
                    operation: serde_json::json!({}),
                    is_new: false,
                    review: None,
                })
                .collect(),
        }
    }

    #[test]
    fn fold_records_counts_and_verification_times() {
        let history = fold_sweep(
            MonitorHistory::default(),
            &[
                status("did:plc:a", false, 0),
                status("did:plc:b", true, 0),
                status("did:plc:c", false, 2),
            ],
            SweepTrigger::Background,
            at("2026-07-26T10:00:00Z"),
        );

        assert_eq!(history.sweeps.len(), 1);
        let sweep = &history.sweeps[0];
        assert_eq!(sweep.identities_checked, 3);
        assert_eq!(sweep.identities_failed, 1);
        assert_eq!(sweep.unauthorized_found, 2);
        assert_eq!(sweep.trigger, SweepTrigger::Background);
        assert_eq!(sweep.at, "2026-07-26T10:00:00Z");

        assert_eq!(
            history.identities[0].last_verified_at.as_deref(),
            Some("2026-07-26T10:00:00Z")
        );
        // The directory did not answer for B, so B has never been verified.
        assert_eq!(history.identities[1].last_verified_at, None);
        assert_eq!(history.interval_secs, MONITOR_INTERVAL_SECS);
    }

    /// A failed check must not erase the identity's last successful verification — that
    /// timestamp is still true, and dropping it would make a transient outage look like an
    /// identity the wallet has never checked.
    #[test]
    fn failed_check_preserves_the_previous_verification_time() {
        let first = fold_sweep(
            MonitorHistory::default(),
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Background,
            at("2026-07-26T10:00:00Z"),
        );
        let second = fold_sweep(
            first,
            &[status("did:plc:a", true, 0)],
            SweepTrigger::Background,
            at("2026-07-26T10:15:00Z"),
        );

        assert_eq!(
            second.identities[0].last_verified_at.as_deref(),
            Some("2026-07-26T10:00:00Z")
        );
    }

    /// A removed identity leaves the log on the next sweep: only DIDs the sweep actually
    /// covered are carried forward.
    #[test]
    fn identities_absent_from_a_sweep_are_dropped() {
        let first = fold_sweep(
            MonitorHistory::default(),
            &[status("did:plc:a", false, 0), status("did:plc:b", false, 0)],
            SweepTrigger::Background,
            at("2026-07-26T10:00:00Z"),
        );
        let second = fold_sweep(
            first,
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Background,
            at("2026-07-26T10:15:00Z"),
        );

        assert_eq!(second.identities.len(), 1);
        assert_eq!(second.identities[0].did, "did:plc:a");
    }

    /// A burst of identical foreground checks — the app opening, then two screens asking —
    /// is one event in the log, not three. Otherwise ordinary navigation evicts every
    /// background sweep and the log stops answering "is the unattended check running?".
    #[test]
    fn identical_foreground_checks_coalesce() {
        let mut history = MonitorHistory::default();
        for minute in ["10:00:00", "10:00:20", "10:01:00"] {
            history = fold_sweep(
                history,
                &[status("did:plc:a", false, 0)],
                SweepTrigger::Foreground,
                at(&format!("2026-07-26T{minute}Z")),
            );
        }

        assert_eq!(history.sweeps.len(), 1);
        assert_eq!(history.sweeps[0].at, "2026-07-26T10:01:00Z");
    }

    /// Coalescing is bounded by time, by trigger, and by outcome — each of these is a
    /// distinct event the user is entitled to see listed.
    #[test]
    fn distinct_sweeps_are_never_coalesced() {
        let base = fold_sweep(
            MonitorHistory::default(),
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Foreground,
            at("2026-07-26T10:00:00Z"),
        );

        // Same trigger and outcome, but past the window.
        let later = fold_sweep(
            base.clone(),
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Foreground,
            at("2026-07-26T10:06:00Z"),
        );
        assert_eq!(later.sweeps.len(), 2);

        // Within the window, but the background timer is a different kind of event.
        let other_trigger = fold_sweep(
            base.clone(),
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Background,
            at("2026-07-26T10:00:30Z"),
        );
        assert_eq!(other_trigger.sweeps.len(), 2);

        // Within the window and the same trigger, but this pass found something.
        let new_finding = fold_sweep(
            base,
            &[status("did:plc:a", false, 1)],
            SweepTrigger::Foreground,
            at("2026-07-26T10:00:30Z"),
        );
        assert_eq!(new_finding.sweeps.len(), 2);
        assert_eq!(new_finding.sweeps[0].unauthorized_found, 1);
    }

    #[test]
    fn sweep_log_is_capped_newest_first() {
        let mut history = MonitorHistory::default();
        for n in 0..(MAX_SWEEP_RECORDS + 5) {
            history = fold_sweep(
                history,
                &[status("did:plc:a", false, 0)],
                SweepTrigger::Background,
                at("2026-07-26T00:00:00Z") + chrono::Duration::minutes(15 * n as i64),
            );
        }

        assert_eq!(history.sweeps.len(), MAX_SWEEP_RECORDS);
        let newest = at(&history.sweeps[0].at);
        let oldest = at(&history.sweeps[MAX_SWEEP_RECORDS - 1].at);
        assert!(newest > oldest, "sweeps must be ordered newest first");
    }

    /// The wire shape the Protection surface reads.
    #[test]
    fn monitor_history_serializes_camel_case() {
        let history = fold_sweep(
            MonitorHistory::default(),
            &[status("did:plc:a", false, 0)],
            SweepTrigger::Foreground,
            at("2026-07-26T10:00:00Z"),
        );

        let json = serde_json::to_value(&history).expect("serialize");
        assert_eq!(json["sweeps"][0]["trigger"], "foreground");
        assert_eq!(json["sweeps"][0]["identitiesChecked"], 1);
        assert_eq!(json["sweeps"][0]["identitiesFailed"], 0);
        assert_eq!(json["sweeps"][0]["unauthorizedFound"], 0);
        assert_eq!(json["identities"][0]["did"], "did:plc:a");
        assert_eq!(
            json["identities"][0]["lastVerifiedAt"],
            "2026-07-26T10:00:00Z"
        );
        assert_eq!(json["intervalSecs"], MONITOR_INTERVAL_SECS);
    }

    /// A record written before `interval_secs` existed still loads; the reader supplies the
    /// current cadence.
    #[test]
    fn history_without_interval_deserializes() {
        let stored = serde_json::json!({ "sweeps": [], "identities": [] });
        let history: MonitorHistory = serde_json::from_value(stored).expect("deserialize");
        assert_eq!(history.interval_secs, 0);
    }

    // ── Behavior tests: check_for_changes ──────────────────────────────────
    //
    // Each test registers DIDs with IdentityStore, generates real device keys,
    // and builds properly-signed PLC operations via the crypto crate.

    /// Register a DID in IdentityStore and return its device key info + private bytes.
    fn setup_identity(
        core: &crate::oauth::Core,
        did: &str,
    ) -> (crate::device_key::DevicePublicKey, [u8; 32]) {
        let store = core.identities();
        // add_identity may fail if already registered from a prior test — ignore
        let _ = store.add_identity(did);
        // Clear per-DID keychain entries to ensure fresh device key generation
        for suffix in [
            "device-key",
            "device-key-pub",
            "device-key-app-label",
            "did-doc",
            "plc-log",
            "oauth-tokens",
        ] {
            let _ = core.keys().delete_item(&format!("{did}:{suffix}"));
        }
        let device_pub = store
            .get_or_create_device_key(did)
            .expect("device key generation failed");
        let priv_bytes_vec = core
            .keys()
            .get_item(&format!("{did}:device-key"))
            .expect("device key not in keychain");
        let priv_bytes: [u8; 32] = priv_bytes_vec
            .try_into()
            .expect("device key bytes not 32 bytes");
        (device_pub, priv_bytes)
    }

    /// Authorized change (device-key-signed) produces no alert and updates cache.
    #[tokio::test]
    async fn test_ac6_1_authorized_change_detected() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:ac61auth";

        let (device_pub, device_priv) = setup_identity(core, did);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        // Use a separate rotation key (rotationKeys[0]); device key signs as rotationKeys[1]
        let other_kp = crypto::generate_p256_keypair().expect("keygen");
        let genesis_op = crypto::build_did_plc_genesis_op(
            &other_kp.key_id,
            &DidKeyUri(device_pub.key_id.clone()),
            &device_priv,
            "test.bsky.social",
            "https://pds.test",
        )
        .expect("build genesis op");

        let operation: serde_json::Value =
            serde_json::from_str(&genesis_op.signed_op_json).expect("parse op json");

        let audit_log = serde_json::json!([{
            "did": did,
            "cid": "bafy_ac61_genesis",
            "createdAt": "2026-03-29T00:00:00Z",
            "nullified": false,
            "operation": operation
        }]);

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(audit_log.clone());
        });

        // First call: new entry signed by device key → authorized → no alert
        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(changes.len(), 0, "Device-key-signed op should not alert");

        // Second call: cache updated, no new entries
        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(changes.len(), 0, "No new changes after cache update");
    }

    /// The wallet's own re-key op — a device-key-signed rotation that inserts a recovery key at
    /// rotationKeys[1] (device stays [0], the PDS key shifts to [2]) — must be treated as an
    /// AUTHORIZED change and raise no tamper alert. Authorization is by signature
    /// (the device key signed it), independent of what the op does to the key set.
    #[tokio::test]
    async fn rekey_op_signed_by_device_key_is_authorized() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;
        use p256::ecdsa::{signature::Signer, SigningKey};
        use p256::FieldBytes;
        use std::collections::BTreeMap;

        let did = "did:plc:rekeyauthorized";
        let (device_pub, device_priv) = setup_identity(core, did);
        let device_uri = DidKeyUri(device_pub.key_id.clone());

        // The PDS repo key and the fresh recovery key (in reality HKDF-derived; any did:key
        // stands in for the monitor, which only checks the op's signature).
        let pds_kp = crypto::generate_p256_keypair().expect("pds keygen");
        let recovery_kp = crypto::generate_p256_keypair().expect("recovery keygen");

        // A device-key sign closure (low-S) — the same shape `per_did_sign_closure` produces.
        // `device_priv` is `[u8; 32]` (Copy), so both closures below capture their own copy.
        let device_sign = move |data: &[u8]| {
            let field_bytes: FieldBytes = device_priv.into();
            let sk = SigningKey::from_bytes(&field_bytes).expect("valid device key");
            let sig: p256::ecdsa::Signature = Signer::sign(&sk, data);
            let sig = sig.normalize_s();
            Ok::<_, crypto::CryptoError>(sig.to_bytes().to_vec())
        };

        // Old-model genesis: rotationKeys = [device, PDS], signed by the device key.
        let genesis = crypto::build_did_plc_genesis_op_with_external_signer(
            &device_uri,
            &pds_kp.key_id,
            "alice.test",
            "https://pds.test",
            device_sign,
        )
        .expect("genesis op");
        let genesis_op: serde_json::Value =
            serde_json::from_str(&genesis.signed_op_json).expect("parse genesis");

        // The re-key: additively insert the recovery key at [1], device stays [0], PDS → [2].
        let mut vms = BTreeMap::new();
        vms.insert("atproto".to_string(), pds_kp.key_id.0.clone());
        let mut services = BTreeMap::new();
        services.insert(
            "atproto_pds".to_string(),
            crypto::PlcService {
                service_type: "AtprotoPersonalDataServer".to_string(),
                endpoint: "https://pds.test".to_string(),
            },
        );
        let rekey = crypto::build_did_plc_rotation_op(
            "bafy_rekey_genesis",
            vec![
                device_pub.key_id.clone(),
                recovery_kp.key_id.0.clone(),
                pds_kp.key_id.0.clone(),
            ],
            vms,
            vec!["at://alice.test".to_string()],
            services,
            device_sign,
        )
        .expect("re-key rotation op");
        let rekey_op: serde_json::Value =
            serde_json::from_str(&rekey.signed_op_json).expect("parse re-key");

        let audit_log = serde_json::json!([
            {
                "did": did,
                "cid": "bafy_rekey_genesis",
                "createdAt": "2026-03-29T00:00:00Z",
                "nullified": false,
                "operation": genesis_op
            },
            {
                "did": did,
                "cid": "bafy_rekey_rotation",
                "createdAt": "2026-03-29T01:00:00Z",
                "nullified": false,
                "operation": rekey_op
            }
        ]);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);
        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(audit_log.clone());
        });

        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(
            changes.len(),
            0,
            "a device-key-signed re-key must not trigger a tamper alert"
        );
    }

    /// Unauthorized change (different key) creates an UnauthorizedChange alert.
    #[tokio::test]
    async fn test_ac6_2_unauthorized_change_detected() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:ac62unauth";

        let (device_pub, _device_priv) = setup_identity(core, did);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        // Sign the genesis op with a DIFFERENT key (not the device key)
        let other_kp = crypto::generate_p256_keypair().expect("keygen");
        let genesis_op = crypto::build_did_plc_genesis_op(
            &DidKeyUri(device_pub.key_id.clone()),
            &other_kp.key_id,
            &other_kp.private_key_bytes,
            "test.bsky.social",
            "https://pds.test",
        )
        .expect("build genesis op");

        let operation: serde_json::Value =
            serde_json::from_str(&genesis_op.signed_op_json).expect("parse op json");

        let audit_log = serde_json::json!([{
            "did": did,
            "cid": "bafy_ac62_genesis",
            "createdAt": "2026-03-29T01:00:00Z",
            "nullified": false,
            "operation": operation
        }]);

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(audit_log);
        });

        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(changes.len(), 1, "Should detect one unauthorized change");
        assert_eq!(changes[0].cid, "bafy_ac62_genesis");
    }

    /// A change the monitor found stays reported on later sweeps, marked new only on the first,
    /// until the directory nullifies it. The audit-log cache advancing must not consume it.
    #[tokio::test]
    async fn an_unauthorized_change_stands_until_nullified() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:standingalert";
        let (device_pub, _) = setup_identity(core, did);
        let mock_server = MockServer::start();
        let core = &core.with_pds_client(crate::pds_client::new_for_test(mock_server.base_url()));
        let monitor = PlcMonitor::new(core);

        let other_kp = crypto::generate_p256_keypair().expect("keygen");
        let op = crypto::build_did_plc_genesis_op(
            &DidKeyUri(device_pub.key_id.clone()),
            &other_kp.key_id,
            &other_kp.private_key_bytes,
            "test.bsky.social",
            "https://pds.test",
        )
        .expect("build genesis op");
        let operation: serde_json::Value =
            serde_json::from_str(&op.signed_op_json).expect("parse op json");
        let log = |nullified: bool| {
            serde_json::json!([{
                "did": did,
                "cid": "bafy_standing",
                "createdAt": "2026-11-07T01:00:00Z",
                "nullified": nullified,
                "operation": operation.clone()
            }])
        };
        let serve = |body: serde_json::Value| {
            mock_server.mock(|when, then| {
                when.method(GET).path(format!("/{did}/log/audit"));
                then.status(200)
                    .header("content-type", "application/json")
                    .json_body(body);
            })
        };

        let mut live = serve(log(false));
        let first = monitor
            .check_for_changes(did)
            .await
            .expect("first sweep")
            .expect("held identity");
        assert_eq!(first.len(), 1);
        assert!(
            first[0].is_new,
            "the sweep that finds a change reports it as new"
        );

        let second = monitor
            .check_for_changes(did)
            .await
            .expect("second sweep")
            .expect("held identity");
        assert_eq!(second.len(), 1, "a found change stands on the next sweep");
        assert_eq!(second[0].cid, "bafy_standing");
        assert!(!second[0].is_new, "a standing change is not news twice");

        live.delete();
        serve(log(true));
        let after = monitor
            .check_for_changes(did)
            .await
            .expect("sweep after override")
            .expect("held identity");
        assert!(after.is_empty(), "a nullified change no longer stands");
    }

    /// Alert created_at matches the audit log timestamp for deadline computation.
    #[tokio::test]
    async fn test_ac6_3_created_at_matches_audit_log() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:ac63time";

        let (device_pub, _device_priv) = setup_identity(core, did);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        let expected_timestamp = "2026-03-29T12:34:56.789Z";

        let other_kp = crypto::generate_p256_keypair().expect("keygen");
        let genesis_op = crypto::build_did_plc_genesis_op(
            &DidKeyUri(device_pub.key_id.clone()),
            &other_kp.key_id,
            &other_kp.private_key_bytes,
            "test.bsky.social",
            "https://pds.test",
        )
        .expect("build genesis op");

        let operation: serde_json::Value =
            serde_json::from_str(&genesis_op.signed_op_json).expect("parse op json");

        let audit_log = serde_json::json!([{
            "did": did,
            "cid": "bafy_ac63_genesis",
            "createdAt": expected_timestamp,
            "nullified": false,
            "operation": operation
        }]);

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(audit_log);
        });

        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].created_at, expected_timestamp,
            "created_at must match the audit log timestamp for frontend deadline computation"
        );
    }

    /// Network error returns Err, check_all sets check_failed for that identity.
    #[tokio::test]
    async fn test_ac6_7_network_error_graceful_handling() {
        use httpmock::prelude::*;

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &crate::test_support::core().with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        let did = "did:plc:ac67net";

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(500);
        });

        let result = monitor.check_for_changes(did).await;
        assert!(result.is_err(), "Network error should return Err");
        match result.unwrap_err() {
            MonitorError::NetworkError { .. } => {}
            _ => panic!("Expected NetworkError"),
        }
    }

    /// Empty audit log (newly created identity) returns no changes.
    #[tokio::test]
    async fn test_ac6_8_empty_audit_log() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:plc:ac68empty";

        let _ = setup_identity(core, did);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!([]));
        });

        let changes = monitor
            .check_for_changes(did)
            .await
            .expect("check failed")
            .expect("held identity");
        assert_eq!(changes.len(), 0, "Empty audit log should return no changes");
    }

    /// Only a did:plc has a PLC audit log to monitor.
    #[test]
    fn only_did_plc_is_monitorable() {
        assert!(is_monitorable("did:plc:abc123"));
        assert!(!is_monitorable("did:web:example.com"));
        // The prefix check is anchored, so a did:web whose domain merely mentions did:plc
        // is still not monitorable.
        assert!(!is_monitorable("did:web:did:plc:decoy.example"));
    }

    /// A did:web is omitted from the sweep rather than reported as a failed check, and no
    /// request is spent asking plc.directory about a DID it has never heard of.
    #[tokio::test]
    async fn did_web_identity_is_omitted_from_sweep() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did = "did:web:monitor-skip.example";
        let store = core.identities();
        let _ = store.add_identity(did);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        // Any audit-log fetch for this DID would land here. It must never be reached.
        let audit_mock = mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did}/log/audit"));
            then.status(404);
        });

        let statuses = monitor.check_all().await.expect("check_all failed");

        assert!(
            !statuses.iter().any(|s| s.did == did),
            "a did:web must not appear in the sweep at all, and above all not as check_failed"
        );
        audit_mock.assert_calls(0);
    }

    /// Multi-identity: both identities authorized, no alerts.
    #[tokio::test]
    async fn test_ac6_1_multi_identity_all_authorized() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did_alice = "did:plc:ac61alice";
        let did_bob = "did:plc:ac61bob";
        let (alice_pub, alice_priv) = setup_identity(core, did_alice);
        let (bob_pub, bob_priv) = setup_identity(core, did_bob);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        // Alice: genesis signed by alice's device key
        let alice_rot = crypto::generate_p256_keypair().expect("keygen");
        let alice_genesis = crypto::build_did_plc_genesis_op(
            &alice_rot.key_id,
            &DidKeyUri(alice_pub.key_id.clone()),
            &alice_priv,
            "alice.bsky.social",
            "https://pds.alice",
        )
        .expect("build alice genesis");
        let alice_op: serde_json::Value =
            serde_json::from_str(&alice_genesis.signed_op_json).expect("parse");

        // Bob: genesis signed by bob's device key
        let bob_rot = crypto::generate_p256_keypair().expect("keygen");
        let bob_genesis = crypto::build_did_plc_genesis_op(
            &bob_rot.key_id,
            &DidKeyUri(bob_pub.key_id.clone()),
            &bob_priv,
            "bob.bsky.social",
            "https://pds.bob",
        )
        .expect("build bob genesis");
        let bob_op: serde_json::Value =
            serde_json::from_str(&bob_genesis.signed_op_json).expect("parse");

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did_alice}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!([{
                    "did": did_alice, "cid": "bafy_alice1",
                    "createdAt": "2026-03-29T00:00:00Z",
                    "nullified": false, "operation": alice_op
                }]));
        });

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did_bob}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!([{
                    "did": did_bob, "cid": "bafy_bob1",
                    "createdAt": "2026-03-29T00:00:00Z",
                    "nullified": false, "operation": bob_op
                }]));
        });

        let statuses = monitor.check_all().await.expect("check_all failed");
        // Filter to our test DIDs (other parallel tests may register additional DIDs)
        let alice_status = statuses.iter().find(|s| s.did == did_alice).unwrap();
        assert!(
            alice_status.unauthorized_changes.is_empty(),
            "Alice should have no alerts"
        );
        let bob_status = statuses.iter().find(|s| s.did == did_bob).unwrap();
        assert!(
            bob_status.unauthorized_changes.is_empty(),
            "Bob should have no alerts"
        );
    }

    /// Multi-identity: one authorized, one unauthorized.
    #[tokio::test]
    async fn test_ac6_2_multi_identity_mixed_auth() {
        let core = &crate::test_support::core();
        use httpmock::prelude::*;

        let did_alice = "did:plc:ac62alice";
        let did_bob = "did:plc:ac62bob";
        let (alice_pub, alice_priv) = setup_identity(core, did_alice);
        let (bob_pub, _bob_priv) = setup_identity(core, did_bob);

        let mock_server = MockServer::start();
        let client = crate::pds_client::new_for_test(mock_server.base_url());
        let core = &core.with_pds_client(client.clone());
        let monitor = PlcMonitor::new(core);

        // Alice: genesis signed by alice's device key → authorized
        let alice_rot = crypto::generate_p256_keypair().expect("keygen");
        let alice_genesis = crypto::build_did_plc_genesis_op(
            &alice_rot.key_id,
            &DidKeyUri(alice_pub.key_id.clone()),
            &alice_priv,
            "alice.bsky.social",
            "https://pds.alice",
        )
        .expect("build alice genesis");
        let alice_op: serde_json::Value =
            serde_json::from_str(&alice_genesis.signed_op_json).expect("parse");

        // Bob: genesis signed by a DIFFERENT key → unauthorized
        let bob_other = crypto::generate_p256_keypair().expect("keygen");
        let bob_genesis = crypto::build_did_plc_genesis_op(
            &DidKeyUri(bob_pub.key_id.clone()),
            &bob_other.key_id,
            &bob_other.private_key_bytes,
            "bob.bsky.social",
            "https://pds.bob",
        )
        .expect("build bob genesis");
        let bob_op: serde_json::Value =
            serde_json::from_str(&bob_genesis.signed_op_json).expect("parse");

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did_alice}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!([{
                    "did": did_alice, "cid": "bafy_alice1",
                    "createdAt": "2026-03-29T00:00:00Z",
                    "nullified": false, "operation": alice_op
                }]));
        });

        mock_server.mock(|when, then| {
            when.method(GET).path(format!("/{did_bob}/log/audit"));
            then.status(200)
                .header("content-type", "application/json")
                .json_body(serde_json::json!([{
                    "did": did_bob, "cid": "bafy_bob1",
                    "createdAt": "2026-03-29T00:00:00Z",
                    "nullified": false, "operation": bob_op
                }]));
        });

        let statuses = monitor.check_all().await.expect("check_all failed");
        // Filter to our test DIDs (other parallel tests may register additional DIDs)
        let alice_status = statuses.iter().find(|s| s.did == did_alice).unwrap();
        assert!(
            alice_status.unauthorized_changes.is_empty(),
            "Alice should have no alerts"
        );

        let bob_status = statuses.iter().find(|s| s.did == did_bob).unwrap();
        assert_eq!(
            bob_status.unauthorized_changes.len(),
            1,
            "Bob should have one alert"
        );
    }

    // ── Classification shared with the wallet's own flows ──────────────────────

    /// A sweep that lands while a claim is unfinished, or after it was abandoned, has nothing
    /// to report: this device never held the identity.
    #[tokio::test]
    async fn an_unfinished_claim_is_left_out_of_the_sweep() {
        let core = &crate::test_support::core();
        let did = "did:plc:unfinishedclaim";
        PlcKey::device(core, did);
        let host = PlcKey::generate();
        let mut history = PlcHistory::new(did);
        history.push(&[&host], "a.test", &host);
        history.push(&[&host], "b.test", &host);

        let (_server, core) = history.serve(core);
        let statuses = PlcMonitor::new(&core).check_all().await.expect("sweep");
        assert!(statuses.is_empty(), "flagged: {statuses:?}");
    }

    /// Once the claim lands, everything up to it is history the device accepted, however the
    /// flow ended; anything after it is classified.
    #[tokio::test]
    async fn a_first_sweep_accepts_history_only_up_to_the_claim() {
        let core = &crate::test_support::core();
        let did = "did:plc:landedclaim";
        let (device, host) = (PlcKey::device(core, did), PlcKey::generate());
        let mut history = PlcHistory::new(did);
        history.push(&[&host], "a.test", &host);
        history.push(&[&device, &host], "a.test", &host);
        let hostile = history.push(&[&device, &host], "evil.test", &host);

        let (_server, core) = history.serve(core);
        let statuses = PlcMonitor::new(&core).check_all().await.expect("sweep");
        assert_eq!(cids(&statuses[0].unauthorized_changes), [hostile]);
    }

    /// The gap this refresh closes: a hostile operation followed by one of the wallet's own
    /// still alarms on the next sweep, and notifies once.
    #[tokio::test]
    async fn a_flow_does_not_swallow_a_hostile_operation() {
        let (core, fakes) = crate::test_support::core_with_fakes();
        let did = "did:plc:swallowed";
        let (device, host) = (PlcKey::device(&core, did), PlcKey::generate());
        let mut history = PlcHistory::new(did);
        history.push(&[&device, &host], "a.test", &device);
        absorb_log(&core, did, &history.json(), &[]);
        assert!(fakes.events.notifications().is_empty());

        let hostile = history.push(&[&device, &host], "evil.test", &host);
        history.push(&[&device, &host], "a.test", &device);
        let (_server, core) = history.serve(&core);
        crate::rotate_repo_key::refresh_cached_plc_state::<crate::failure::SharedFailure>(
            &core,
            did,
            |message| crate::failure::SharedFailure::KeychainError { message },
        )
        .await
        .expect("refresh");
        assert_eq!(fakes.events.notifications().len(), 1);

        let statuses = check_identity_status(&core).await.expect("sweep");
        assert_eq!(cids(&statuses[0].unauthorized_changes), [hostile]);
        assert_eq!(fakes.events.notifications().len(), 1);
    }

    /// A log that can't be classified leaves the cache alone, so the next sweep still alarms.
    /// A sweep holding a log from before the change landed can't retire the alarm either.
    #[tokio::test]
    async fn neither_a_bad_log_nor_a_stale_one_loses_a_change() {
        let core = &crate::test_support::core();
        let did = "did:plc:keepsalarm";
        let (device, host) = (PlcKey::device(core, did), PlcKey::generate());
        let mut history = PlcHistory::new(did);
        history.push(&[&device, &host], "a.test", &device);
        let before = history.json();
        absorb_log(core, did, &before, &[]);
        absorb_log(core, did, "not a log", &[]);
        assert_eq!(
            core.identities().get_plc_log(did).unwrap(),
            Some(before.clone())
        );

        let hostile = history.push(&[&device, &host], "evil.test", &host);
        absorb_log(core, did, &history.json(), &[]);
        absorb_log(core, did, &before, &[]);
        let (_server, core) = history.serve(core);
        let changes = PlcMonitor::new(&core).check_for_changes(did).await;
        assert_eq!(cids(&changes.expect("sweep").expect("held")), [hostile]);
    }

    fn cids(changes: &[UnauthorizedChange]) -> Vec<String> {
        changes.iter().map(|c| c.cid.clone()).collect()
    }
}
