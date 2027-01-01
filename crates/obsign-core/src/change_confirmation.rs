// pattern: Mixed (Functional Core classification + Imperative Shell commands)

//! "This was me": the user confirming a change to their identity that this device didn't sign.
//! The design and its reasons are in
//! `docs/design-plans/2026-12-30-confirm-own-identity-changes.md`.
//!
//! A confirmation covers one operation, by CID, and is signed by the device key over
//! [`signed_text`]. It never touches the monitor's standing record: [`split_confirmed`] leaves
//! confirmed changes out when alarms are reported. So a confirmation that is missing, unreadable
//! or wrongly signed means the alarm shows, and withdrawing one brings its alarm back.
//!
//! What may be confirmed is decided here, from the directory's log, whatever the screen sends:
//! see [`ChangeKind`]. Open changes are confirmed oldest first, because each builds on the one
//! before.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::SecondsFormat;
use crypto::{AuditEntry, DidKeyUri};
use serde::{Deserialize, Serialize};

use crate::claim::OpDiff;
use crate::failure::SharedFailure;
use crate::identity_store::IdentityStoreError;
use crate::oauth::Core;
use crate::plc_monitor::{open_alarms, stored_changes, UnauthorizedChange};
use crate::recovery::{
    build_op_diff, change_details, check_recovery_window, read_operation, ChangeDetails, OpState,
    RecoveryError,
};

/// First line of the signed text. It is not a DAG-CBOR map, so a confirmation's signature can't
/// be reused as an operation's.
const DOMAIN: &str = "obsign-plc-ack-v1";

/// What an unrecognised operation changed, which decides when it may be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ChangeKind {
    /// Only the handle. Confirmable at any time.
    HandleOnly,
    /// Anything else, with this device's key still first. Confirmable once the directory would
    /// no longer accept an undo.
    HostOrKeys,
    /// This device's key isn't first, in the operation or in the identity as it is now. Never
    /// confirmable: it would hide a loss of control.
    DeviceKeyNotFirst,
}

/// An unrecognised operation compared with the live one before it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeReview {
    pub kind: ChangeKind,
    /// Whether this device's key is first in the identity as it is now, whatever this operation
    /// did: claiming the identity again restores it without ending the alarm.
    pub device_key_first: bool,
    pub diff: OpDiff,
    #[serde(flatten)]
    pub details: ChangeDetails,
}

/// One stored confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Confirmation {
    cid: String,
    acknowledged_at: String,
    /// Device-key signature over [`signed_text`], base64url.
    signature: String,
}

/// A change the user confirmed.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedChange {
    pub acknowledged_at: String,
    #[serde(flatten)]
    pub change: UnauthorizedChange,
}

/// Every `message` is diagnostic only (ADR-0031).
#[derive(Debug, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConfirmError {
    #[error("no open alarm for this operation")]
    ChangeNotOpen,
    #[error("an earlier change has to be confirmed or undone first")]
    EarlierChangeOpen,
    /// See [`ChangeKind::DeviceKeyNotFirst`]. Also a change the log doesn't fully show.
    #[error("this change can't be confirmed")]
    NotConfirmable,
    #[error("this change can still be undone, so it can't be confirmed yet")]
    UndoWindowOpen,
    #[error("could not check the audit log: {message}")]
    LogUnreadable { message: String },
    #[error("signing failed: {message}")]
    SigningFailed { message: String },
    /// See [`SharedFailure`].
    #[error(transparent)]
    #[serde(untagged)]
    Shared(#[from] SharedFailure),
}

fn signed_text(did: &str, cid: &str, acknowledged_at: &str) -> String {
    format!("{DOMAIN}\n{did}\n{cid}\n{acknowledged_at}")
}

impl Confirmation {
    fn verifies(&self, did: &str, device_key: &DidKeyUri) -> bool {
        let text = signed_text(did, &self.cid, &self.acknowledged_at);
        URL_SAFE_NO_PAD
            .decode(&self.signature)
            .ok()
            .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
            .is_some_and(|signature| {
                crypto::verify_p256_signature(device_key, text.as_bytes(), &signature).is_ok()
            })
    }
}

/// Compare `change` with the live operation before it. `None` if the log can't show what it did:
/// it retired the identity, isn't in the log as first reported, or doesn't check out.
fn review(
    change: &UnauthorizedChange,
    log: &[AuditEntry],
    device_key: &DidKeyUri,
) -> Option<ChangeReview> {
    let live: Vec<&AuditEntry> = log.iter().filter(|e| !e.nullified).collect();
    let index = live
        .iter()
        .position(|e| e.cid == change.cid && e.operation == change.operation)?;
    let before = read_operation(&live, index.checked_sub(1)?).ok()?;
    let after = read_operation(&live, index).ok()?;
    if after.prev.as_ref() != Some(&before.cid) {
        return None;
    }
    let now = read_operation(&live, live.len() - 1).ok()?;

    let ranks_first = |keys: &[String]| keys.first() == Some(&device_key.0);
    let device_key_first = ranks_first(&now.rotation_keys);
    let kind = if !device_key_first || !ranks_first(&after.rotation_keys) {
        ChangeKind::DeviceKeyNotFirst
    } else if before.also_known_as != after.also_known_as
        && before.rotation_keys == after.rotation_keys
        && before.verification_methods == after.verification_methods
        && before.services == after.services
    {
        ChangeKind::HandleOnly
    } else {
        ChangeKind::HostOrKeys
    };

    let before_cid = before.cid.clone();
    let before = OpState::from(before);
    Some(ChangeReview {
        kind,
        device_key_first,
        diff: build_op_diff(&before, &after, &before_cid),
        details: change_details(&before, &after),
    })
}

/// Split standing changes into those still open and those covered by a valid confirmation, each
/// with its review. Without a usable device key nothing verifies, so all of them are open.
pub(crate) fn split_confirmed(
    core: &Core,
    did: &str,
    standing: Vec<UnauthorizedChange>,
    log: &[AuditEntry],
    confirmations: &[Confirmation],
) -> (Vec<UnauthorizedChange>, Vec<ConfirmedChange>) {
    if standing.is_empty() {
        return Default::default();
    }
    let device_key = match core.identities().get_or_create_device_key(did) {
        Ok(key) => DidKeyUri(key.key_id),
        Err(e) => {
            tracing::warn!(did, error = %e, "no device key to check confirmed changes with, reporting them all");
            return (standing, Vec::new());
        }
    };
    let (mut open, mut confirmed) = (Vec::new(), Vec::new());
    for mut change in standing {
        change.review = review(&change, log, &device_key);
        match confirmations
            .iter()
            .find(|c| c.cid == change.cid && c.verifies(did, &device_key))
        {
            Some(confirmation) => confirmed.push(ConfirmedChange {
                acknowledged_at: confirmation.acknowledged_at.clone(),
                change,
            }),
            None => open.push(change),
        }
    }
    (open, confirmed)
}

/// The stored confirmations, unchecked. A corrupt record is empty; a failed read is an error, so
/// that nothing is written over a record that may be intact.
pub(crate) fn stored_confirmations(
    core: &Core,
    did: &str,
) -> Result<Vec<Confirmation>, SharedFailure> {
    let corrupt = |e: &dyn std::fmt::Display| {
        tracing::warn!(did, error = %e, "corrupt confirmed changes, treating as none");
        Vec::new()
    };
    match core.identities().get_plc_acks(did) {
        Ok(Some(json)) => Ok(serde_json::from_str(&json).unwrap_or_else(|e| corrupt(&e))),
        Ok(None) => Ok(Vec::new()),
        Err(e @ IdentityStoreError::SerializationError { .. }) => Ok(corrupt(&e)),
        Err(e) => Err(e.into()),
    }
}

fn store_confirmations(
    core: &Core,
    did: &str,
    confirmations: &[Confirmation],
) -> Result<(), SharedFailure> {
    let json = serde_json::to_string(confirmations).map_err(|e| SharedFailure::KeychainError {
        message: format!("failed to serialize confirmed changes: {e}"),
    })?;
    Ok(core.identities().store_plc_acks(did, &json)?)
}

fn parse_log(json: &str) -> Result<Vec<AuditEntry>, ConfirmError> {
    crypto::parse_audit_log(json).map_err(|e| ConfirmError::LogUnreadable {
        message: e.to_string(),
    })
}

/// Tauri IPC command: record that the user made the change `operation_cid`. Re-reads the log and
/// applies [`ChangeKind`]'s rules to it. Returns the alarms still open.
pub async fn confirm_identity_change(
    core: &Core,
    did: String,
    operation_cid: String,
) -> Result<Vec<UnauthorizedChange>, ConfirmError> {
    let log_json = core
        .pds_client()
        .fetch_audit_log(&did)
        .await
        .map_err(|e| SharedFailure::from_plc_fetch("failed to fetch audit log", e))?;
    let log = parse_log(&log_json)?;
    let open = open_alarms(core, &did, &log_json).map_err(|e| ConfirmError::LogUnreadable {
        message: e.to_string(),
    })?;

    let position = open.iter().position(|c| c.cid == operation_cid);
    let change = &open[position.ok_or(ConfirmError::ChangeNotOpen)?];
    if position != Some(0) {
        return Err(ConfirmError::EarlierChangeOpen);
    }
    match change.review.as_ref().map(|r| r.kind) {
        Some(ChangeKind::HandleOnly) => {}
        Some(ChangeKind::HostOrKeys) => match check_recovery_window(core, &change.created_at) {
            Err(RecoveryError::RecoveryWindowExpired) => {}
            Ok(()) => return Err(ConfirmError::UndoWindowOpen),
            // A timestamp that can't be read doesn't show the window has closed.
            Err(_) => return Err(ConfirmError::NotConfirmable),
        },
        Some(ChangeKind::DeviceKeyNotFirst) | None => return Err(ConfirmError::NotConfirmable),
    }

    let signing_failed = |message| ConfirmError::SigningFailed { message };
    let acknowledged_at = core.utc_now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let sign = crate::identity_store::per_did_sign_closure(core.signer(), &did)
        .map_err(|e| e.classify(signing_failed))?;
    let signature = sign(signed_text(&did, &operation_cid, &acknowledged_at).as_bytes())
        .map_err(|e| signing_failed(e.to_string()))?;
    let confirmation = Confirmation {
        cid: operation_cid,
        acknowledged_at,
        signature: URL_SAFE_NO_PAD.encode(signature),
    };

    // Checked the way every sweep will, so a confirmation that wouldn't hold isn't reported as one.
    let (still_open, confirmed) =
        split_confirmed(core, &did, open, &log, std::slice::from_ref(&confirmation));
    if confirmed.is_empty() {
        return Err(signing_failed("the signature does not verify".to_string()));
    }

    let _guard = core.plc_log_lock();
    let mut confirmations = stored_confirmations(core, &did)?;
    confirmations.retain(|c| c.cid != confirmation.cid);
    confirmations.push(confirmation);
    store_confirmations(core, &did, &confirmations)?;
    Ok(still_open)
}

/// Tauri IPC command: take back a confirmation. The next sweep reports the change again.
pub fn withdraw_identity_change(
    core: &Core,
    did: String,
    operation_cid: String,
) -> Result<(), ConfirmError> {
    let _guard = core.plc_log_lock();
    let mut confirmations = stored_confirmations(core, &did)?;
    confirmations.retain(|c| c.cid != operation_cid);
    Ok(store_confirmations(core, &did, &confirmations)?)
}

/// Tauri IPC command: the changes the user confirmed, exactly the ones left out of the alarms.
pub fn list_confirmed_changes(
    core: &Core,
    did: String,
) -> Result<Vec<ConfirmedChange>, ConfirmError> {
    let _guard = core.plc_log_lock();
    let confirmations = stored_confirmations(core, &did)?;
    let standing = stored_changes(core, &did).map_err(SharedFailure::from)?;
    let log = match core.identities().get_plc_log(&did) {
        Ok(Some(json)) => parse_log(&json)?,
        Ok(None) => Vec::new(),
        Err(e) => return Err(SharedFailure::from(e).into()),
    };
    Ok(split_confirmed(core, &did, standing, &log, &confirmations).1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plc_history::{PlcHistory, PlcKey};
    use crate::plc_monitor::check_identity_status;
    use crate::recovery::{build_recovery_override, ValueChange};
    use crate::test_support::Fakes;
    use std::time::Duration;

    const DID: &str = "did:plc:thiswasme";
    const HOUR: Duration = Duration::from_secs(60 * 60);

    /// A claimed identity an hour after [`PlcHistory`]'s operations: this device's key first, the
    /// old host's second, and everything so far swept.
    struct Wallet {
        core: Core,
        fakes: Fakes,
        device: PlcKey,
        host: PlcKey,
        history: PlcHistory,
    }

    impl Wallet {
        async fn new() -> Self {
            let (core, fakes) = crate::test_support::core_with_fakes();
            let start = chrono::DateTime::parse_from_rfc3339("2026-12-30T01:00:00Z").unwrap();
            fakes.clock.set(start.into());
            let (device, host) = (PlcKey::device(&core, DID), PlcKey::generate());
            let mut history = PlcHistory::new(DID);
            history.push(&[&host], "a.test", &host);
            history.push(&[&device, &host], "a.test", &host);
            let wallet = Self {
                core,
                fakes,
                device,
                host,
                history,
            };
            assert!(wallet.sweep().await.is_empty());
            wallet
        }

        /// The host changes the handle. Returns the operation's CID.
        fn change_handle(&mut self, handle: &str) -> String {
            self.history
                .push(&[&self.device, &self.host], handle, &self.host)
        }

        /// A foreground sweep by an app launched just now. Returns the open alarms.
        async fn sweep(&self) -> Vec<UnauthorizedChange> {
            let (_server, core) = self.history.serve(&self.core);
            let mut statuses = check_identity_status(&core).await.expect("sweep");
            let status = statuses.pop().expect("the identity is swept");
            assert!(!status.check_failed);
            status.unauthorized_changes
        }

        async fn open(&self) -> Vec<String> {
            self.sweep().await.into_iter().map(|c| c.cid).collect()
        }

        async fn confirm(&self, cid: &str) -> Result<Vec<UnauthorizedChange>, ConfirmError> {
            let (_server, core) = self.history.serve(&self.core);
            confirm_identity_change(&core, DID.into(), cid.into()).await
        }

        fn confirmed(&self) -> Vec<String> {
            let listed = list_confirmed_changes(&self.core, DID.into()).expect("list");
            listed.into_iter().map(|c| c.change.cid).collect()
        }

        fn record(&self) -> Option<String> {
            self.core.identities().get_plc_acks(DID).unwrap()
        }
    }

    // ── The seven properties of the design note, in order ───────────────────────

    #[tokio::test]
    async fn a_confirmation_covers_one_operation() {
        let mut wallet = Wallet::new().await;
        let mine = wallet.change_handle("b.test");
        assert_eq!(wallet.open().await, [mine.as_str()]);
        assert!(wallet.confirm(&mine).await.expect("confirm").is_empty());

        let alerts = wallet.fakes.events.events().len();
        assert!(wallet.open().await.is_empty());
        assert_eq!(wallet.fakes.events.events().len(), alerts, "no takeover");
        let history = crate::plc_monitor::get_monitor_history(&wallet.core);
        assert_eq!(history.sweeps[0].unauthorized_found, 0);

        // The same key making the same kind of change again.
        let notified = wallet.fakes.events.notifications().len();
        let next = wallet.change_handle("evil.test");
        assert_eq!(wallet.open().await, [next]);
        assert_eq!(wallet.fakes.events.events().len(), alerts + 1);
        assert_eq!(wallet.fakes.events.notifications().len(), notified + 1);
    }

    /// The core's half: "Not now" and relaunching reach it only as more sweeps.
    #[tokio::test]
    async fn only_the_confirm_command_creates_a_confirmation() {
        let mut wallet = Wallet::new().await;
        let change = wallet.change_handle("b.test");
        for _ in 0..3 {
            wallet.fakes.clock.advance(48 * HOUR);
            assert_eq!(wallet.open().await, [change.as_str()]);
        }
        let log = wallet.history.json();
        crate::plc_monitor::absorb_log(&wallet.core, DID, &log, std::slice::from_ref(&change));
        assert_eq!(wallet.open().await, [change]);
        assert_eq!(wallet.record(), None);
    }

    #[tokio::test]
    async fn a_change_that_costs_the_device_first_place_cannot_be_confirmed() {
        type Attack = fn(&mut Wallet) -> String;
        let attacks: [(&str, Attack); 5] = [
            ("demoted", |w| {
                w.history.push(&[&w.host, &w.device], "a.test", &w.host)
            }),
            ("removed", |w| w.history.push(&[&w.host], "a.test", &w.host)),
            ("retired", |w| w.history.push_tombstone(&w.host)),
            ("signed by an unlisted key", |w| {
                let keys = [&w.device, &w.host];
                w.history.push(&keys, "b.test", &PlcKey::generate())
            }),
            ("a harmless change, then demoted", |w| {
                let first = w.change_handle("b.test");
                w.history.push(&[&w.host, &w.device], "b.test", &w.host);
                first
            }),
        ];
        for (name, attack) in attacks {
            let mut wallet = Wallet::new().await;
            let cid = attack(&mut wallet);
            for _ in 0..2 {
                let refused = wallet.confirm(&cid).await;
                assert!(
                    matches!(refused, Err(ConfirmError::NotConfirmable)),
                    "{name}: {refused:?}"
                );
                wallet.fakes.clock.advance(100 * HOUR);
            }
            assert!(wallet.open().await.contains(&cid), "{name}");
            assert_eq!(wallet.record(), None, "{name}");
        }
    }

    #[tokio::test]
    async fn a_host_or_key_change_waits_until_it_cannot_be_undone() {
        type Change = fn(&mut Wallet) -> String;
        let changes: [(&str, Change); 4] = [
            ("host address", |w| {
                let keys = [&w.device, &w.host];
                w.history
                    .push_with(&keys, &w.device, "a.test", "https://new.test", &w.host)
            }),
            ("signing key", |w| {
                let keys = [&w.device, &w.host];
                w.history
                    .push_with(&keys, &w.host, "a.test", "https://pds.test", &w.host)
            }),
            ("lower rotation key", |w| {
                let added = PlcKey::generate();
                w.history.push(&[&w.device, &added], "a.test", &w.host)
            }),
            ("host address and handle", |w| {
                let keys = [&w.device, &w.host];
                w.history
                    .push_with(&keys, &w.device, "b.test", "https://new.test", &w.host)
            }),
        ];
        for (name, change) in changes {
            let mut wallet = Wallet::new().await;
            let cid = change(&mut wallet);
            // To the last second the directory would still take an undo.
            for wait in [Duration::ZERO, 71 * HOUR] {
                wallet.fakes.clock.advance(wait);
                let refused = wallet.confirm(&cid).await;
                assert!(
                    matches!(refused, Err(ConfirmError::UndoWindowOpen)),
                    "{name}: {refused:?}"
                );
            }
            wallet.fakes.clock.advance(Duration::from_secs(1));
            wallet.confirm(&cid).await.expect(name);
            assert!(wallet.open().await.is_empty(), "{name}");
        }

        // A time that can't be read doesn't show that the wait is over.
        let mut wallet = Wallet::new().await;
        let added = PlcKey::generate();
        let keys = [&wallet.device, &added];
        let cid = wallet.history.push(&keys, "a.test", &wallet.host);
        wallet.history.set_created_at(&cid, "long ago");
        wallet.fakes.clock.advance(100 * HOUR);
        let refused = wallet.confirm(&cid).await;
        assert!(matches!(refused, Err(ConfirmError::NotConfirmable)));
    }

    #[tokio::test]
    async fn a_record_that_does_not_check_out_leaves_the_alarm_showing() {
        let mut wallet = Wallet::new().await;
        let change = wallet.change_handle("b.test");
        wallet.confirm(&change).await.expect("confirm");
        let record = wallet.record().expect("stored");
        let good: Vec<Confirmation> = serde_json::from_str(&record).unwrap();
        let good = &good[0];
        let account = crate::identity_store::plc_acks_account(DID);

        let signed = |key: &PlcKey, did: &str, cid: &str| Confirmation {
            signature: URL_SAFE_NO_PAD.encode(
                key.sign(signed_text(did, cid, &good.acknowledged_at).as_bytes())
                    .unwrap(),
            ),
            ..good.clone()
        };
        let json = |c: Confirmation| serde_json::to_vec(&[c]).unwrap();
        let bad: [(&str, Vec<u8>); 8] = [
            ("empty", b"[]".to_vec()),
            ("not JSON", b"{".to_vec()),
            ("not text", vec![0xff]),
            (
                "unsigned",
                json(Confirmation {
                    signature: String::new(),
                    ..good.clone()
                }),
            ),
            ("another key", json(signed(&wallet.host, DID, &change))),
            (
                "another identity",
                json(signed(&wallet.device, "did:plc:other", &change)),
            ),
            (
                "another operation",
                json(signed(&wallet.device, DID, "bafy_other")),
            ),
            (
                "another time",
                json(Confirmation {
                    acknowledged_at: "2026-12-30T02:00:00Z".into(),
                    ..good.clone()
                }),
            ),
        ];
        for (name, bytes) in bad {
            wallet.core.keys().store_item(&account, &bytes).unwrap();
            assert_eq!(wallet.open().await, [change.as_str()], "{name}");
            assert!(wallet.confirmed().is_empty(), "{name}");
        }
        wallet.core.keys().delete_item(&account).unwrap();
        assert_eq!(wallet.open().await, [change.as_str()], "missing");

        // A read that fails is reported, and nothing is written over what may be intact.
        wallet
            .core
            .keys()
            .store_item(&account, record.as_bytes())
            .unwrap();
        wallet.fakes.keys.fail_reads_of(Some(&account));
        assert_eq!(wallet.open().await, [change.as_str()], "unreadable");
        assert!(wallet.confirm(&change).await.is_err());
        assert!(withdraw_identity_change(&wallet.core, DID.into(), change.clone()).is_err());
        assert!(list_confirmed_changes(&wallet.core, DID.into()).is_err());
        wallet.fakes.keys.fail_reads_of(None);
        assert_eq!(wallet.record(), Some(record));
        assert!(wallet.open().await.is_empty());
    }

    #[tokio::test]
    async fn every_confirmation_is_listed_and_can_be_withdrawn() {
        let mut wallet = Wallet::new().await;
        let first = wallet.change_handle("b.test");
        let second = wallet.change_handle("c.test");
        wallet.confirm(&first).await.expect("first");
        wallet.confirm(&second).await.expect("second");
        assert_eq!(wallet.confirmed(), [first.as_str(), second.as_str()]);
        let listed = list_confirmed_changes(&wallet.core, DID.into()).unwrap();
        let listed = serde_json::to_value(&listed[0]).unwrap();
        assert_eq!(listed["acknowledgedAt"], "2026-12-30T01:00:00Z");
        assert_eq!(listed["signingKey"], wallet.host.id);
        assert_eq!(listed["review"]["handleChange"]["new"], "b.test");

        let notified = wallet.fakes.events.notifications().len();
        withdraw_identity_change(&wallet.core, DID.into(), first.clone()).expect("withdraw");
        assert_eq!(wallet.open().await, [first.as_str()]);
        assert_eq!(wallet.confirmed(), [second]);
        assert_eq!(wallet.fakes.events.notifications().len(), notified);
        wallet.confirm(&first).await.expect("confirmed again");
        assert!(wallet.open().await.is_empty());
    }

    #[tokio::test]
    async fn undoing_a_later_attack_keeps_confirmed_changes() {
        let mut wallet = Wallet::new().await;
        let mine = wallet.change_handle("b.test");
        // Too old to undo: going back past it would be refused by the directory.
        wallet.history.set_created_at(&mine, "2026-12-26T00:00:00Z");
        wallet.confirm(&mine).await.expect("confirm");
        let hostile = wallet.change_handle("evil.test");

        let (_server, core) = wallet.history.serve(&wallet.core);
        let undo = build_recovery_override(&core, DID, &hostile).await;
        let undo = undo.expect("override");
        assert_eq!(undo.signed_op["prev"], mine);
        assert_eq!(
            undo.signed_op["alsoKnownAs"],
            serde_json::json!(["at://b.test"])
        );
    }

    // ── The rest of the rules ───────────────────────────────────────────────────

    /// Taking a mistaken confirmation back first lets one undo cover both changes.
    #[tokio::test]
    async fn withdrawing_lets_one_undo_cover_both() {
        let mut wallet = Wallet::new().await;
        let mistaken = wallet.change_handle("evil.test");
        let before = wallet.history.head()["prev"].clone();
        wallet.confirm(&mistaken).await.expect("confirm");
        let hostile = wallet.change_handle("worse.test");
        withdraw_identity_change(&wallet.core, DID.into(), mistaken).expect("withdraw");

        let (_server, core) = wallet.history.serve(&wallet.core);
        let undo = build_recovery_override(&core, DID, &hostile).await;
        assert_eq!(undo.expect("override").signed_op["prev"], before);
    }

    #[tokio::test]
    async fn changes_are_confirmed_oldest_first() {
        let mut wallet = Wallet::new().await;
        let first = wallet.change_handle("b.test");
        let second = wallet.change_handle("c.test");
        assert!(matches!(
            wallet.confirm(&second).await,
            Err(ConfirmError::EarlierChangeOpen)
        ));
        let left = wallet.confirm(&first).await.expect("first");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].cid, second);
        assert!(matches!(
            wallet.confirm(&first).await,
            Err(ConfirmError::ChangeNotOpen)
        ));
    }

    /// The CID signed for is the operation's own, whatever the directory calls it, and the
    /// operation is the one the alarm showed.
    #[tokio::test]
    async fn a_relabelled_operation_cannot_be_confirmed() {
        let mut wallet = Wallet::new().await;
        let change = wallet.change_handle("b.test");
        wallet.history.relabel(&change, "bafy_other");
        let refused = wallet.confirm("bafy_other").await;
        assert!(matches!(refused, Err(ConfirmError::NotConfirmable)));

        // The alarm showed something else under the CID the log now gives the real operation.
        let mut wallet = Wallet::new().await;
        let change = wallet.change_handle("b.test");
        let shown = wallet.history.json().replace("b.test", "shown.test");
        crate::plc_monitor::absorb_log(&wallet.core, DID, &shown, &[]);
        let refused = wallet.confirm(&change).await;
        assert!(matches!(refused, Err(ConfirmError::NotConfirmable)));
    }

    /// What the alarm screen gets to describe a change, and what the device key signs.
    #[tokio::test]
    async fn the_review_says_whether_this_device_is_first_now() {
        let mut wallet = Wallet::new().await;
        let (device, host) = (&wallet.device, &wallet.host);
        wallet.history.push(&[host, device], "a.test", host);
        let review = wallet.sweep().await[0].review.clone().expect("review");
        assert_eq!(review.kind, ChangeKind::DeviceKeyNotFirst);
        assert!(!review.device_key_first);

        let (device, host) = (&wallet.device, &wallet.host);
        wallet.history.push(&[device, host], "a.test", device);
        let review = wallet.sweep().await[0].review.clone().expect("review");
        assert_eq!(review.kind, ChangeKind::DeviceKeyNotFirst);
        assert!(review.device_key_first);
    }

    #[tokio::test]
    async fn the_review_shows_before_and_after() {
        let mut wallet = Wallet::new().await;
        let added = PlcKey::generate();
        let keys = [&wallet.device, &added];
        wallet.history.push_with(
            &keys,
            &wallet.device,
            "b.test",
            "https://new.test",
            &wallet.host,
        );
        let open = wallet.sweep().await;
        let review = open[0].review.as_ref().expect("review");
        assert_eq!(review.kind, ChangeKind::HostOrKeys);
        assert_eq!(review.diff.added_keys, [added.id]);
        assert_eq!(review.diff.removed_keys, [wallet.host.id.clone()]);
        let service = &review.diff.changed_services[0];
        assert_eq!(service.old_endpoint.as_deref(), Some("https://pds.test"));
        assert_eq!(service.new_endpoint.as_deref(), Some("https://new.test"));
        assert_eq!(
            review.details.handle_change,
            Some(ValueChange {
                id: "handle".into(),
                old: Some("a.test".into()),
                new: Some("b.test".into()),
            })
        );
        let json = serde_json::to_value(&open[0]).unwrap();
        assert_eq!(json["review"]["kind"], "hostOrKeys");
        assert_eq!(json["review"]["keyOrderChanged"], false);
        assert_eq!(json["review"]["deviceKeyFirst"], true);

        // The stored record keeps only the change itself.
        let stored = wallet.core.identities().get_plc_alerts(DID).unwrap();
        assert!(!stored.unwrap().contains("review"));

        assert_eq!(
            signed_text("did:plc:x", "bafy", "2026-12-30T01:00:00Z"),
            "obsign-plc-ack-v1\ndid:plc:x\nbafy\n2026-12-30T01:00:00Z"
        );
    }
}
