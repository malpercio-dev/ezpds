//! admin-companion — Tauri backend entry point.
//!
//! The operator console's capabilities, layered on the device admin key: **multi-relay
//! pairing** (a versioned document of relays this device is paired to, with local id-based
//! selection), **claim a QR pairing code** (→ register this device's public key with a new
//! relay, append and activate), **signed admin requests** (every call carries the canonical
//! `X-Admin-*` envelope the relay verifies — the demo action is `generate_claim_code`),
//! **self-revoke** (a signed request sent to a specific relay's revoke endpoint),
//! **device management** (list a relay's registered devices and remotely revoke a lost
//! one — the loss response), and the **biometric-gate preference** that backs the
//! Settings screen. The terminal-native operator screens consume these commands over IPC.

#[cfg(target_os = "ios")]
mod apns;
mod device_key;
mod diagnostics;
mod keychain;
mod notification_routes;
mod notifications;
mod pairings;
mod relay_client;
mod signing;

/// Get-or-create the device's admin P-256 key and return its public form.
/// Idempotent: returns the same key on every call for a given install.
#[tauri::command]
fn get_or_create_device_key() -> Result<device_key::DevicePublicKey, device_key::DeviceKeyError> {
    device_key::get_or_create()
}

/// Pair this device with a relay by claiming a pairing code (typed manually or scanned
/// from the operator's QR). Registers the device's public key, appends the pairing to
/// the document, and makes it the active selection; returns the relay-assigned
/// `device_id`. `nickname` is the operator's local display name for this relay — it is
/// stored on-device only and never sent to the relay.
#[tauri::command]
async fn pair_device(
    relay_url: String,
    pairing_code: String,
    label: String,
    nickname: String,
) -> Result<String, relay_client::RelayClientError> {
    relay_client::pair(&relay_url, &pairing_code, &label, &nickname).await
}

/// Every stored pairing plus the active selection — the state behind the Home switcher
/// and the Settings server list. Local keychain read; no network.
#[tauri::command]
fn list_pairings() -> Result<pairings::PairingsState, relay_client::RelayClientError> {
    relay_client::list_pairings()
}

/// Select the pairing that unqualified actions (claim-code mint) target.
#[tauri::command]
fn set_active_pairing(id: String) -> Result<(), relay_client::RelayClientError> {
    relay_client::set_active_pairing(&id)
}

/// Rename a pairing's operator-chosen nickname. Local-only; no relay is contacted.
#[tauri::command]
fn rename_pairing(id: String, nickname: String) -> Result<(), relay_client::RelayClientError> {
    relay_client::rename_pairing(&id, &nickname)
}

/// Mint a single account claim code via a signed request to the paired relay. The
/// companion app's demo-lifesaver action.
#[tauri::command]
async fn generate_claim_code() -> Result<String, relay_client::RelayClientError> {
    relay_client::generate_claim_code().await
}

/// Revoke the given pairing's admin credential on its relay (signed self-revoke), then
/// remove the entry locally. Removal only after the relay confirms.
#[tauri::command]
async fn revoke_self(id: String) -> Result<(), relay_client::RelayClientError> {
    relay_client::revoke_self(&id).await
}

/// Forget the given pairing locally without contacting its relay — the fallback when a
/// server-side self-revoke can't reach it.
#[tauri::command]
fn unpair(id: String) -> Result<(), relay_client::RelayClientError> {
    relay_client::unpair(&id)
}

/// List every device registered on the given pairing's relay (active and revoked,
/// newest first) via a signed request — the Devices screen's data source.
#[tauri::command]
async fn list_admin_devices(
    pairing_id: String,
) -> Result<Vec<relay_client::AdminDevice>, relay_client::RelayClientError> {
    relay_client::list_devices(&pairing_id).await
}

/// Revoke another device's registration on the given pairing's relay — the loss
/// response: kill a lost device's credential from this one. Self-targets are refused
/// (`SELF_REVOKE_NOT_ALLOWED`); that flow is `revoke_self`.
#[tauri::command]
async fn revoke_admin_device(
    pairing_id: String,
    device_id: String,
) -> Result<relay_client::AdminDevice, relay_client::RelayClientError> {
    relay_client::revoke_device(&pairing_id, &device_id).await
}

/// Report the takedown status of an account, or of its blob `blob`, from the given
/// pairing's relay — the moderation screen's lookup. Id-addressed so a concurrent active-pairing switch can't redirect
/// which relay is asked.
#[tauri::command]
async fn get_subject_status(
    pairing_id: String,
    did: String,
    blob: Option<String>,
) -> Result<relay_client::SubjectStatus, relay_client::RelayClientError> {
    relay_client::get_subject_status(&pairing_id, &did, blob.as_deref()).await
}

/// Apply or clear a takedown of an account, or of its blob `blob`, on the given pairing's
/// relay. An operator action with deliberate friction: the UI arms an explicit confirmation and
/// runs the biometric gate before invoking this.
#[tauri::command]
async fn update_subject_status(
    pairing_id: String,
    did: String,
    blob: Option<String>,
    applied: bool,
) -> Result<relay_client::SubjectStatus, relay_client::RelayClientError> {
    relay_client::update_subject_status(&pairing_id, &did, blob.as_deref(), applied).await
}

/// Fetch an account's usage metrics (records/commits/blobs, total bytes, last-active)
/// from the given pairing's relay — the moderation screen's per-account readout.
/// Id-addressed like `get_subject_status`.
#[tauri::command]
async fn get_account_usage(
    pairing_id: String,
    did: String,
) -> Result<relay_client::AccountUsage, relay_client::RelayClientError> {
    relay_client::get_account_usage(&pairing_id, &did).await
}

/// Fetch an account's blob-storage metrics (blob count, bytes, quota + used %, largest
/// blob) from the given pairing's relay.
#[tauri::command]
async fn get_account_storage(
    pairing_id: String,
    did: String,
) -> Result<relay_client::AccountStorage, relay_client::RelayClientError> {
    relay_client::get_account_storage(&pairing_id, &did).await
}

/// Fetch the relay's server-health readout (row counts, firehose state, sweep
/// last-runs) — the Status screen's data source. Literal facts only; any staleness
/// judgment is the screen's. Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn get_server_health(
    pairing_id: String,
) -> Result<relay_client::ServerHealth, relay_client::RelayClientError> {
    relay_client::get_server_health(&pairing_id).await
}

/// Fetch the relay-status readout (is the upstream relay actually crawling/indexing us?)
/// from the given pairing's relay — the Home relay-status block's data source. Literal
/// facts only; the block applies its own gap thresholds. Id-addressed like
/// `get_server_health`.
#[tauri::command]
async fn get_relay_status(
    pairing_id: String,
) -> Result<relay_client::RelayStatus, relay_client::RelayClientError> {
    relay_client::get_relay_status(&pairing_id).await
}

/// Ask the given pairing's relay to crawl this PDS now (signed `POST`) — the "Request
/// crawl" action beside the relay-status block. The UI runs the biometric gate before
/// invoking this (it signs). Id-addressed so a concurrent active-pairing switch can't
/// redirect which relay the crawl is requested from.
#[tauri::command]
async fn request_crawl(
    pairing_id: String,
) -> Result<relay_client::RequestCrawlResult, relay_client::RelayClientError> {
    relay_client::request_crawl(&pairing_id).await
}

/// Fetch a page of the relay's account list (DID order, cursor pagination, optional
/// derived-status filter and handle/DID substring search) — the Accounts screen's data
/// source. Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn list_accounts(
    pairing_id: String,
    limit: Option<u32>,
    cursor: Option<String>,
    status: Option<String>,
    q: Option<String>,
) -> Result<relay_client::AccountList, relay_client::RelayClientError> {
    relay_client::list_accounts(
        &pairing_id,
        relay_client::ListAccountsQuery {
            limit,
            cursor,
            status,
            q,
        },
    )
    .await
}

/// Page the claim-code inventory from the given pairing's relay — every minted code
/// with its derived lifecycle status, newest first. Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn list_claim_codes(
    pairing_id: String,
    cursor: Option<String>,
) -> Result<relay_client::ClaimCodeInventory, relay_client::RelayClientError> {
    relay_client::list_claim_codes(&pairing_id, cursor).await
}

/// Revoke a claim code on the given pairing's relay — kill a minted-but-unredeemed
/// signup credential. A destructive signing action: the UI runs the biometric gate
/// before invoking this.
#[tauri::command]
async fn revoke_claim_code(
    pairing_id: String,
    code: String,
) -> Result<relay_client::RevokedClaimCode, relay_client::RelayClientError> {
    relay_client::revoke_claim_code(&pairing_id, &code).await
}

/// Page the server-wide admin audit log on the given pairing's relay — every privileged
/// admin action, newest first, attributed to the credential that signed it (master token
/// vs. a specific paired device). Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn list_audit(
    pairing_id: String,
    limit: Option<u32>,
    cursor: Option<String>,
    action: Option<String>,
    actor: Option<String>,
    subject: Option<String>,
) -> Result<relay_client::AuditPage, relay_client::RelayClientError> {
    relay_client::list_audit(
        &pairing_id,
        relay_client::ListAuditQuery {
            limit,
            cursor,
            action,
            actor,
            subject,
        },
    )
    .await
}

/// Page the in-flight device transfers on the given pairing's relay — every planned
/// device swap that can still advance, newest first, never carrying the transfer code.
/// Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn list_transfers(
    pairing_id: String,
    cursor: Option<String>,
) -> Result<relay_client::TransferList, relay_client::RelayClientError> {
    relay_client::list_transfers(&pairing_id, cursor).await
}

/// Cancel an in-flight device transfer on the given pairing's relay — interrupt a
/// pending device swap (the relay also tombstones an accepted target device credential;
/// existing account sessions are untouched). A destructive signing action: the UI runs
/// the biometric gate before invoking this.
#[tauri::command]
async fn cancel_transfer(
    pairing_id: String,
    transfer_id: String,
) -> Result<relay_client::CancelledTransfer, relay_client::RelayClientError> {
    relay_client::cancel_transfer(&pairing_id, &transfer_id).await
}

/// Revoke every credential of an account on the given pairing's relay — the operator
/// kill-switch for a compromised account (sessions, app passwords, OAuth grants,
/// promoted transfer-device tokens; the main password is untouched). Returns the
/// relay's literal per-family counts. This signs — the UI runs the biometric gate
/// before invoking this.
#[tauri::command]
async fn revoke_account_credentials(
    pairing_id: String,
    did: String,
) -> Result<relay_client::RevokedCredentials, relay_client::RelayClientError> {
    relay_client::revoke_account_credentials(&pairing_id, &did).await
}

/// Emit one firehose `#sync` for an account's current repo head on the given pairing's
/// relay, so relays and AppViews re-anchor to the repo. Returns the asserted `rev` and
/// the event's `seq`. This signs — the UI runs the biometric gate before invoking this.
#[tauri::command]
async fn resync_account_repo(
    pairing_id: String,
    did: String,
) -> Result<relay_client::ResyncedRepo, relay_client::RelayClientError> {
    relay_client::resync_account_repo(&pairing_id, &did).await
}

/// Page the spaces the given pairing's relay stores — the ones it governs *and* the ones it
/// only keeps members' repos in for a foreign authority. Id-addressed like `list_admin_devices`.
#[tauri::command]
async fn list_hosted_spaces(
    pairing_id: String,
    limit: Option<u32>,
    cursor: Option<String>,
    status: Option<String>,
) -> Result<relay_client::HostedSpaceList, relay_client::RelayClientError> {
    relay_client::list_hosted_spaces(
        &pairing_id,
        relay_client::ListHostedSpacesQuery {
            limit,
            cursor,
            status,
        },
    )
    .await
}

/// Apply or clear the operator takedown on one space on the given pairing's relay — the
/// per-space moderation lever, and the only action available for a space governed elsewhere.
/// Nothing stored is destroyed, so clearing it restores the space exactly. A destructive
/// signing action: the UI runs the biometric gate before invoking this.
#[tauri::command]
async fn set_space_takedown(
    pairing_id: String,
    uri: String,
    applied: bool,
) -> Result<relay_client::SpaceTakedown, relay_client::RelayClientError> {
    relay_client::set_space_takedown(&pairing_id, &uri, applied).await
}

#[tauri::command]
async fn set_account_email(
    pairing_id: String,
    did: String,
    email: String,
) -> Result<relay_client::RepairedEmail, relay_client::RelayClientError> {
    relay_client::set_account_email(&pairing_id, &did, &email).await
}

#[tauri::command]
async fn issue_reset_token(
    pairing_id: String,
    did: String,
) -> Result<relay_client::IssuedResetToken, relay_client::RelayClientError> {
    relay_client::issue_reset_token(&pairing_id, &did).await
}

/// Register this device for operator push alerts on the given pairing's relay, using the
/// device-global notification keypair. The APNs topic is the running bundle id. Reports
/// what actually happened (`REGISTERED` / `AWAITING_APNS_TOKEN` / `UNSUPPORTED`) rather
/// than pretending — no token yet and an older relay are both ordinary states.
#[tauri::command]
async fn register_for_notifications(
    app: tauri::AppHandle,
    pairing_id: String,
) -> Result<relay_client::NotificationRegistration, relay_client::RelayClientError> {
    let topic = app.config().identifier.clone();
    relay_client::register_notifications(&pairing_id, &topic).await
}

/// Re-pin the given pairing's notification sender keys from its relay and rebuild the
/// extension's pin mirror. Run on contact (Home load, pairing switch) — the re-pin cadence
/// bounds a compromised sender key's window, so this is a security property, not a cache
/// refresh. Returns the pinned set, or null when the relay predates notifications.
#[tauri::command]
async fn refresh_notification_sender_keys(
    pairing_id: String,
) -> Result<Option<Vec<pairings::SenderKey>>, relay_client::RelayClientError> {
    relay_client::refresh_sender_keys(&pairing_id).await
}

/// Take (and clear) the route a tapped operator alert parked — where the frontend should
/// land. The iOS tap handler fills the slot and emits `notification_route`; the frontend
/// drains it on mount (cold start) and on the event (warm foreground), and the take clears
/// it so one tap never navigates twice. `null` when no tap is pending.
#[tauri::command]
fn take_pending_notification_route() -> Option<notification_routes::PendingNotificationRoute> {
    notification_routes::take_pending_notification_route()
}

/// Whether the biometric (user-presence) gate on signing actions is enabled. Defaults to
/// `true` on a fresh install — signing is gated until the operator opts out in Settings.
/// Errors serialize through `RelayClientError::Keychain` (the app's one Serialize error).
#[tauri::command]
fn biometric_enabled() -> Result<bool, relay_client::RelayClientError> {
    Ok(keychain::get_biometric_enabled()?)
}

/// Persist the biometric-gate preference (the Settings toggle).
#[tauri::command]
fn set_biometric_enabled(enabled: bool) -> Result<(), relay_client::RelayClientError> {
    keychain::set_biometric_enabled(enabled)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
#[allow(
    clippy::expect_used,
    reason = "Tauri's run only fails when the app cannot start, which is fatal"
)]
pub fn run() {
    let builder = tauri::Builder::default().plugin(tauri_plugin_log::Builder::new().build());

    // The barcode-scanner (camera QR), biometric (Face ID / Touch ID user-presence gate),
    // and sharesheet (iOS Share Pane) plugins are all mobile-only. Registering them behind
    // `#[cfg(mobile)]` keeps the macOS host build — and the test suite that proves the
    // signing contract — free of dependencies it cannot compile.
    #[cfg(mobile)]
    let builder = builder
        .plugin(tauri_plugin_barcode_scanner::init())
        .plugin(tauri_plugin_biometric::init())
        .plugin(tauri_plugin_sharesheet::init());

    builder
        .invoke_handler(tauri::generate_handler![
            get_or_create_device_key,
            pair_device,
            list_pairings,
            set_active_pairing,
            rename_pairing,
            generate_claim_code,
            revoke_self,
            unpair,
            list_admin_devices,
            revoke_admin_device,
            get_subject_status,
            update_subject_status,
            get_account_usage,
            get_account_storage,
            get_server_health,
            get_relay_status,
            request_crawl,
            list_accounts,
            list_claim_codes,
            revoke_claim_code,
            list_audit,
            list_transfers,
            cancel_transfer,
            revoke_account_credentials,
            resync_account_repo,
            set_account_email,
            issue_reset_token,
            list_hosted_spaces,
            set_space_takedown,
            register_for_notifications,
            refresh_notification_sender_keys,
            take_pending_notification_route,
            biometric_enabled,
            set_biometric_enabled,
            diagnostics::export_diagnostics
        ])
        .setup(|_app| {
            // The APNs bridge: permission prompt + device-token registration. iOS-only —
            // the token callbacks land on the application delegate, which only exists there.
            #[cfg(target_os = "ios")]
            apns::register_for_remote_notifications(_app.handle());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running admin-companion");
}
