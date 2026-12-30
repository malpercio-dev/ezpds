// pattern: Imperative Shell

use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRef;
use custos_core::CoreState;

/// The state every `pds` handler extracts: the shared [`CoreState`] plus the fields only `pds`'s
/// features read. Core helpers take `&CoreState`; a `&AppState` reaches them through [`Deref`].
#[derive(Clone)]
pub struct AppState {
    pub core: CoreState,
    /// Bound Iroh QUIC endpoint, when `[iroh] enabled`. `None` when the tunnel is disabled.
    /// Handlers read `iroh.node_id` to advertise the pds's node id. Shared via Arc.
    pub iroh: Option<Arc<crate::iroh_tunnel::IrohState>>,
    /// Queue handle for the notification relay worker, present only when `[notifications]
    /// relay` names a relay. `None` is the feature's off switch at every send site: a trigger
    /// that finds it absent does nothing at all, which is why the whole feature is inert
    /// rather than merely quiet when unconfigured.
    pub notify_sender: Option<crate::notify_relay_client::NotifySender>,
    /// Outbound email sender (password reset, email confirmation, email update). The default
    /// `LogEmailSender` logs instead of sending, so tests and a fresh install need no mail server;
    /// `email.provider = "smtp"` swaps in real SMTP delivery. Shared via Arc.
    pub email: Arc<dyn crate::email::EmailSender>,
    /// Per-DID locks serializing each repo's logical write sequence (root read → commit CAS →
    /// post-commit GC) so one request's GC can never delete a concurrent same-repo write's
    /// freshly written blocks. Shared via Arc; see [`crate::record_write::RepoWriteLocks`].
    pub repo_write_locks: Arc<crate::record_write::RepoWriteLocks>,
    /// Per-DID leases that make block GC skip a repo while `getRepo` streams it. Shared via Arc;
    /// see [`crate::export_lease`].
    pub export_leases: Arc<crate::export_lease::ExportLeases>,
}

impl AppState {
    /// Turn notifications on: the relay queue `pds`'s own triggers send through, and the
    /// [`custos_core::notify::Notifier`] features push through. One switch, so the two
    /// never disagree about whether notifications are configured.
    pub fn set_notify_sender(&mut self, sender: crate::notify_relay_client::NotifySender) {
        let notifier = crate::notifications::RelayNotifier::new(self.core.clone(), sender.clone());
        self.core.notifier = Some(Arc::new(notifier));
        self.notify_sender = Some(sender);
    }
}

// Field access only, not a smart pointer: lets `state.db` and `helper(&state)` keep compiling
// where a helper takes `&CoreState`. Writes go through `state.core`.
impl Deref for AppState {
    type Target = CoreState;

    fn deref(&self) -> &CoreState {
        &self.core
    }
}

impl FromRef<AppState> for CoreState {
    fn from_ref(state: &AppState) -> CoreState {
        state.core.clone()
    }
}

#[cfg(test)]
impl AppState {
    /// `core` plus test defaults for the `pds`-owned fields: no iroh, notifications off, and the
    /// log email sender.
    pub async fn for_test(core: CoreState) -> AppState {
        AppState {
            iroh: None,
            notify_sender: None,
            email: Arc::new(crate::email::LogEmailSender),
            repo_write_locks: Arc::new(crate::record_write::RepoWriteLocks::new()),
            export_leases: Arc::default(),
            core,
        }
    }
}

#[cfg(test)]
pub(crate) async fn test_state() -> AppState {
    AppState::for_test(custos_core::test_support::test_state().await).await
}

#[cfg(test)]
pub async fn test_state_with_plc_url(plc_directory_url: String) -> AppState {
    AppState::for_test(custos_core::test_support::test_state_with_plc_url(plc_directory_url).await)
        .await
}
