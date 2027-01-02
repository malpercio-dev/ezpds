<!--
  The root page: the app's whole step machine, a flat union whose nesting is spelled out
  in step names (per-step notes live on the OnboardingStep type below).

  Flows, from `add_identity` (the one situation question; `cameFromHome` gives it a Back):
  - Create: add_identity → identity_method → [did:plc: pds_config | new did:web:
    did_web_path → did_web_domain → pds_config] → claim_code → email → handle →
    [password] → loading → did_ceremony (did:web branch: did_web_ceremony) → did_success
    → { did:plc: shamir_backup → handle_registration; did:web: handle_registration }
    → complete → home. Every pre-submit step wires
    `onback` to the previous step. `pds_config` is a capability gate covering both create
    paths: no advertised `createCeremony` steers to `create_unavailable` (import one tap
    away, server kept), while an unreached host gets a retryable error instead — the rule
    lives in PdsConfigScreen. `complete` goes straight to `home`: there is no post-create
    OAuth round trip, and `finishCreateFlow()` registers the identity into IdentityStore
    (best-effort — see the comment there).
  - Import (claim): add_identity → identity_input → pds_auth → email_verification →
    review_operation → claim_success → home. An EXISTING did:web instead forks at
    identity_method → did_web_path → did_web_existing (`importDidWebIdentity`) and enters
    the outbound-migration flow at migration_start — a did:web has no claim ceremony;
    control is proven by the domain publish and the source-PDS password.
  - Recover: add_identity → recover_start → recover_shares → [recover_escrow] →
    recover_verify → recover_epilogue → recover_backup (ShamirBackupScreen reuse,
    `confirmRecoveryBackup` teardown) → recover_success → home.
  - Home: home → { protection | identity_detail → { move_or_rebuild → { migration_start |
    recovery_rebuild_start } | manage_identity → { change_handle | media_backup |
    did_document | advanced_tools → { self_held_kit_review | rotate_repo_key |
    endpoint_repair | remove_identity } } | app_passwords | my_agents →
    { agent_approval | enable_agent_accounts } |
    oauth_consent_approval | alert_detail → { recovery_override |
    confirm_change } } }, plus home → settings;
    `protection` itself reaches identity_detail and alert_detail. Each re-homed screen's
    `onback` returns to the door it hangs off; the two multi-entry surfaces record their
    origin in `alertReturnStep` / `identityReturnStep` (see their declarations).

  Launch (`onMount`) resolves, in order: a stranded removal, then a pending recovery
  epilogue, then the ordinary landing (identities → home, else add_identity) — where a
  cold-start notification tap outranks the alarm takeover. The takeover (`checkAndLand`,
  run at launch and on every `visibilitychange` foreground while on home/protection)
  lands on `alert_detail` for one alarmed identity or `protection` for several; the
  dismissal, re-alarm, and precedence rules live on `shownAlarms` / `landOnAlarm` /
  `goTo` below. The same app-open sweep fires opportunistic blob + repo backup passes
  and per-identity notification re-registration (`syncNotifications`).
-->
<script lang="ts">
  import { listen } from '@tauri-apps/api/event';
  import { onMount, onDestroy } from 'svelte';
  import AddIdentityScreen from '$lib/components/onboarding/AddIdentityScreen.svelte';
  import ServerGoneScreen from '$lib/components/onboarding/ServerGoneScreen.svelte';
  import IdentityMethodScreen from '$lib/components/onboarding/IdentityMethodScreen.svelte';
  import DidWebPathScreen from '$lib/components/onboarding/DidWebPathScreen.svelte';
  import DidWebDomainScreen from '$lib/components/onboarding/DidWebDomainScreen.svelte';
  import DidWebCeremonyScreen from '$lib/components/onboarding/DidWebCeremonyScreen.svelte';
  import DidWebMigrationReviewScreen from '$lib/components/onboarding/DidWebMigrationReviewScreen.svelte';
  import { didWebFromDomain, type DidWebHosting } from '$lib/did-web';
  import PdsConfigScreen from '$lib/components/onboarding/PdsConfigScreen.svelte';
  import CreateUnavailableScreen from '$lib/components/onboarding/CreateUnavailableScreen.svelte';
  import ClaimCodeScreen from '$lib/components/onboarding/ClaimCodeScreen.svelte';
  import EmailScreen from '$lib/components/onboarding/EmailScreen.svelte';
  import HandleScreen from '$lib/components/onboarding/HandleScreen.svelte';
  import PasswordScreen from '$lib/components/onboarding/PasswordScreen.svelte';
  import LoadingScreen from '$lib/components/onboarding/LoadingScreen.svelte';
  import DIDCeremonyScreen from '$lib/components/onboarding/DIDCeremonyScreen.svelte';
  import DIDSuccessScreen from '$lib/components/onboarding/DIDSuccessScreen.svelte';
  import ShamirBackupScreen from '$lib/components/onboarding/ShamirBackupScreen.svelte';
  import HandleRegistrationScreen from '$lib/components/onboarding/HandleRegistrationScreen.svelte';
  import CreateRegistrationFailedScreen from '$lib/components/onboarding/CreateRegistrationFailedScreen.svelte';
  import IdentityInputScreen from '$lib/components/onboarding/IdentityInputScreen.svelte';
  import PdsAuthScreen from '$lib/components/onboarding/PdsAuthScreen.svelte';
  import EmailVerificationScreen from '$lib/components/onboarding/EmailVerificationScreen.svelte';
  import ReviewOperationScreen from '$lib/components/onboarding/ReviewOperationScreen.svelte';
  import SuccessScreen from '$lib/components/onboarding/SuccessScreen.svelte';
  import RecoverStartScreen from '$lib/components/onboarding/RecoverStartScreen.svelte';
  import RecoverSharesScreen from '$lib/components/onboarding/RecoverSharesScreen.svelte';
  import RecoverEscrowScreen from '$lib/components/onboarding/RecoverEscrowScreen.svelte';
  import RecoverVerifyScreen from '$lib/components/onboarding/RecoverVerifyScreen.svelte';
  import RecoverEpilogueScreen from '$lib/components/onboarding/RecoverEpilogueScreen.svelte';
  import MigrationStartScreen from '$lib/components/onboarding/MigrationStartScreen.svelte';
  import DisasterRecoveryStartScreen from '$lib/components/onboarding/DisasterRecoveryStartScreen.svelte';
  import DisasterRecoveryProgressScreen from '$lib/components/onboarding/DisasterRecoveryProgressScreen.svelte';
  import MigrationSourceAuthScreen from '$lib/components/onboarding/MigrationSourceAuthScreen.svelte';
  import MigrationProgressScreen from '$lib/components/onboarding/MigrationProgressScreen.svelte';
  import MigrationReviewScreen from '$lib/components/onboarding/MigrationReviewScreen.svelte';
  import IdentityScreen from '$lib/components/home/IdentityScreen.svelte';
  import MoveOrRebuildScreen from '$lib/components/home/MoveOrRebuildScreen.svelte';
  import ManageIdentityScreen from '$lib/components/home/ManageIdentityScreen.svelte';
  import AdvancedToolsScreen from '$lib/components/home/AdvancedToolsScreen.svelte';
  import DIDDocumentScreen from '$lib/components/home/DIDDocumentScreen.svelte';
  import ChangeHandleScreen from '$lib/components/home/ChangeHandleScreen.svelte';
  import EndpointRepairScreen from '$lib/components/home/EndpointRepairScreen.svelte';
  import RotateRepoKeyScreen from '$lib/components/home/RotateRepoKeyScreen.svelte';
  import UpdateForSpacesScreen from '$lib/components/home/UpdateForSpacesScreen.svelte';
  import RekeyReviewScreen from '$lib/components/home/RekeyReviewScreen.svelte';
  import SelfHeldKitReviewScreen from '$lib/components/home/SelfHeldKitReviewScreen.svelte';
  import AppPasswordsScreen from '$lib/components/home/AppPasswordsScreen.svelte';
  import MediaBackupScreen from '$lib/components/home/MediaBackupScreen.svelte';
  import AlertDetailScreen from '$lib/components/home/AlertDetailScreen.svelte';
  import ConfirmChangeScreen from '$lib/components/home/ConfirmChangeScreen.svelte';
  import RecoveryOverrideScreen from '$lib/components/home/RecoveryOverrideScreen.svelte';
  import MyAgentsScreen from '$lib/components/home/MyAgentsScreen.svelte';
  import EnableAgentAccountsScreen from '$lib/components/home/EnableAgentAccountsScreen.svelte';
  import AgentClaimApprovalScreen from '$lib/components/home/AgentClaimApprovalScreen.svelte';
  import OAuthConsentApprovalScreen from '$lib/components/home/OAuthConsentApprovalScreen.svelte';
  import SettingsScreen from '$lib/components/home/SettingsScreen.svelte';
  import RemoveIdentityScreen from '$lib/components/home/RemoveIdentityScreen.svelte';
  import PasswordUnlockDialog from '$lib/components/home/PasswordUnlockDialog.svelte';
  import { createAccount, confirmShareBackup, confirmRekey, confirmSelfHeldKit, selfHeldKitInProgress, getPdsCapabilities, hasPdsCapability, confirmRecoveryBackup, getPendingRecoveryEpilogue, registerCreatedIdentity, importDidWebIdentity, listIdentities, listPendingRemovals, getStoredDidDoc, checkIdentityStatus, getBlobBackupStatus, runBlobBackup, getRepoBackupStatus, runRepoBackup, registerForNotifications, previewOAuthConsentByRequestId, takePendingNotificationRoute, NOTIFICATION_ROUTE_EVENT, isCodedError, type CreateAccountError, type PdsCapabilities, type IdentityInfo, type VerifiedClaimOp, type ClaimResult, type RekeyResult, type SelfHeldKitResult, type UnauthorizedChange, type IdentityStatus, type CollectedShare, type PendingNotificationRoute } from '$lib/ipc';
  import { alarmKey, decideAlarmLanding } from '$lib/alarm-landing';
  import { authenticateBiometric } from '$lib/biometric';
  import {
    recordRegistrationFailure,
    recordRegistrationOutcome,
  } from '$lib/notification-registration';
  import { resolveConsentIdentity } from '$lib/consent-route';
  import { loadIdentityCards } from '$lib/identity-cards';
  import { normalizePlcDocToW3c, extractHandle, extractPdsFromPlcDoc } from '$lib/did-doc-utils';
  import IdentityListHome from '$lib/components/home/IdentityListHome.svelte';
  import ProtectionScreen from '$lib/components/home/ProtectionScreen.svelte';
  import OnboardingShell from '$lib/components/ui/OnboardingShell.svelte';
  import SealEmblem from '$lib/components/ui/SealEmblem.svelte';
  import Button from '$lib/components/ui/Button.svelte';

  // ── Onboarding step type ─────────────────────────────────────────────────
  //
  // There is no dedicated 'error' step: when an error occurs (e.g. EXPIRED_CODE,
  // EMAIL_TAKEN), the app rewinds to the relevant screen and shows an inline error
  // below the input field, so the user can correct it without an extra modal.

  type OnboardingStep =
    | 'add_identity'
    // Not a flow of its own: the honest routing "My server is gone" leads to. It reads
    // the wallet's custody and hands the user either an identity's own "Move or rebuild"
    // door or the share recovery that has to precede one.
    | 'server_gone'
    | 'identity_method'
    | 'did_web_path'
    | 'did_web_domain'
    | 'did_web_existing'
    | 'did_web_ceremony'
    | 'pds_config'
    | 'create_unavailable'
    | 'claim_code'
    | 'email'
    | 'handle'
    | 'password'
    | 'loading'
    | 'did_ceremony'
    | 'did_success'
    | 'shamir_backup'
    | 'handle_registration'
    | 'create_registration_failed'
    | 'complete'
    | 'home'
    // The app-level Defend surface, opened from home's protection strip. Sits beside
    // `identity_detail` rather than under it: it is about the wallet, not one identity.
    | 'protection'
    // The instrument-panel identity surface and the two doors that hang off it. Depth is
    // spelled out in step names because this flat union is the app's only spatial model:
    // identity_detail → { move_or_rebuild, manage_identity → advanced_tools }.
    | 'identity_detail'
    | 'move_or_rebuild'
    | 'manage_identity'
    | 'advanced_tools'
    | 'did_document'
    | 'change_handle'
    | 'endpoint_repair'
    | 'rotate_repo_key'
    | 'update_for_spaces'
    | 'rekey_review'
    | 'rekey_backup'
    | 'rekey_success'
    | 'self_held_kit_review'
    | 'self_held_kit_backup'
    | 'self_held_kit_success'
    | 'app_passwords'
    | 'media_backup'
    | 'remove_identity'
    | 'alert_detail'
    | 'confirm_change'
    | 'enable_agent_accounts'
    | 'recovery_override'
    | 'my_agents'
    | 'agent_approval'
    | 'oauth_consent_approval'
    | 'settings'
    | 'identity_input'
    | 'pds_auth'
    | 'email_verification'
    | 'review_operation'
    | 'claim_success'
    | 'migration_start'
    | 'recovery_rebuild_start'
    | 'recovery_rebuild_progress'
    | 'migration_source_auth'
    | 'migration_progress'
    | 'migration_review'
    | 'migration_success'
    | 'recover_start'
    | 'recover_shares'
    | 'recover_escrow'
    | 'recover_verify'
    | 'recover_epilogue'
    | 'recover_backup'
    | 'recover_success';

  // ── State ────────────────────────────────────────────────────────────────

  let step = $state<OnboardingStep>('add_identity');
  // True once the user has reached `add_identity` from an existing wallet (via the
  // home screen's "add" action), so the entry screen can offer a Back-to-home
  // affordance. Stays false on first launch, where there is no home to return to.
  let cameFromHome = $state(false);
  let form = $state({ claimCode: '', email: '', handle: '', password: '', did: '', share3: '', share3Words: '', registeredHandle: '', handleOrDid: '' });
  // did:web hosting is self-hosted only for now: a Custos-served did.json would be rewritable
  // under a stolen session, which is exactly the key that authorises passwordless sign-in. The
  // `hosting` prop and its IPC plumbing stay in place so lifting the deferral is a UI change.
  const didWebHosting: DidWebHosting = 'self';
  let identityMethod = $state<'plc' | 'web'>('plc');
  let didWebDomain = $state('');
  // The server the user configured that turned out not to run the create ceremony, held so
  // the explanation can name it. Both the did:plc and did:web create paths pass through
  // `pds_config`, so this one gate covers each of them.
  let createUnavailablePdsUrl = $state('');
  // What the configured host advertises, captured by the `pds_config` gate's probe so later
  // steps read the answer instead of re-asking mid-flow.
  let hostCapabilities = $state<PdsCapabilities | null>(null);
  // Does this host let an account be created with no password? Drives whether `password` is a
  // step at all. A host that advertises nothing — including one that could not be reached —
  // reads as `false`, so the flow collects a password, which works against every server.
  let passwordOptional = $derived(hasPdsCapability(hostCapabilities, 'optionalPassword'));

  // ── Import flow state ────────────────────────────────────────────────────────
  let identityInfo = $state<IdentityInfo | null>(null);
  let verifiedClaim = $state<VerifiedClaimOp | null>(null);
  let claimResult = $state<ClaimResult | null>(null);

  /**
   * Per-field error messages displayed by each screen.
   * Cleared when the user navigates forward to the next step.
   */
  let errors = $state<{ claimCode?: string; email?: string; handle?: string; password?: string }>(
    {}
  );

  let selectedDid = $state<string | null>(null);
  let selectedDidDoc = $state<Record<string, unknown> | null>(null);
  let selectedDeviceKeyIsRoot = $state<boolean | null>(null);
  // The selected identity's device key is gone from the Secure Enclave; the detail
  // screen explains the signing entries it is already withholding.
  let selectedDeviceKeyUnusable = $state(false);

  /**
   * A pending consent request a tapped `login-approval` push handed the app (Phase C). Set only
   * by the notification router below; the consent screen opens straight on this request and it
   * is cleared the moment the screen is left, so a later manual "Sign in to an app" starts at
   * code entry as always.
   */
  let consentRequestId = $state<string | null>(null);
  /** Where "Update identity for Spaces" returns: Advanced, or home when a link opened it. */
  let spacesReturnStep = $state<OnboardingStep>('advanced_tools');

  let selectedAlertDid = $state<string | null>(null);
  let selectedAlertChanges = $state<UnauthorizedChange[]>([]);
  let changeToConfirm = $state<UnauthorizedChange | null>(null);
  /**
   * Where `alert_detail` returns to. The alarm is reachable from two places — the home
   * list's per-card strip and the identity screen's critical status panel — and a fixed
   * back path would eject the user out of the identity they were standing in.
   */
  let alertReturnStep = $state<OnboardingStep>('home');
  /**
   * Where `identity_detail` returns to — the same problem one tier up. An identity is now
   * reachable from the home list and from the Protection surface, and a fixed back path
   * would drop someone working through Protection's list back at the top of home.
   */
  let identityReturnStep = $state<OnboardingStep>('home');

  // ── Re-key (old-model upgrade) flow state ─────────────────────────────────
  // The re-key runs against an existing identity; the review screen produces the new Share 3,
  // which the backup screen then walks the user through saving before the staging teardown.
  let rekeyDid = $state<string | null>(null);
  let rekeyShare3 = $state('');
  let rekeyShare3Words = $state('');
  let rekeyBackupError = $state<string | null>(null);

  // ── Self-held Shamir kit (escrow-less recovery key, MM-456) ──────────────────
  let kitDid = $state<string | null>(null);
  let kitShare2 = $state('');
  let kitShare2Words = $state('');
  let kitShare3 = $state('');
  let kitShare3Words = $state('');
  let kitBackupError = $state<string | null>(null);
  /**
   * Whether the selected identity should be offered the escrow-less kit: its host answered
   * describeServer and advertised no `escrow`, or a kit is already mid-flight (which must be
   * finishable even if the host's answer changes underneath it).
   *
   * `null` while unknown, so the entry point is withheld rather than flickering in — a host
   * that could not be asked yields `reached: false` and no offer, which is the safe direction:
   * a Custos user wrongly offered this would land on a dead-end HOST_OFFERS_ESCROW screen.
   */
  let kitOfferedForSelected = $state<boolean | null>(null);

  // Fired unawaited per selection, so every write is gated on the DID still being the selected
  // one. Selecting A then B before A resolves would otherwise show B the verdict computed for A
  // — including offering the kit on an escrow-capable host, the exact dead end the `null` state
  // exists to prevent.
  async function resolveKitOffer(did: string, didDoc: Record<string, unknown>) {
    kitOfferedForSelected = null;
    try {
      const inProgress = await selfHeldKitInProgress(did);
      if (did !== selectedDid) return;
      if (inProgress) {
        kitOfferedForSelected = true;
        return;
      }
      const pdsUrl = extractPdsFromPlcDoc(didDoc);
      if (!pdsUrl) return;
      const capabilities = await getPdsCapabilities(pdsUrl);
      if (did !== selectedDid) return;
      kitOfferedForSelected = capabilities.reached && !capabilities.capabilities.includes('escrow');
    } catch (e) {
      console.warn('Self-held kit offer check failed:', e);
    }
  }

  let selectedRecoveryCid = $state<string | null>(null);
  let selectedRecoveryCreatedAt = $state<string | null>(null);

  // ── Recovery flow state ──────────────────────────────────────────────────
  let recoveryCollected = $state<CollectedShare[]>([]);
  // The NEW Share 3 produced by the rotation epilogue, for the backup walkthrough.
  let recoveryShare3 = $state('');
  let recoveryShare3Words = $state('');
  // True when the epilogue screen was entered from launch-time resume (an app
  // restart interrupted a prior recovery's share rotation).
  let recoveryResuming = $state(false);
  let recoveryBackupConfirmError = $state<string | null>(null);

  // ── Migration flow state ──────────────────────────────────────────────────
  // Each migration screen owns its own transient error/progress display; the page only threads
  // the values a later screen consumes (destination + email for the flow, the result for success).
  let migrationDid = $state('');
  let migrationEmail = $state('');
  let migrationInviteCode = $state<string | undefined>(undefined);
  let migrationDestPds = $state('');
  // Resolved source identity (from prepareMigration) for the source-auth screen's prefill + copy.
  let migrationSourceHandle = $state('');
  let migrationSourcePds = $state('');
  let migrationResult = $state<ClaimResult | null>(null);

  // ── Navigation helpers ───────────────────────────────────────────────────

  function goTo(next: OnboardingStep) {
    errors = {};
    // Any navigation ends the takeover framing: from here on the user chose to be where
    // they are, so the alarm surface's exit reads "Back" again rather than "Not now".
    alarmTakeover = false;
    step = next;
  }

  // ── Alarm takeover landing ────────────────────────────────────────────────

  /**
   * Alarms this app session has already interrupted the user with. In memory on purpose:
   * an alarm the user has seen should not re-take the app every time they foreground it,
   * but a relaunch is a fresh chance to be told something is rewriting their identity.
   * Persisting a dismissal across launches would let an attack be dismissed once, forever.
   */
  const shownAlarms = new Set<string>();

  /** True while the current screen was landed on by the takeover, not navigated to. */
  let alarmTakeover = $state(false);

  /**
   * Land on the alarm surface if the monitor's latest answer holds one the user has not
   * been shown. Called only from the launch and foreground paths, and only while the app
   * is sitting on home or Protection — an in-progress ceremony (a stranded removal, a
   * recovery epilogue, a migration) outranks re-showing an alarm, because interrupted key
   * material handling is the one thing more urgent than an alarm already raised.
   */
  function landOnAlarm(statuses: IdentityStatus[]) {
    if (step !== 'home' && step !== 'protection') return;

    const { landing, keys } = decideAlarmLanding(statuses, shownAlarms);
    if (landing.kind === 'none') return;
    for (const key of keys) shownAlarms.add(key);

    if (landing.kind === 'identity') {
      selectedAlertDid = landing.did;
      selectedAlertChanges = landing.changes;
      // Dismissal goes home, never back to the surface we bypassed on the way here.
      alertReturnStep = 'home';
      goTo('alert_detail');
    } else {
      goTo('protection');
    }
    alarmTakeover = true;
  }

  /**
   * A change was confirmed. What is still open is shown next, so it counts as shown: `alarmKey`
   * covers the whole set, and the smaller set would otherwise re-take the app as a new alarm.
   */
  function changeConfirmed(did: string, remaining: UnauthorizedChange[]) {
    if (remaining.length === 0) {
      goTo(alertReturnStep);
      return;
    }
    shownAlarms.add(alarmKey({ did, checkFailed: false, unauthorizedChanges: remaining }));
    selectedAlertChanges = remaining;
    goTo('alert_detail');
  }

  /** Run a foreground/launch monitor check and hand its answer to the landing decision. */
  function checkAndLand() {
    return checkIdentityStatus()
      .then(landOnAlarm)
      .catch((e) => {
        // A check we could not take is not an all-clear, but it is also not grounds to
        // interrupt: the home strip already reports the unverified reading.
        console.warn('PLC status check failed:', e);
      });
  }

  /**
   * Open "Update identity for Spaces" from an `obsign:/spaces?did=…` link — the one a space
   * writer shows when Custos refuses a write with `KemKeyNotPublished`. Only for a DID this
   * wallet manages (a link is a pointer anyone can craft); the screen itself still shows the
   * change and asks for biometrics before anything is signed or sent.
   */
  async function openUpdateForSpaces(did: string | null): Promise<boolean> {
    if (!did) return false;
    try {
      if (!(await listIdentities()).includes(did)) return false;
      selectedDid = did;
      try {
        selectedDidDoc = await getStoredDidDoc(did);
      } catch {
        selectedDidDoc = null;
      }
      selectedDeviceKeyIsRoot = null;
      selectedDeviceKeyUnusable = false;
      spacesReturnStep = 'home';
      goTo('update_for_spaces');
      return true;
    } catch (e) {
      console.warn('opening Update identity for Spaces failed:', e);
      return false;
    }
  }

  /**
   * Route a tapped notification (Phase C: push-to-approve). A `login-approval` tap opens the
   * consent approval screen straight on its pending request — the route is only a pointer;
   * the screen re-fetches everything it displays from the server by `request_id`. Navigation
   * happens only from a surface it is safe to leave (never out of a ceremony mid-flight), and
   * only for an identity this wallet actually manages: the route's `did` must be managed, or
   * there must be exactly one identity to act as. Returns whether it navigated.
   */
  async function handleNotificationRoute(route: PendingNotificationRoute | null): Promise<boolean> {
    if (!route) return false;
    const interruptible: OnboardingStep[] = [
      'home',
      'identity_detail',
      'protection',
      'settings',
      'oauth_consent_approval',
    ];
    if (!interruptible.includes(step)) return false;
    if (route.kind === 'update-for-spaces') return openUpdateForSpaces(route.did);
    if (route.kind !== 'login-approval' || !route.requestId) return false;
    try {
      const identities = await listIdentities();
      let did = route.did && identities.includes(route.did) ? route.did : null;
      if (!did) {
        // A route with no DID — the Camera-app QR path, where the handoff URL carries only a
        // request_id — or one naming an identity this wallet doesn't hold. Work out which
        // managed identity can answer: sole identity, else probe each identity's hosting PDS
        // for the request and let its login_hint disambiguate (see $lib/consent-route).
        const cards = await loadIdentityCards();
        did = await resolveConsentIdentity(route.requestId, cards, (probeDid, requestId) =>
          previewOAuthConsentByRequestId(probeDid, requestId)
        );
      }
      if (!did) return false;
      selectedDid = did;
      try {
        selectedDidDoc = await getStoredDidDoc(did);
      } catch {
        selectedDidDoc = null;
      }
      selectedDeviceKeyIsRoot = null;
      selectedDeviceKeyUnusable = false;
      identityReturnStep = 'home';
      consentRequestId = route.requestId;
      goTo('oauth_consent_approval');
      return true;
    } catch (e) {
      console.warn('notification route handling failed:', e);
      return false;
    }
  }

  // ── PDS configuration and OAuth event listener ──────────────────────

  function handleVisibilityChange() {
    // Protection is included for the same reason home is, only more so: it is the surface
    // whose entire subject is how fresh the wallet's reading of the public record is, and
    // it would be the worst place to sit showing an hour-old one after a foreground.
    if (document.visibilityState === 'visible' && (step === 'home' || step === 'protection')) {
      void checkAndLand();
    }
  }

  onMount(async () => {
    // Resume a stranded removal first. If a prior removal deleted the PDS account but was
    // interrupted before the tombstone + local wipe finished (e.g. iOS killed the app
    // mid-flow), the identity still exists locally but its account is gone. Route straight
    // to the removal screen, which resumes the tombstone-only retry rather than the request
    // flow — the latter would fail against the already-deleted account.
    let resumingRemoval = false;
    try {
      const pending = await listPendingRemovals();
      if (pending.length > 0) {
        const did = pending[0];
        selectedDid = did;
        try {
          selectedDidDoc = await getStoredDidDoc(did);
        } catch {
          // The DID doc may already be gone (a wipe that outran its marker clear); the
          // removal screen still resumes correctly from the marker alone.
          selectedDidDoc = null;
        }
        selectedDeviceKeyIsRoot = null;
        step = 'remove_identity';
        resumingRemoval = true;
      }
    } catch (e) {
      console.warn('listPendingRemovals failed on mount:', e);
    }

    // Resume an interrupted recovery share-rotation epilogue next. The epilogue is
    // mandatory — the lost device's share world must be voided — so a restart lands
    // back on the epilogue screen, which re-runs only the incomplete steps.
    let resumingRecovery = false;
    if (!resumingRemoval) {
      try {
        const pendingEpilogue = await getPendingRecoveryEpilogue();
        if (pendingEpilogue) {
          recoveryResuming = true;
          step = 'recover_epilogue';
          resumingRecovery = true;
        }
      } catch (e) {
        console.warn('getPendingRecoveryEpilogue failed on mount:', e);
      }
    }

    // If the user has claimed identities, skip to home (unless we're resuming a removal
    // or a recovery epilogue).
    if (!resumingRemoval && !resumingRecovery) {
      try {
        const identities = await listIdentities();
        if (identities.length > 0) {
          step = 'home';
          // A cold start caused by a notification tap: drain the parked route first (fast,
          // local) — a tapped consent prompt is minutes-perishable and the tap was an explicit
          // intent, so it wins this launch's landing. The alarm takeover is skipped only when
          // the route actually navigated; it re-fires on the next foreground regardless.
          const routed = await takePendingNotificationRoute()
            .then(handleNotificationRoute)
            .catch((e) => {
              console.warn('draining the pending notification route failed:', e);
              return false;
            });
          // Zero navigation between phone-unlock and the one clear action: ask the monitor
          // now and, if an identity is under attack, land on its alarm surface instead of
          // leaving it behind a strip. Unawaited — home renders immediately and the
          // takeover replaces it when the answer arrives, rather than holding the app on a
          // blank screen for a directory round trip that may never come back.
          if (!routed) void checkAndLand();
          // Opportunistic backup passes for opted-in identities: incremental and idempotent
          // by construction (content-addressed mirror / rev short-circuit), fire-and-forget so
          // the home screen never waits on them, and silent — failures surface the next time
          // the user opens the Media Backup screen. Media (blobs) and posts (repo CAR) are
          // independent opt-ins over the same iCloud location, so each runs on its own flag.
          for (const did of identities) {
            getBlobBackupStatus(did)
              .then((s) => (s.enabled ? runBlobBackup(did) : null))
              .catch((e) => {
                console.warn('opportunistic media backup pass failed:', did, e);
              });
            getRepoBackupStatus(did)
              .then((s) => (s.enabled ? runRepoBackup(did) : null))
              .catch((e) => {
                console.warn('opportunistic post backup pass failed:', did, e);
              });
            syncNotifications(did);
          }
        }
      } catch (e) {
        console.error('listIdentities failed on mount:', e);
        // First launch (empty Keychain) or Keychain error — continue to add_identity
      }
    }

    // Legacy users (PDS URL configured but no managed-dids) stay at add_identity.
    // PdsConfigScreen internally checks for saved PDS URL, so the "Create new
    // identity" path handles them correctly without additional logic here.

    // Warm-foreground notification taps: the iOS tap handler parks the route and emits this
    // event. Reading through take() (not the event payload) keeps one consumption path — a
    // route the cold-start drain already took is gone, so a tap can never navigate twice.
    listen(NOTIFICATION_ROUTE_EVENT, () => {
      void takePendingNotificationRoute()
        .then(handleNotificationRoute)
        .catch((e) => console.warn('handling a notification route event failed:', e));
    });
    // Note: We intentionally don't await listen() or return a cleanup function here.
    // Svelte 5's onMount does not await async cleanup return values (it would receive a
    // Promise, not the unlisten function). Since +page.svelte is the root page and never
    // unmounts during the app lifecycle, the listener persists for the app's lifetime,
    // which is the correct behavior.

    // PLC monitoring: check on app foreground
    document.addEventListener('visibilitychange', handleVisibilityChange);
  });

  onDestroy(() => {
    document.removeEventListener('visibilitychange', handleVisibilityChange);
  });

  // ── Account creation ─────────────────────────────────────────────────────

  async function submitAccount() {
    step = 'loading';
    errors = {};

    try {
      const result = await createAccount({
        claimCode: form.claimCode,
        email: form.email,
        handle: form.handle,
      });

      // Rust guarantees nextStep is 'did_creation' on success; unrecognized
      // PDS values fail deserialization and surface as CreateAccountError::Unknown.
      step = identityMethod === 'web' ? 'did_web_ceremony' : 'did_ceremony';
    } catch (raw: unknown) {
      // Guard against non-CreateAccountError shapes (e.g. JS runtime errors).
      if (isCodedError(raw)) {
        handleError(raw as CreateAccountError);
      } else {
        errors.handle = "Couldn't reach your account host. Check your connection.";
        step = 'handle';
      }
    }
  }

  /**
   * Report a submit failure on whichever step the user last typed into.
   *
   * The failures below are not about any one field, so they surface on the step the user was
   * on when they pressed Continue — `password` normally, but `handle` when this host takes
   * passwordless accounts and the password step never existed. Routing them to `password`
   * unconditionally would strand a passwordless signup on a screen the flow does not include,
   * with no way back.
   */
  function failToLastInputStep(message: string) {
    if (passwordOptional) {
      errors.handle = message;
      step = 'handle';
    } else {
      errors.password = message;
      step = 'password';
    }
  }

  function handleError(err: CreateAccountError) {
    switch (err.code) {
      case 'EXPIRED_CODE':
        errors.claimCode = 'This claim code has expired. Please request a new one.';
        step = 'claim_code';
        break;
      case 'REDEEMED_CODE':
        errors.claimCode = 'This claim code has already been used.';
        step = 'claim_code';
        break;
      case 'EMAIL_TAKEN':
        errors.email = 'An account with that email already exists.';
        step = 'email';
        break;
      case 'HANDLE_TAKEN':
        errors.handle = 'That handle is taken. Please choose another.';
        step = 'handle';
        break;
      case 'KEYCHAIN_ERROR':
        failToLastInputStep("Couldn't save credentials to your device. Try again.");
        break;
      case 'DEVICE_KEY_UNUSABLE':
        failToLastInputStep(
          "This device's signing key is gone, so it can't create a new identity. This happens after a backup is restored onto a device; set up on a device that still holds its key."
        );
        break;
      case 'NETWORK_ERROR':
        failToLastInputStep("Couldn't reach your account host. Check your connection.");
        break;
      case 'UNKNOWN':
      default:
        failToLastInputStep('Something went wrong. Please try again.');
        break;
    }
  }

  let backupConfirmError = $state<string | null>(null);

  async function confirmBackupAndContinue() {
    backupConfirmError = null;
    // The teardown destroys the last local copy of the recovery seed material, so it
    // is gated on user presence like every other irreversible operation.
    try {
      await authenticateBiometric('Confirm you have saved your recovery share');
    } catch (e) {
      console.warn('Backup confirmation biometric gate rejected:', e);
      backupConfirmError = 'Authentication was cancelled. Try again to finish your backup.';
      return;
    }
    // Fail closed: advancing without a successful teardown would either violate the
    // backup invariant (SHARE_NOT_STORED — Share 1 never reached its durable slot) or
    // report completion while sensitive staging material is still retained.
    try {
      await confirmShareBackup(form.did);
    } catch (e) {
      console.error('Ceremony staging teardown failed:', e);
      backupConfirmError =
        isCodedError(e) && e.code === 'SHARE_NOT_STORED'
          ? 'Your automatic iCloud share is not saved yet. Try again — if this keeps happening, reopen the app before continuing.'
          : 'Could not finalize the backup. Check device storage and try again.';
      return;
    }
    step = 'handle_registration';
  }

  // Mirror of confirmBackupAndContinue for the re-key epilogue: the biometric-gated teardown of
  // the per-DID re-key staging slot, fail-closed on a non-durable Share 1 (SHARE_NOT_STORED).
  async function confirmRekeyBackup() {
    rekeyBackupError = null;
    try {
      await authenticateBiometric('Confirm you have saved your recovery share');
    } catch (e) {
      console.warn('Re-key backup confirmation biometric gate rejected:', e);
      rekeyBackupError = 'Authentication was cancelled. Try again to finish your backup.';
      return;
    }
    try {
      await confirmRekey(rekeyDid ?? '');
    } catch (e) {
      console.error('Re-key staging teardown failed:', e);
      rekeyBackupError =
        isCodedError(e) && e.code === 'SHARE_NOT_STORED'
          ? 'Your automatic iCloud share is not saved yet. Try again — if this keeps happening, reopen the app before continuing.'
          : 'Could not finalize the backup. Check device storage and try again.';
      return;
    }
    step = 'rekey_success';
  }

  // Mirror of confirmRekeyBackup for the escrow-less kit. The gate is the same fail-closed
  // one — Share 1 must be durable before the staging slot (the only local home of Shares 2
  // and 3) is destroyed — and the copy names both shares the user just saved.
  async function confirmSelfHeldKitBackup() {
    kitBackupError = null;
    try {
      await authenticateBiometric('Confirm you have saved your recovery shares');
    } catch (e) {
      console.warn('Self-held kit backup confirmation biometric gate rejected:', e);
      kitBackupError = 'Authentication was cancelled. Try again to finish your backup.';
      return;
    }
    try {
      await confirmSelfHeldKit(kitDid ?? '');
    } catch (e) {
      console.error('Self-held kit staging teardown failed:', e);
      kitBackupError =
        isCodedError(e) && e.code === 'SHARE_NOT_STORED'
          ? 'Your automatic iCloud share is not saved yet. Try again — if this keeps happening, reopen the app before continuing.'
          : 'Could not finalize the backup. Check device storage and try again.';
      return;
    }
    step = 'self_held_kit_success';
  }

  // ── Finish the recovery flow ──────────────────────────────────────────────
  //
  // Mirrors confirmBackupAndContinue: the teardown destroys the last transient home
  // of the NEW recovery seed material, so it is biometric-gated and fails closed.
  async function confirmRecoveryBackupAndFinish() {
    recoveryBackupConfirmError = null;
    try {
      await authenticateBiometric('Confirm you have saved your new recovery share');
    } catch (e) {
      console.warn('Recovery backup biometric gate rejected:', e);
      recoveryBackupConfirmError = 'Authentication was cancelled. Try again to finish your backup.';
      return;
    }
    try {
      await confirmRecoveryBackup();
    } catch (e) {
      console.error('Recovery epilogue teardown failed:', e);
      recoveryBackupConfirmError =
        isCodedError(e) && e.code === 'SHARE_NOT_STORED'
          ? 'Your automatic iCloud share is not saved yet. Try again — if this keeps happening, reopen the app before continuing.'
          : 'Could not finalize the backup. Check device storage and try again.';
      return;
    }
    // A recovery lands the identity on a new device, whose notification key its Custos has
    // never seen — until this runs it is still sealing to a device the user no longer has. The
    // recovered DID is not threaded this far, and sweeping the managed set is the more robust
    // answer anyway: recovery is exactly when the wallet's idea of what it holds has changed.
    listIdentities()
      .then((dids) => dids.forEach(syncNotifications))
      .catch((e) => console.warn('post-recovery push registration pass failed:', e));
    step = 'recover_success';
  }

  // Two extra attempts with a short backoff before giving up. What this guards against is a
  // transient Keychain fault, which clears on its own far more often than it persists.
  const REGISTER_IDENTITY_ATTEMPTS = 3;
  const REGISTER_IDENTITY_BACKOFF_MS = 400;

  async function registerCreatedIdentityWithRetry(did: string, handle: string): Promise<boolean> {
    for (let attempt = 0; attempt < REGISTER_IDENTITY_ATTEMPTS; attempt++) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, REGISTER_IDENTITY_BACKOFF_MS * attempt));
      }
      try {
        await registerCreatedIdentity(did, handle);
        return true;
      } catch (e) {
        console.error(
          `Failed to register created identity in IdentityStore (attempt ${attempt + 1}/${REGISTER_IDENTITY_ATTEMPTS}):`,
          e
        );
      }
    }
    return false;
  }

  // Registering here is what makes the identity appear on the home screen: IdentityListHome
  // lists identities from IdentityStore alone, and the PDS OAuth flow never writes to it.
  //
  // A failure is reported rather than swallowed. This step used to advance to "You're all
  // set" no matter what, which meant a single failed write showed a success screen over an
  // empty wallet, survived force-quit, and left the share-recovery ceremony as the only exit.
  // The launch-time reconciliation in `reconcile_created_identity` is the backstop; this
  // screen is what stops the app from claiming success it did not achieve in the meantime.
  async function finishCreateFlow(handle: string) {
    form.registeredHandle = handle;
    const registered = await registerCreatedIdentityWithRetry(form.did, handle);
    if (registered) syncNotifications(form.did);
    step = registered ? 'complete' : 'create_registration_failed';
  }

  /**
   * Tell this identity's Custos where to send its pushes, and re-pin the sender keys it
   * publishes. One call does both — the backend re-pins on the same contact, because the moment
   * a device becomes reachable is the moment it needs the keys to verify what arrives.
   *
   * Fire-and-forget and silent, like the backup passes above: a missed registration costs
   * banners until the next launch, never data, and there is nothing a user could usefully do
   * about it from the screen they are on. Every ordinary "no" — a simulator with no APNs token,
   * an identity on a host that runs no relay — comes back as an outcome rather than a rejection,
   * so only genuine failures reach the console.
   *
   * Called at each onboarding flow's completion and once per app open for every managed
   * identity. That cadence is the design's compromise-window property rather than housekeeping:
   * a sender key the operator revokes keeps being trusted by this device until it next re-pins.
   */
  function syncNotifications(did: string) {
    // Fire-and-forget, but never silent: the outcome (or the failure code) lands in the
    // per-identity registration ledger Settings reads back. Before the ledger existed, an
    // identity whose registration failed on every open — a locked sovereign session, say —
    // could never receive a push, while the notification surface reported perfect health.
    registerForNotifications(did)
      .then((outcome) => recordRegistrationOutcome(did, outcome))
      .catch((e) => {
        recordRegistrationFailure(did, e);
        console.warn('push registration pass failed:', did, e);
      });
  }
</script>

<div class="app">
  {#if step === 'add_identity'}
    <AddIdentityScreen
      onfresh={() => goTo('identity_method')}
      onexisting={() => goTo('identity_input')}
      onlostwallet={() => goTo('recover_start')}
      onservergone={() => goTo('server_gone')}
      onback={cameFromHome ? () => goTo('home') : undefined}
    />

  {:else if step === 'server_gone'}
    <ServerGoneScreen
      onidentity={(card) => {
        selectedDid = card.did;
        selectedDidDoc = card.didDoc;
        selectedDeviceKeyIsRoot = card.deviceKeyIsRoot;
        selectedDeviceKeyUnusable = card.deviceKeyUnusable;
        // Back out of the identity panel returns here, not to home: the user is working a
        // list they reached deliberately, and a fixed back path would drop them out of it.
        identityReturnStep = 'server_gone';
        if (card.didDoc) void resolveKitOffer(card.did, card.didDoc);
        goTo('move_or_rebuild');
      }}
      onlostwallet={() => goTo('recover_start')}
      onback={() => goTo('add_identity')}
    />

  {:else if step === 'identity_method'}
    <IdentityMethodScreen
      onplc={() => { identityMethod = 'plc'; goTo('pds_config'); }}
      onweb={() => { identityMethod = 'web'; goTo('did_web_path'); }}
      onback={() => goTo('add_identity')}
    />
  {:else if step === 'did_web_path'}
    <DidWebPathScreen
      onselect={(origin) => {
        // Existing did:web identities enter the method-agnostic migration flow. New identities
        // continue through account provisioning; the ceremony uses these levers after the PDS
        // has issued its reserved repo key.
        goTo(origin === 'existing' ? 'did_web_existing' : 'did_web_domain');
      }}
      onback={() => goTo('identity_method')}
    />
  {:else if step === 'did_web_domain'}
    <DidWebDomainScreen
      bind:value={didWebDomain}
      onnext={() => goTo('pds_config')}
      onback={() => goTo('did_web_path')}
    />
  {:else if step === 'did_web_existing'}
    <DidWebDomainScreen
      bind:value={didWebDomain}
      onnext={async () => {
        // Bring the existing did:web under wallet management first — the migration
        // flow's path detection only classifies a MANAGED did:web as self-signed.
        // The screen renders any thrown coded error inline.
        const imported = await importDidWebIdentity(didWebDomain);
        migrationDid = imported.did;
        goTo('migration_start');
      }}
      onback={() => goTo('did_web_path')}
    />

  {:else if step === 'identity_input'}
    <IdentityInputScreen
      bind:value={form.handleOrDid}
      onnext={(info) => {
        identityInfo = info;
        goTo('pds_auth');
      }}
      onback={() => goTo('add_identity')}
    />
  {:else if step === 'pds_auth'}
    <PdsAuthScreen
      did={identityInfo!.did}
      handle={identityInfo!.handle}
      pdsUrl={identityInfo!.pdsUrl}
      onnext={() => goTo('email_verification')}
      onback={() => goTo('identity_input')}
    />
  {:else if step === 'email_verification'}
    <EmailVerificationScreen
      did={identityInfo!.did}
      onnext={(result) => {
        verifiedClaim = result;
        goTo('review_operation');
      }}
      onback={() => goTo('pds_auth')}
    />
  {:else if step === 'review_operation'}
    <ReviewOperationScreen
      did={identityInfo!.did}
      verifiedClaim={verifiedClaim!}
      onnext={(result) => {
        claimResult = result;
        syncNotifications(identityInfo!.did);
        goTo('claim_success');
      }}
      oncancel={() => goTo('identity_input')}
    />
  {:else if step === 'claim_success'}
    <SuccessScreen
      result={claimResult!}
      title="Identity claimed"
      subtitle="This device now holds the deciding key — you're in control of this identity."
      ondone={() => goTo('home')}
    />
  {:else if step === 'pds_config'}
    <PdsConfigScreen
      onnext={(capabilities) => {
        hostCapabilities = capabilities;
        goTo('claim_code');
      }}
      oncreateunavailable={(pdsUrl) => {
        createUnavailablePdsUrl = pdsUrl;
        goTo('create_unavailable');
      }}
      onback={() => goTo('add_identity')}
    />
  {:else if step === 'create_unavailable'}
    <CreateUnavailableScreen
      pdsUrl={createUnavailablePdsUrl}
      onimport={() => goTo('identity_input')}
      onchangeserver={() => goTo('pds_config')}
      onback={() => goTo('add_identity')}
    />
  {:else if step === 'claim_code'}
    <ClaimCodeScreen
      bind:value={form.claimCode}
      error={errors.claimCode}
      onnext={() => goTo('email')}
      onback={() => goTo('pds_config')}
    />
  {:else if step === 'email'}
    <EmailScreen
      bind:value={form.email}
      error={errors.email}
      onnext={() => goTo('handle')}
      onback={() => goTo('claim_code')}
    />
  {:else if step === 'handle'}
    <HandleScreen
      bind:value={form.handle}
      error={errors.handle}
      onnext={() => (passwordOptional ? submitAccount() : goTo('password'))}
      onback={() => goTo('email')}
    />
  {:else if step === 'password'}
    <PasswordScreen
      bind:value={form.password}
      error={errors.password}
      onnext={submitAccount}
      onback={() => goTo('handle')}
    />
  {:else if step === 'loading'}
    <LoadingScreen statusText="Creating your account…" />
  {:else if step === 'did_ceremony'}
    <DIDCeremonyScreen
      handle={form.handle}
      password={passwordOptional ? null : form.password}
      onsuccess={(result) => { form.did = result.did; form.share3 = result.share3; form.share3Words = result.share3Words; step = 'did_success'; }}
    />
  {:else if step === 'did_web_ceremony'}
    <DidWebCeremonyScreen
      domain={didWebDomain}
      handle={form.handle}
      password={passwordOptional ? null : form.password}
      hosting={didWebHosting}
      onsuccess={(result) => { form.did = result.did; form.share3 = result.share3; form.share3Words = result.share3Words; step = 'did_success'; }}
      onback={() => goTo(passwordOptional ? 'handle' : 'password')}
    />
  {:else if step === 'did_success'}
    <DIDSuccessScreen
      did={form.did}
      oncontinue={() => { step = identityMethod === 'web' ? 'handle_registration' : 'shamir_backup'; }}
    />
  {:else if step === 'shamir_backup'}
    <ShamirBackupScreen
      share3={form.share3}
      share3Words={form.share3Words}
      confirmError={backupConfirmError}
      oncomplete={confirmBackupAndContinue}
    />
  {:else if step === 'handle_registration'}
    <HandleRegistrationScreen
      handle={form.handle}
      did={form.did}
      onsuccess={(handle) => finishCreateFlow(handle)}
      ontimeout={(handle) => finishCreateFlow(handle)}
    />

  {:else if step === 'create_registration_failed'}
    <CreateRegistrationFailedScreen
      did={form.did}
      handle={form.registeredHandle}
      onregistered={() => { step = 'complete'; }}
      oncontinue={() => goTo('home')}
    />

  {:else if step === 'complete'}
    <OnboardingShell
      tone="signet"
      title="You're all set"
      subtitle="Your identity is ready. Your recovery key has been safely backed up."
    >
      {#snippet icon()}
        <SealEmblem>
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 11.5 2 2 4-4" /></svg>
        </SealEmblem>
      {/snippet}
      <Button onclick={() => goTo('home')}>Continue</Button>
    </OnboardingShell>

  {:else if step === 'home'}
    <IdentityListHome
      onadd={() => { cameFromHome = true; goTo('add_identity'); }}
      onselect={(did, didDoc, deviceKeyIsRoot, deviceKeyUnusable) => {
        selectedDid = did;
        selectedDidDoc = didDoc;
        selectedDeviceKeyIsRoot = deviceKeyIsRoot;
        selectedDeviceKeyUnusable = deviceKeyUnusable;
        identityReturnStep = 'home';
        void resolveKitOffer(did, didDoc);
        goTo('identity_detail');
      }}
      onalert={(did, changes) => {
        selectedAlertDid = did;
        selectedAlertChanges = changes;
        alertReturnStep = 'home';
        goTo('alert_detail');
      }}
      onprotection={() => goTo('protection')}
      onsettings={() => goTo('settings')}
      onrekey={(did) => {
        rekeyDid = did;
        rekeyBackupError = null;
        goTo('rekey_review');
      }}
      onrecover={(did) => {
        // The recovery ceremony's own entry screen resolves the identifier, so the
        // DID is prefilled rather than routed around: the user still sees which
        // identity they are recovering, and every downstream step is the ordinary,
        // already-tested flow. `cameFromHome` keeps the back path at the home list.
        //
        // did:plc only — `start_share_recovery` refuses any other method, so a did:web
        // must never reach here; the card withholds the offer and states its own remedy.
        if (!did.startsWith('did:plc:')) return;
        cameFromHome = true;
        form.handleOrDid = did;
        goTo('recover_start');
      }}
    />

  {:else if step === 'protection'}
    <ProtectionScreen
      takeover={alarmTakeover}
      onback={() => goTo('home')}
      onselect={(did, didDoc, deviceKeyIsRoot, deviceKeyUnusable) => {
        selectedDid = did;
        selectedDidDoc = didDoc;
        selectedDeviceKeyIsRoot = deviceKeyIsRoot;
        selectedDeviceKeyUnusable = deviceKeyUnusable;
        identityReturnStep = 'protection';
        void resolveKitOffer(did, didDoc);
        goTo('identity_detail');
      }}
      onalert={(did, changes) => {
        selectedAlertDid = did;
        selectedAlertChanges = changes;
        // Back from the alarm returns here, not to home: the user was working a list, and
        // ejecting them to the top of it after each review would lose their place in it.
        alertReturnStep = 'protection';
        goTo('alert_detail');
      }}
    />

  {:else if step === 'settings'}
    <SettingsScreen onback={() => goTo('home')} />

  {:else if step === 'my_agents'}
    <MyAgentsScreen
      did={selectedDid ?? ''}
      onback={() => goTo('identity_detail')}
      onapprove={() => goTo('agent_approval')}
      onprovision={() => goTo('enable_agent_accounts')}
    />

  {:else if step === 'enable_agent_accounts'}
    <EnableAgentAccountsScreen
      did={selectedDid ?? ''}
      handle={selectedDidDoc ? extractHandle(selectedDidDoc) : null}
      onback={() => goTo('my_agents')}
      ondone={() => goTo('my_agents')}
    />

  {:else if step === 'agent_approval'}
    <AgentClaimApprovalScreen
      did={selectedDid ?? ''}
      onback={() => goTo('my_agents')}
      ondone={() => goTo('my_agents')}
      onprovision={() => goTo('enable_agent_accounts')}
    />

  {:else if step === 'oauth_consent_approval'}
    <OAuthConsentApprovalScreen
      did={selectedDid ?? ''}
      handle={selectedDidDoc ? (extractHandle(selectedDidDoc) ?? undefined) : undefined}
      initialRequestId={consentRequestId ?? undefined}
      onback={() => {
        consentRequestId = null;
        goTo('identity_detail');
      }}
      ondone={() => {
        consentRequestId = null;
        goTo('identity_detail');
      }}
    />

  {:else if step === 'identity_detail'}
    <IdentityScreen
      did={selectedDid ?? ''}
      didDoc={selectedDidDoc ?? {}}
      deviceKeyIsRoot={selectedDeviceKeyIsRoot}
      deviceKeyUnusable={selectedDeviceKeyUnusable}
      onback={() => goTo(identityReturnStep)}
      onsignin={() => {
        // Manual entry always starts at code entry — a stale push route never leaks in here.
        consentRequestId = null;
        goTo('oauth_consent_approval');
      }}
      onapppasswords={() => goTo('app_passwords')}
      onagents={() => goTo('my_agents')}
      onmoveorrebuild={() => goTo('move_or_rebuild')}
      onmanage={() => goTo('manage_identity')}
      onalert={(changes) => {
        selectedAlertDid = selectedDid;
        selectedAlertChanges = changes;
        alertReturnStep = 'identity_detail';
        goTo('alert_detail');
      }}
      onrecover={selectedDeviceKeyUnusable && selectedDid?.startsWith('did:plc:')
        ? () => {
            cameFromHome = true;
            form.handleOrDid = selectedDid ?? '';
            goTo('recover_start');
          }
        : undefined}
    />

  {:else if step === 'move_or_rebuild'}
    <MoveOrRebuildScreen
      onback={() => goTo('identity_detail')}
      onmigrate={selectedDeviceKeyIsRoot === true
        ? () => {
            migrationDid = selectedDid ?? '';
            goTo('migration_start');
          }
        : undefined}
      onrebuild={selectedDeviceKeyIsRoot === true && selectedDid?.startsWith('did:plc:')
        ? () => {
            migrationDid = selectedDid ?? '';
            goTo('recovery_rebuild_start');
          }
        : undefined}
    />

  {:else if step === 'manage_identity'}
    <ManageIdentityScreen
      onback={() => goTo('identity_detail')}
      onchangehandle={selectedDeviceKeyIsRoot === true && selectedDid?.startsWith('did:plc:')
        ? () => goTo('change_handle')
        : undefined}
      onbackups={() => goTo('media_backup')}
      ondiddocument={() => goTo('did_document')}
      onadvanced={() => goTo('advanced_tools')}
    />

  {:else if step === 'advanced_tools'}
    <AdvancedToolsScreen
      onback={() => goTo('manage_identity')}
      onrotatekey={selectedDeviceKeyIsRoot === true && selectedDid?.startsWith('did:plc:')
        ? () => goTo('rotate_repo_key')
        : undefined}
      onrecoverykit={kitOfferedForSelected === true &&
      selectedDeviceKeyIsRoot === true &&
      selectedDid?.startsWith('did:plc:')
        ? () => {
            kitDid = selectedDid ?? '';
            kitBackupError = null;
            goTo('self_held_kit_review');
          }
        : undefined}
      onrepairendpoint={selectedDeviceKeyIsRoot === true && selectedDid?.startsWith('did:plc:')
        ? () => goTo('endpoint_repair')
        : undefined}
      onupdateforspaces={(selectedDeviceKeyIsRoot === true && selectedDid?.startsWith('did:plc:')) ||
      selectedDid?.startsWith('did:web:')
        ? () => {
            spacesReturnStep = 'advanced_tools';
            goTo('update_for_spaces');
          }
        : undefined}
      onremove={() => goTo('remove_identity')}
    />

  {:else if step === 'did_document'}
    <DIDDocumentScreen
      didDoc={selectedDidDoc ? normalizePlcDocToW3c(selectedDidDoc) : {}}
      onback={() => goTo('manage_identity')}
    />

  {:else if step === 'remove_identity'}
    <RemoveIdentityScreen
      did={selectedDid ?? ''}
      handle={selectedDidDoc ? (extractHandle(selectedDidDoc) ?? undefined) : undefined}
      onback={() => goTo('advanced_tools')}
      oncomplete={(wasLast) => {
        selectedDid = null;
        selectedDidDoc = null;
        selectedDeviceKeyIsRoot = null;
        goTo(wasLast ? 'add_identity' : 'home');
      }}
    />

  {:else if step === 'change_handle'}
    <ChangeHandleScreen
      did={selectedDid ?? ''}
      currentHandle={selectedDidDoc ? extractHandle(selectedDidDoc) : null}
      onback={() => goTo('manage_identity')}
      ondone={() => goTo('home')}
    />

  {:else if step === 'endpoint_repair'}
    <EndpointRepairScreen
      did={selectedDid ?? ''}
      currentEndpoint={selectedDidDoc ? extractPdsFromPlcDoc(selectedDidDoc) : null}
      onback={() => goTo('advanced_tools')}
      ondone={() => goTo('home')}
    />

  {:else if step === 'rotate_repo_key'}
    <RotateRepoKeyScreen
      did={selectedDid ?? ''}
      onback={() => goTo('advanced_tools')}
      ondone={() => goTo('home')}
    />

  {:else if step === 'update_for_spaces'}
    <UpdateForSpacesScreen
      did={selectedDid ?? ''}
      onback={() => goTo(spacesReturnStep)}
      ondone={() => goTo('home')}
    />

  {:else if step === 'rekey_review'}
    <RekeyReviewScreen
      did={rekeyDid ?? ''}
      onback={() => goTo('home')}
      ondone={(result: RekeyResult) => {
        rekeyShare3 = result.share3;
        rekeyShare3Words = result.share3Words;
        goTo('rekey_backup');
      }}
    />

  {:else if step === 'rekey_backup'}
    <ShamirBackupScreen
      share3={rekeyShare3}
      share3Words={rekeyShare3Words}
      confirmError={rekeyBackupError}
      oncomplete={confirmRekeyBackup}
    />

  {:else if step === 'rekey_success'}
    <OnboardingShell
      tone="signet"
      title="Recovery key added"
      subtitle="Your identity now has a recovery key, and your new shares are safely backed up. Nothing you rely on today has changed."
    >
      {#snippet icon()}
        <SealEmblem>
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 11.5 2 2 4-4" /></svg>
        </SealEmblem>
      {/snippet}
      <Button onclick={() => goTo('home')}>Done</Button>
    </OnboardingShell>

  {:else if step === 'self_held_kit_review'}
    <SelfHeldKitReviewScreen
      did={kitDid ?? ''}
      onback={() => goTo('advanced_tools')}
      ondone={(result: SelfHeldKitResult) => {
        kitShare2 = result.share2;
        kitShare2Words = result.share2Words;
        kitShare3 = result.share3;
        kitShare3Words = result.share3Words;
        goTo('self_held_kit_backup');
      }}
    />

  {:else if step === 'self_held_kit_backup'}
    <ShamirBackupScreen
      share2={kitShare2}
      share2Words={kitShare2Words}
      share3={kitShare3}
      share3Words={kitShare3Words}
      confirmError={kitBackupError}
      oncomplete={confirmSelfHeldKitBackup}
    />

  {:else if step === 'self_held_kit_success'}
    <OnboardingShell
      tone="signet"
      title="Recovery key added"
      subtitle="Your identity now has a recovery key, and all three shares are in your hands. Any two of them restore it — no host has to help."
    >
      {#snippet icon()}
        <SealEmblem>
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 11.5 2 2 4-4" /></svg>
        </SealEmblem>
      {/snippet}
      <Button onclick={() => goTo('home')}>Done</Button>
    </OnboardingShell>

  {:else if step === 'app_passwords'}
    <AppPasswordsScreen did={selectedDid ?? ''} onback={() => goTo('identity_detail')} />

  {:else if step === 'media_backup'}
    <MediaBackupScreen did={selectedDid ?? ''} onback={() => goTo('manage_identity')} />

  {:else if step === 'migration_start'}
    <MigrationStartScreen
      did={migrationDid}
      onnext={({ destPdsUrl, email, inviteCode, sourceHandle, sourcePdsUrl }) => {
        migrationDestPds = destPdsUrl;
        migrationEmail = email;
        migrationInviteCode = inviteCode;
        migrationSourceHandle = sourceHandle;
        migrationSourcePds = sourcePdsUrl;
        goTo('migration_source_auth');
      }}
      onback={() => goTo('move_or_rebuild')}
    />

  {:else if step === 'recovery_rebuild_start'}
    <DisasterRecoveryStartScreen
      did={migrationDid}
      onnext={({ destPdsUrl, email, inviteCode }) => {
        migrationDestPds = destPdsUrl;
        migrationEmail = email;
        migrationInviteCode = inviteCode;
        goTo('recovery_rebuild_progress');
      }}
      onback={() => goTo('move_or_rebuild')}
    />

  {:else if step === 'recovery_rebuild_progress'}
    <DisasterRecoveryProgressScreen
      did={migrationDid}
      email={migrationEmail}
      inviteCode={migrationInviteCode}
      onnext={() => goTo('migration_review')}
      onerror={() => {
        // Stay on the progress screen — it surfaces the error inline and offers Retry itself.
      }}
    />

  {:else if step === 'migration_source_auth'}
    <MigrationSourceAuthScreen
      did={migrationDid}
      handle={migrationSourceHandle}
      pdsUrl={migrationSourcePds}
      onnext={() => goTo('migration_progress')}
      onback={() => goTo('migration_start')}
    />

  {:else if step === 'migration_progress'}
    <MigrationProgressScreen
      did={migrationDid}
      email={migrationEmail}
      inviteCode={migrationInviteCode}
      onnext={() => goTo('migration_review')}
      oncancel={() => goTo('identity_detail')}
      onerror={() => {
        // Stay on the progress screen — it surfaces the error inline and offers Retry itself,
        // rather than rewinding. The parent has nothing to do on a per-leg failure.
      }}
    />

  {:else if step === 'migration_review'}
    {#if migrationDid.startsWith('did:web:')}
      <DidWebMigrationReviewScreen
        did={migrationDid}
        hosting={didWebHosting}
        onnext={(result) => { migrationResult = result; syncNotifications(migrationDid); goTo('migration_success'); }}
        oncancel={() => goTo('migration_start')}
      />
    {:else}
      <MigrationReviewScreen
        did={migrationDid}
        onnext={(result) => {
          migrationResult = result;
          // A migration repoints the identity at a Custos that has never seen this device: no
          // registration, no pinned sender keys. Without this the destination stays silent until
          // some future relaunch happens to run the app-open sweep.
          syncNotifications(migrationDid);
          goTo('migration_success');
        }}
        oncancel={() => goTo('identity_detail')}
      />
    {/if}

  {:else if step === 'migration_success'}
    <SuccessScreen
      result={migrationResult!}
      title="Migration complete"
      subtitle="Your identity now lives on its new host. Your identifier hasn't changed."
      pdsLabel="New host"
      destPdsLabel={migrationDestPds}
      ondone={() => goTo('home')}
    />

  {:else if step === 'recover_start'}
    <RecoverStartScreen
      bind:value={form.handleOrDid}
      onnext={(target) => {
        recoveryCollected = target.collected;
        goTo('recover_shares');
      }}
      onback={() => goTo('add_identity')}
    />

  {:else if step === 'recover_shares'}
    <RecoverSharesScreen
      bind:collected={recoveryCollected}
      onescrow={() => goTo('recover_escrow')}
      onverify={() => goTo('recover_verify')}
      onback={() => goTo('recover_start')}
    />

  {:else if step === 'recover_escrow'}
    <RecoverEscrowScreen
      onreleased={(share) => {
        recoveryCollected = [...recoveryCollected.filter((s) => s.index !== share.index), share];
        goTo('recover_shares');
      }}
      onback={() => goTo('recover_shares')}
    />

  {:else if step === 'recover_verify'}
    <RecoverVerifyScreen
      onanchored={() => {
        recoveryResuming = false;
        goTo('recover_epilogue');
      }}
      onback={() => goTo('recover_shares')}
    />

  {:else if step === 'recover_epilogue'}
    <RecoverEpilogueScreen
      resume={recoveryResuming}
      oncomplete={(result) => {
        recoveryShare3 = result.share3;
        recoveryShare3Words = result.share3Words;
        goTo('recover_backup');
      }}
    />

  {:else if step === 'recover_backup'}
    <ShamirBackupScreen
      share3={recoveryShare3}
      share3Words={recoveryShare3Words}
      confirmError={recoveryBackupConfirmError}
      oncomplete={confirmRecoveryBackupAndFinish}
    />

  {:else if step === 'recover_success'}
    <OnboardingShell
      tone="signet"
      title="Identity recovered"
      subtitle="This device now holds your identity's key. Your old backup shares are void; the new set is in place."
    >
      {#snippet icon()}
        <SealEmblem>
          <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 11.5 2 2 4-4" /></svg>
        </SealEmblem>
      {/snippet}
      <Button onclick={() => goTo('home')}>Go to my identities</Button>
    </OnboardingShell>

  {:else if step === 'alert_detail'}
    <AlertDetailScreen
      did={selectedAlertDid ?? ''}
      changes={selectedAlertChanges}
      backLabel={alarmTakeover ? 'Not now' : 'Back'}
      onback={() => goTo(alertReturnStep)}
      onclaim={() => {
        form.handleOrDid = selectedAlertDid ?? '';
        goTo('identity_input');
      }}
      onundo={(cid, createdAt) => {
        selectedRecoveryCid = cid;
        selectedRecoveryCreatedAt = createdAt;
        goTo('recovery_override');
      }}
      onconfirm={(change) => {
        changeToConfirm = change;
        goTo('confirm_change');
      }}
    />

  {:else if step === 'confirm_change' && selectedAlertDid && changeToConfirm}
    {@const did = selectedAlertDid}
    <ConfirmChangeScreen
      {did}
      change={changeToConfirm}
      onback={() => goTo('alert_detail')}
      onconfirmed={(remaining) => changeConfirmed(did, remaining)}
    />

  {:else if step === 'recovery_override'}
    <RecoveryOverrideScreen
      did={selectedAlertDid ?? ''}
      operationCid={selectedRecoveryCid ?? ''}
      createdAt={selectedRecoveryCreatedAt ?? ''}
      onback={() => goTo('alert_detail')}
      onsuccess={() => goTo('home')}
    />

  {/if}
</div>

<!-- Mounted once, above every step: `$lib/unlock` drives it when a locked identity's host has
     no passwordless sign-in. Renders nothing until an unlock actually needs a password. -->
<PasswordUnlockDialog />

<style>
  .app {
    /* A fixed viewport frame padded clear of the OS chrome. dvh (not vh) tracks the
       real visible height on iOS; overflow:hidden keeps the frame itself from
       scrolling — each screen owns its own scroll within the safe area. The 100vh
       declared first is the fallback for iOS < 16 (deployment floor is iOS 13),
       where dvh is unsupported and would otherwise leave the frame with no height. */
    height: 100vh;
    height: 100dvh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    padding-top: var(--safe-top);
    padding-right: var(--safe-right);
    padding-bottom: var(--safe-bottom);
    padding-left: var(--safe-left);
  }
</style>
