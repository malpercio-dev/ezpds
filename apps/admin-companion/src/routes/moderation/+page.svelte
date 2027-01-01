<script lang="ts">
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import {
    getSubjectStatus,
    updateSubjectStatus,
    revokeAccountCredentials,
    type Pairing,
    type PairingsState,
    type SubjectStatus,
    type RevokedCredentials,
  } from '$lib/ipc';
  import { serverIdentity } from '$lib/server-identity';
  import { loadPinnedPairing } from '$lib/pinned-pairing';
  import { createArmedAction, type ArmedAction } from '$lib/armed-action.svelte';
  import { classifyRelayError, type ErrorView } from '$lib/errors';
  import ScreenShell from '$lib/components/ui/ScreenShell.svelte';
  import StatusChip from '$lib/components/ui/StatusChip.svelte';
  import Button from '$lib/components/ui/Button.svelte';
  import TextField from '$lib/components/ui/TextField.svelte';
  import ErrorState from '$lib/components/ui/ErrorState.svelte';
  import PinnedPairingGate from '$lib/components/ui/PinnedPairingGate.svelte';

  // The moderation screen: look up an account by DID on ONE relay, then apply or clear
  // a takedown of the account, or of one of its blobs by CID. Pinned to a single pairing at entry (see
  // $lib/pinned-pairing) like Devices. Takedown is the one operator action with
  // deliberate friction: the first tap ARMS an explicit confirmation that restates the
  // relay-confirmed target, and confirming runs the biometric gate before anything is
  // signed. The write always targets the DID (and CID) from the last successful lookup —
  // never a raw input field — so an edit between lookup and tap can't retarget a signed
  // takedown.

  type StatusView =
    | { kind: 'idle' }
    | { kind: 'loading' }
    | { kind: 'error'; view: ErrorView }
    | { kind: 'ready'; status: SubjectStatus };

  let pairingsView = $state<PairingsState | 'loading' | 'error'>('loading');
  let did = $state('');
  let statusView = $state<StatusView>({ kind: 'idle' });
  let cid = $state('');
  let blobView = $state<StatusView>({ kind: 'idle' });

  // The destructive flows are independent armed state machines — arming one must never
  // leave another half-armed — but every precondition treats any write in flight as a
  // lock, so two biometric prompts can never stack for the same account. The sweep additionally renders the relay's
  // literal per-family counts — route state, so a slower sweep can only land its result
  // under the lookup it targeted.
  const takedown = createArmedAction();
  const creds = createArmedAction();
  const blobTakedown = createArmedAction();
  const anyWriting = $derived(takedown.writing || creds.writing || blobTakedown.writing);
  let credsReport = $state<RevokedCredentials | null>(null);

  // Pinned once at entry: the pairing this screen reads from and signs for.
  let pairing = $state<Pairing | null>(null);

  onMount(async () => {
    const resolved = await loadPinnedPairing(page.url.searchParams);
    pairingsView = resolved.view;
    pairing = resolved.pairing;

    // Arriving from the account-detail screen (`?did=…`): pre-fill the lookup field
    // and run the lookup immediately — the DID came from this same relay's account
    // list, so making the operator retype (or re-tap) it would be pure friction. The
    // lookup still runs the normal path: the relay's answer, not the query param, is
    // what any later takedown targets.
    const requestedDid = page.url.searchParams.get('did');
    if (pairing && requestedDid) {
      did = requestedDid;
      if (didLooksValid) void lookup();
    }
  });

  const identity = $derived(pairing ? serverIdentity(pairing) : null);
  const trimmedDid = $derived(did.trim());
  // Structural pre-check only — the relay's DID validation is authoritative (a bad DID
  // comes back as a 400). This just keeps the lookup button honest for obvious junk.
  const didLooksValid = $derived(/^did:[a-z]+:\S+$/.test(trimmedDid));
  // The status panel reports the relay's answer for ONE did. Once the input drifts from
  // it, the panel — especially its takedown/restore action — is stale: require a fresh
  // lookup rather than let a signed write sit under an edited field.
  const stale = $derived(
    statusView.kind === 'ready' && trimmedDid !== statusView.status.subject.did,
  );

  const trimmedCid = $derived(cid.trim());
  // Structural pre-check only, like the DID's: a CIDv1 in base32, the form blob refs use.
  const cidLooksValid = $derived(/^b[a-z2-7]{20,}$/.test(trimmedCid));
  const blobStale = $derived(
    blobView.kind === 'ready' && trimmedCid !== blobView.status.subject.cid,
  );

  // Staleness invalidates every signed-action affordance at once: the armed confirms
  // (with their gate hints and failed-write retry panels) and the credential-sweep
  // report. Anything less leaves a live "retry" pointing at the previous lookup after
  // the input has moved on.
  $effect(() => {
    if (stale) {
      takedown.disarm();
      creds.disarm();
      credsReport = null;
      resetBlob();
    }
  });
  $effect(() => {
    if (blobStale) blobTakedown.disarm();
  });

  function resetBlob() {
    blobTakedown.disarm();
    blobView = { kind: 'idle' };
  }

  async function lookup() {
    if (!pairing || !didLooksValid) return;
    if (statusView.kind === 'loading') return;
    takedown.disarm();
    creds.disarm();
    credsReport = null;
    resetBlob();
    statusView = { kind: 'loading' };
    try {
      statusView = { kind: 'ready', status: await getSubjectStatus(pairing.id, trimmedDid) };
    } catch (e) {
      statusView = { kind: 'error', view: classifyRelayError(e) };
    }
  }

  /** Whether the panels still show (and the input still names) the account `target`. */
  const showsAccount = (target: string) =>
    statusView.kind === 'ready' && !stale && statusView.status.subject.did === target;

  async function lookupBlob() {
    if (!pairing || statusView.kind !== 'ready' || stale || !cidLooksValid) return;
    if (blobView.kind === 'loading') return;
    const target = statusView.status.subject.did;
    blobTakedown.disarm();
    blobView = { kind: 'loading' };
    let next: StatusView;
    try {
      next = { kind: 'ready', status: await getSubjectStatus(pairing.id, target, trimmedCid) };
    } catch (e) {
      next = { kind: 'error', view: classifyRelayError(e) };
    }
    // Never land one account's blob under another account's lookup.
    if (showsAccount(target)) blobView = next;
  }

  /** Tap 2 for a blob: the same gate as the account, scoped to the looked-up CID. */
  async function confirmBlobWrite(applied: boolean) {
    if (!pairing || blobView.kind !== 'ready') return;
    const { did: target, cid: targetCid } = blobView.status.subject;
    if (!targetCid) return;
    const pinned = pairing;
    const stillTargeted = () =>
      showsAccount(target) &&
      blobView.kind === 'ready' &&
      !blobStale &&
      blobView.status.subject.cid === targetCid;
    await blobTakedown.confirm({
      reason: applied ? 'Take down a blob on this server' : 'Restore a blob on this server',
      deniedHint: applied
        ? 'Confirm with Face ID to take down this blob.'
        : 'Confirm with Face ID to restore this blob.',
      precondition: () => stillTargeted() && !anyWriting,
      run: async () => {
        const status = await updateSubjectStatus(pinned.id, target, applied, targetCid);
        if (stillTargeted()) blobView = { kind: 'ready', status };
      },
      commit: stillTargeted,
    });
  }

  /** Tap 2: gate on user presence, then sign the takedown (`applied: true`) or restore. */
  async function confirmWrite(applied: boolean) {
    if (!pairing || statusView.kind !== 'ready') return;
    // The relay-confirmed target from the lookup — never the raw input field.
    const target = statusView.status.subject.did;
    const pinned = pairing;
    await takedown.confirm({
      reason: applied
        ? 'Take down an account on this server'
        : 'Restore an account on this server',
      deniedHint: applied
        ? 'Confirm with Face ID to take down this account.'
        : 'Confirm with Face ID to restore this account.',
      // Re-checks staleness here (not just in render) so no caller — including the error
      // panel's retry — can sign against a lookup the input has drifted from.
      precondition: () => statusView.kind === 'ready' && !stale && !anyWriting,
      run: async () => {
        // The response reports the resulting takedown state as the relay derives it —
        // re-render that truth, no optimistic edit.
        statusView = {
          kind: 'ready',
          status: await updateSubjectStatus(pinned.id, target, applied),
        };
      },
    });
  }

  /** Tap 2 of the credential sweep: gate on user presence, then sign the revocation. */
  async function confirmRevokeCredentials() {
    if (!pairing || statusView.kind !== 'ready') return;
    const target = statusView.status.subject.did;
    const pinned = pairing;
    // A slower sweep must not land its result under a newer lookup: only commit while
    // the panel still shows the DID this sweep targeted (guards both the report and the
    // disarm/error outcome via `commit`).
    const stillTargeted = () =>
      statusView.kind === 'ready' && statusView.status.subject.did === target;
    await creds.confirm({
      reason: 'Revoke all credentials of an account on this server',
      deniedHint: "Confirm with Face ID to revoke this account's credentials.",
      precondition: () => statusView.kind === 'ready' && !stale && !anyWriting,
      run: async () => {
        // The relay reports literal per-family counts — render that truth verbatim.
        const report = await revokeAccountCredentials(pinned.id, target);
        if (stillTargeted()) credsReport = report;
      },
      commit: stillTargeted,
    });
  }
</script>

<!-- The armed two-tap controls one takedown subject needs: arm, confirm against the
     restated target, cancel, and the failure/gate outcomes. -->
{#snippet takedownControls(c: {
  action: ArmedAction;
  noun: 'account' | 'blob';
  takenDown: boolean;
  /** The relay-confirmed identifier the confirmation restates. */
  target: string;
  takedownEffect: string;
  restoreEffect: string;
  onconfirm: () => void;
})}
  {@const variant = c.takenDown ? 'primary' : 'destructive'}
  {@const busy = anyWriting && !c.action.writing}
  {#if !c.action.armed}
    <Button {variant} loading={c.action.writing} disabled={busy} onclick={c.action.arm}>
      {c.takenDown ? 'Restore' : 'Take down'} this {c.noun}
    </Button>
  {:else}
    <div
      class="confirm"
      role="group"
      aria-label={`Confirm ${c.noun} ${c.takenDown ? 'restore' : 'takedown'}`}
    >
      <p class="confirm-text">
        {c.takenDown ? 'Restore' : 'Take down'}
        <span class="confirm-did">{c.target}</span>
        on {identity?.host}? {c.takenDown ? c.restoreEffect : c.takedownEffect}
      </p>
      <Button {variant} loading={c.action.writing} disabled={busy} onclick={c.onconfirm}>
        {c.takenDown ? 'Confirm restore' : 'Confirm takedown'}
      </Button>
      <Button variant="secondary" disabled={c.action.writing} onclick={c.action.disarm}>Cancel</Button>
    </div>
  {/if}

  {#if c.action.error}
    <ErrorState
      view={c.action.error}
      server={identity}
      retrying={c.action.writing}
      onretry={c.onconfirm}
    />
  {/if}
  {#if c.action.gateHint}
    <p class="hint" role="status">
      <StatusChip status="info" label="confirm" />
      <span>{c.action.gateHint}</span>
    </p>
  {/if}
{/snippet}

<ScreenShell
  prompt="moderation"
  title="Take down or restore"
  onback={() => history.back()}
  server={identity}
>
  <PinnedPairingGate view={pairingsView} {pairing} resource="moderation always acts on a specific server.">
    {#snippet children()}

    <section class="panel" aria-labelledby="lookup-label">
      <span id="lookup-label" class="label">Account lookup</span>
      <TextField
        label="Account DID"
        bind:value={did}
        placeholder="did:plc:…"
        mono
        error={trimmedDid !== '' && !didLooksValid
          ? 'Enter a full DID, like did:plc:abc123…'
          : undefined}
      />
      <Button
        variant="secondary"
        loading={statusView.kind === 'loading'}
        disabled={!didLooksValid}
        onclick={lookup}
      >
        {statusView.kind === 'idle' ? 'Look up account' : 'Look up again'}
      </Button>
    </section>

    {#if statusView.kind === 'error'}
      <ErrorState view={statusView.view} server={identity} onretry={lookup} />
    {:else if statusView.kind === 'ready'}
      {@const takenDown = statusView.status.takedown.applied}
      <section class="panel" aria-labelledby="status-label">
        <span id="status-label" class="label">Account status</span>
        <StatusChip
          status={takenDown ? 'revoked' : 'active'}
          label={takenDown ? 'taken down' : 'serving'}
        />
        <dl class="facts">
          <dt>did</dt>
          <dd>{statusView.status.subject.did}</dd>
          <dt>takedown</dt>
          <dd>{takenDown ? 'applied' : 'not applied'}</dd>
        </dl>

        {#if stale}
          <p class="note">The DID field changed since this lookup. Look up again before acting.</p>
        {:else}
          {@render takedownControls({
            action: takedown,
            noun: 'account',
            takenDown,
            target: statusView.status.subject.did,
            takedownEffect: 'Logins, writes, and sync are refused until it is restored.',
            restoreEffect:
              'The server resumes serving it unless the account is also suspended or deactivated.',
            onconfirm: () => confirmWrite(!takenDown),
          })}
        {/if}
      </section>

      <!-- The credential sweep for the looked-up DID: the incident-response follow-up
           to a takedown. Signs, so it carries the same arm → confirm → gate friction. -->
      <section class="panel" aria-labelledby="creds-label">
        <span id="creds-label" class="label">Credential revocation</span>
        <p class="note">
          Lock out everyone holding this account's credentials: sessions, app passwords,
          OAuth grants, and transfer-device tokens all die. The account's password is
          untouched, and already-minted access tokens lapse on their own within minutes.
        </p>

        {#if credsReport}
          <StatusChip status="revoked" label="swept" />
          <dl class="facts">
            <dt>sessions</dt>
            <dd>{credsReport.sessionsRevoked}</dd>
            <dt>app passwords</dt>
            <dd>{credsReport.appPasswordsRevoked}</dd>
            <dt>oauth tokens</dt>
            <dd>{credsReport.oauthTokensRevoked}</dd>
            <dt>oauth codes</dt>
            <dd>{credsReport.oauthCodesRevoked}</dd>
            <dt>transfer devices</dt>
            <dd>{credsReport.transferDeviceTokensRevoked}</dd>
          </dl>
        {/if}

        {#if stale}
          <p class="note">The DID field changed since this lookup. Look up again before acting.</p>
        {:else if !creds.armed}
          <Button
            variant="destructive"
            loading={creds.writing}
            disabled={anyWriting}
            onclick={creds.arm}
          >
            {credsReport ? 'Revoke credentials again' : 'Revoke all credentials'}
          </Button>
        {:else}
          <div class="confirm" role="group" aria-label="Confirm credential revocation">
            <p class="confirm-text">
              Revoke every credential of
              <span class="confirm-did">{statusView.status.subject.did}</span>
              on {identity?.host}? Every holder, including the account owner, is
              signed out and must log in again with the account password.
            </p>
            <Button
              variant="destructive"
              loading={creds.writing}
              disabled={anyWriting}
              onclick={confirmRevokeCredentials}
            >
              Confirm revocation
            </Button>
            <Button variant="secondary" disabled={creds.writing} onclick={creds.disarm}>
              Cancel
            </Button>
          </div>
        {/if}

        {#if creds.error}
          <ErrorState
            view={creds.error}
            server={identity}
            retrying={creds.writing}
            onretry={confirmRevokeCredentials}
          />
        {/if}
        {#if creds.gateHint}
          <p class="hint" role="status">
            <StatusChip status="info" label="confirm" />
            <span>{creds.gateHint}</span>
          </p>
        {/if}
      </section>

      <!-- One blob of the looked-up account: its own lookup, then the same controls. -->
      {#if !stale}
      <section class="panel" aria-labelledby="blob-label">
        <span id="blob-label" class="label">Blob takedown</span>
        <p class="note">
          Stop serving one image or video from this account. The rest of the account stays
          up. Caches and other services can keep showing copies they already fetched.
        </p>
        <TextField
          label="Blob CID"
          bind:value={cid}
          placeholder="bafkrei…"
          mono
          error={trimmedCid !== '' && !cidLooksValid
            ? 'Enter a full blob CID, like bafkreiabc123…'
            : undefined}
        />
        <Button
          variant="secondary"
          loading={blobView.kind === 'loading'}
          disabled={!cidLooksValid}
          onclick={lookupBlob}
        >
          {blobView.kind === 'idle' ? 'Look up blob' : 'Look up blob again'}
        </Button>

        {#if blobView.kind === 'error'}
          <ErrorState view={blobView.view} server={identity} onretry={lookupBlob} />
        {:else if blobView.kind === 'ready'}
          {@const blobDown = blobView.status.takedown.applied}
          <StatusChip
            status={blobDown ? 'revoked' : 'active'}
            label={blobDown ? 'taken down' : 'not taken down'}
          />
          <dl class="facts">
            <dt>cid</dt>
            <dd>{blobView.status.subject.cid}</dd>
            <dt>takedown</dt>
            <dd>{blobDown ? 'applied' : 'not applied'}</dd>
          </dl>
          {#if blobStale}
            <p class="note">The CID field changed since this lookup. Look up again before acting.</p>
          {:else}
            {@render takedownControls({
              action: blobTakedown,
              noun: 'blob',
              takenDown: blobDown,
              target: blobView.status.subject.cid ?? '',
              takedownEffect:
                'The server answers "blob not found" for it, for this account only, until it is restored.',
              restoreEffect: 'The server serves it again if it still holds the file and the account is active.',
              onconfirm: () => confirmBlobWrite(!blobDown),
            })}
          {/if}
        {/if}
      </section>
      {/if}

    {/if}
    {/snippet}
  </PinnedPairingGate>
</ScreenShell>

<style>
  .panel {
    background: var(--color-surface);
    border: var(--border-hairline) solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-md);
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
  }
  .label {
    font-family: var(--font-sans);
    font-size: var(--text-label);
    font-weight: var(--weight-medium);
    color: var(--color-muted);
  }
  .note {
    margin: 0;
    font-size: var(--text-label);
    line-height: var(--leading-body);
    color: var(--color-ink-soft);
  }
  .hint {
    display: flex;
    flex-direction: column;
    gap: var(--space-xs);
    margin: 0;
    font-size: var(--text-label);
    line-height: var(--leading-body);
    color: var(--color-ink-soft);
  }
  /* The fact sheet: aligned label/value pairs, the legibility of a good `ls -l`. */
  .facts {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--space-2xs) var(--space-md);
    margin: 0;
  }
  .facts dt {
    font-family: var(--font-sans);
    font-size: var(--text-label);
    font-weight: var(--weight-medium);
    color: var(--color-muted);
  }
  .facts dd {
    margin: 0;
    font-family: var(--font-mono);
    font-size: var(--text-data);
    color: var(--color-ink-soft);
    overflow-wrap: anywhere;
  }
  /* The armed confirmation: a visibly raised, critical-edged block — the screen state
     itself signals "you are one tap from a signed takedown", not color alone (the
     restated target + button copy carry the meaning too). */
  .confirm {
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
    padding: var(--space-md);
    border: var(--border-hairline) solid var(--color-critical);
    border-radius: var(--radius-lg);
    background: var(--color-surface-raised);
  }
  .confirm-text {
    margin: 0;
    font-size: var(--text-body);
    line-height: var(--leading-body);
    color: var(--color-ink);
  }
  .confirm-did {
    font-family: var(--font-mono);
    font-size: var(--text-data);
    overflow-wrap: anywhere;
  }
</style>
