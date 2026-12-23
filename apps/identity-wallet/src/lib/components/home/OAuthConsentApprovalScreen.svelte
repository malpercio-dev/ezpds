<script lang="ts">
  import { DEVICE_KEY_UNUSABLE_MESSAGE } from '$lib/claim-errors';
  import { onMount, tick } from 'svelte';
  import {
    previewOAuthConsent,
    previewOAuthConsentByRequestId,
    confirmOAuthConsent,
    scanQrCode,
    cancelQrScan,
    isCodedError,
    type ConsentPreview,
    type ConsentError,
  } from '$lib/ipc';
  import { parseConsentQr } from '$lib/consent-qr';
  import { authenticateBiometric } from '$lib/biometric';
  import { describeScope } from '$lib/agent-scopes';
  import { allCards, grantedScopeFromCards, needsDangerAck } from '$lib/consent-cards';
  import ConsentCardIcon from './ConsentCardIcon.svelte';
  import Button from '$lib/components/ui/Button.svelte';
  import TextField from '$lib/components/ui/TextField.svelte';
  import Spinner from '$lib/components/ui/Spinner.svelte';
  import ScreenHeader from '$lib/components/ui/ScreenHeader.svelte';

  // The wallet-confirmed OAuth consent approval screen (the `oauth_consent_approval` step,
  // reached from the identity screen's Use zone or a tapped `login-approval` push; cloned
  // from AgentClaimApprovalScreen). Three entry paths — scanned QR (`scanQrCode` →
  // `parseConsentQr`), typed code (the guaranteed no-camera / accessibility fallback), and
  // the push's `initialRequestId` — converge on one review fetched from the server's record
  // by `request_id`, so no entry path ever drives a decision on its own. The review shows
  // client/origin/IP, a notice when the app is an MCP connector (its access is not device-bound),
  // and the server's capability cards, the same ones the sign-in page shows,
  // each with its own checkbox (scope reduction happens in the wallet; an older server sends no
  // cards and gets the per-token list), and a danger acknowledgment while a danger card stays
  // checked. It states "Sign in to {client} at {origin} as @{handle}"; then number matching when
  // `matchRequired`, then the biometric gate, then the device-key-signed approve/deny
  // (see `approve`/`deny` below for the ordering).
  let {
    did,
    handle,
    initialRequestId,
    onback,
    ondone,
  }: {
    did: string;
    /** The identity's handle, shown as "as @{handle}"; falls back to the DID when absent. */
    handle?: string;
    /**
     * A pending request to open immediately — the push deep-link entry (Phase C). Like the QR
     * path, only the id arrives from outside: everything displayed is the server's record.
     */
    initialRequestId?: string;
    onback: () => void;
    /** Called after a recorded decision (approve or deny). */
    ondone: () => void;
  } = $props();

  type Phase = 'enter' | 'loading' | 'review' | 'approving' | 'denying' | 'approved' | 'denied';

  let phase = $state<Phase>('enter');
  let code = $state('');
  let codeError = $state<string | undefined>(undefined);
  let preview = $state<ConsentPreview | null>(null);
  /** Non-`atproto` scope tokens the user has left checked (the per-token list for older servers). */
  let checked = $state<Set<string>>(new Set());
  /** Indexes of the cards the user has left checked (scope reduction lives here). */
  let checkedCards = $state<Set<number>>(new Set());
  /** The acknowledgment a checked danger card needs before Approve. */
  let dangerAck = $state(false);
  let ceremonyError = $state<{ title: string; body: string } | null>(null);
  /** The two-digit number typed from the sign-in page (push-delivered prompts only). */
  let matchNumber = $state('');
  let matchError = $state<string | undefined>(undefined);
  const matchNumberValid = $derived(/^\d{2}$/.test(matchNumber.trim()));

  // ── QR scan (Phase B: cross-device convenience channel) ──────────────────────
  // `scanning` makes the WebView see-through so the native camera the barcode-scanner plugin
  // renders BEHIND the web layer is visible; the overlay draws only the framing. A monotonic
  // `scanToken` supersedes an in-flight scan so a late-settling scanQrCode() (or a Cancel) can't
  // touch shared state. `scanHint` carries the "no camera / bad QR" fallback nudge to the typed code.
  let scanning = $state(false);
  let scanHint = $state<string | undefined>(undefined);
  let scanToken = 0;
  let overlayEl = $state<HTMLDivElement | undefined>();
  let triggerEl = $state<HTMLDivElement | undefined>();

  const asWho = $derived(handle ? `@${handle}` : did);
  const clientLabel = $derived(preview?.clientName ?? preview?.clientId ?? 'an app');
  const originLabel = $derived(preview ? originOf(preview) : '');
  const cards = $derived(preview?.cards ?? []);
  const ackNeeded = $derived(needsDangerAck(cards, checkedCards));
  /** Non-`atproto` requested tokens, each with a plain-language description, for the checkboxes. */
  let optionalScopes = $derived(
    preview
      ? preview.requestedScope.filter((t) => t !== 'atproto').map((t) => describeScope(t))
      : []
  );

  function originOf(p: ConsentPreview): string {
    if (p.origin) {
      try {
        return new URL(p.origin).host;
      } catch {
        return p.origin;
      }
    }
    try {
      return new URL(p.redirectUri).host;
    } catch {
      return p.redirectUri;
    }
  }

  function errorCode(e: unknown): ConsentError['code'] | 'UNEXPECTED' {
    if (isCodedError(e)) return (e as ConsentError).code;
    return 'UNEXPECTED';
  }

  function decisionFailure(codeName: string): { title: string; body: string } {
    switch (codeName) {
      case 'REQUEST_NOT_FOUND':
        return {
          title: 'This request expired',
          body: 'Sign-in requests are only valid for a few minutes. Return to the app and start again, then enter the new code.',
        };
      case 'ALREADY_RESOLVED':
        return {
          title: 'Already handled',
          body: 'This sign-in request has already been approved or denied. Return to the app and start again if needed.',
        };
      case 'APPROVAL_REJECTED':
        return {
          title: 'Your account host rejected the approval',
          body: 'The signature could not be verified against your identity’s current keys. Nothing was granted.',
        };
      case 'RATE_LIMITED':
        return {
          title: 'Too many attempts',
          body: 'Your account host paused sign-in checks for a few minutes. Wait, then try again.',
        };
      case 'DEVICE_KEY_UNUSABLE':
        return { title: 'This device can’t sign for this identity', body: DEVICE_KEY_UNUSABLE_MESSAGE };
      default:
        return {
          title: 'Could not complete the request',
          body: 'Your account host could not record the decision. Nothing was granted — you can try again.',
        };
    }
  }

  /** The verbatim granted-scope string the wallet signs: `atproto` (always) + every checked token. */
  function grantedScopeString(): string {
    if (!preview) return 'atproto';
    if (preview.cards.length > 0) return grantedScopeFromCards(preview, checkedCards);
    return preview.requestedScope
      .filter((t) => t === 'atproto' || checked.has(t))
      .join(' ');
  }

  function toggle(token: string) {
    const next = new Set(checked);
    if (next.has(token)) next.delete(token);
    else next.add(token);
    checked = next;
  }

  function toggleCard(index: number) {
    const next = new Set(checkedCards);
    if (next.has(index)) next.delete(index);
    else next.add(index);
    checkedCards = next;
  }

  /** Accept a fetched preview: default scope reduction to "grant everything requested", then review. */
  function applyPreview(p: ConsentPreview) {
    // A server that predates the cards omits the field over a mocked or proxied seam.
    p = { ...p, cards: p.cards ?? [] };
    preview = p;
    checked = new Set(p.requestedScope.filter((t) => t !== 'atproto'));
    checkedCards = allCards(p.cards);
    dangerAck = false;
    matchNumber = '';
    matchError = undefined;
    phase = 'review';
  }

  /** The push deep-link entry: a tapped `login-approval` notification arrives with a
   *  `request_id` and nothing else trusted — identical to the QR path, the request is
   *  re-fetched server-side and the review renders only the server's record. */
  async function loadInitialRequest(requestId: string) {
    phase = 'loading';
    try {
      applyPreview(await previewOAuthConsentByRequestId(did, requestId));
    } catch (e) {
      phase = 'enter';
      const c = errorCode(e);
      if (c === 'REQUEST_NOT_FOUND') {
        scanHint =
          'That sign-in request expired or was already handled. If you are still signing in, enter the code from the sign-in page below.';
      } else if (c === 'RATE_LIMITED') {
        ceremonyError = decisionFailure(c);
      } else {
        scanHint = 'Could not reach your account host. Check your connection and try again.';
      }
    }
  }

  // Runs once at mount: a notification tap opened this screen with a request in hand. The
  // prop is deliberately read once — a screen already open never re-routes under the user.
  onMount(() => {
    if (initialRequestId) void loadInitialRequest(initialRequestId);
  });

  async function loadPreview() {
    codeError = undefined;
    ceremonyError = null;
    const trimmed = code.trim().toUpperCase();
    if (!trimmed) {
      codeError = 'Enter the code shown on the sign-in page.';
      return;
    }
    phase = 'loading';
    try {
      applyPreview(await previewOAuthConsent(did, trimmed));
      code = trimmed;
    } catch (e) {
      phase = 'enter';
      const c = errorCode(e);
      if (c === 'REQUEST_NOT_FOUND') {
        codeError = 'That code was not recognized or has expired. Check it and try again.';
      } else if (c === 'RATE_LIMITED') {
        ceremonyError = decisionFailure(c);
      } else {
        codeError = 'Could not reach your account host. Check your connection and try again.';
      }
    }
  }

  /** Scan a QR from the sign-in page: decode → extract `request_id` → verify server-side by that id
   *  (never trusting the QR contents for display) → same review → biometric → sign flow. */
  async function scan() {
    const token = ++scanToken;
    scanning = true;
    scanHint = undefined;
    codeError = undefined;
    ceremonyError = null;
    let text: string;
    try {
      text = await scanQrCode();
    } catch {
      // A cancelled/superseded scan isn't a real failure — leave the current UI alone.
      if (token !== scanToken) return;
      scanning = false;
      // No camera (simulator/desktop) or permission denied — the typed code is the path.
      scanHint = 'Camera scanning is unavailable here. Enter the code from the sign-in page below.';
      return;
    }
    // A newer scan or a Cancel superseded this one — don't touch shared state.
    if (token !== scanToken) return;
    scanning = false;
    const requestId = parseConsentQr(text);
    if (!requestId) {
      scanHint = 'That QR was not an Obsign sign-in code. Enter the code from the page below.';
      return;
    }
    phase = 'loading';
    try {
      applyPreview(await previewOAuthConsentByRequestId(did, requestId));
    } catch (e) {
      phase = 'enter';
      const c = errorCode(e);
      if (c === 'REQUEST_NOT_FOUND') {
        scanHint = 'That sign-in request expired. Reload the sign-in page and scan the new code.';
      } else if (c === 'RATE_LIMITED') {
        ceremonyError = decisionFailure(c);
      } else {
        scanHint = 'Could not reach your account host. Check your connection and try again.';
      }
    }
  }

  async function cancelScan() {
    // Supersede the in-flight scan — its result/error become no-ops via the token — and close the
    // overlay immediately for a responsive Cancel.
    scanToken++;
    scanning = false;
    try {
      await cancelQrScan();
    } catch {
      // best-effort — tearing the overlay down is what matters
    }
  }

  // Scan mode makes the WebView see-through so the windowed native camera shows. base.css paints an
  // opaque ground on BOTH <html> (the anti-flash root paint) and <body>, so drop both to transparent
  // for the duration — otherwise the root <html> paint stays opaque behind the transparent body and
  // the camera is still hidden behind it (the admin-companion pair screen never hit this because its
  // base.css paints only <body>).
  $effect(() => {
    if (typeof document === 'undefined') return;
    document.documentElement.classList.toggle('scanning', scanning);
    document.body.classList.toggle('scanning', scanning);
    return () => {
      document.documentElement.classList.remove('scanning');
      document.body.classList.remove('scanning');
    };
  });

  // Focus handoff: into the Cancel button when scan mode opens, back to the Scan button when it
  // closes (cancel, failed parse, or a bad QR) so focus never lands on the removed dialog. On a
  // successful scan the screen advances to the review phase and the trigger is gone — `host` is then
  // undefined and focus follows the newly-rendered review content, which is the desired handoff.
  let wasScanning = false;
  $effect(() => {
    const open = scanning;
    if (open === wasScanning) return;
    wasScanning = open;
    const host = open ? overlayEl : triggerEl;
    void tick().then(() => host?.querySelector<HTMLButtonElement>('button')?.focus());
  });

  async function approve() {
    if (!preview) return;
    // Number matching is the anti-blind-tap gate for push-delivered prompts: the user must
    // read the number OFF the sign-in page before the biometric prompt ever appears. The
    // server enforces the same rule, so this is UX ordering, not the security boundary.
    if (preview.matchRequired && !matchNumberValid) {
      matchError = 'Enter the two-digit number shown on the sign-in screen.';
      return;
    }
    if (ackNeeded && !dangerAck) return;
    ceremonyError = null;
    matchError = undefined;
    phase = 'approving';
    try {
      // The biometric prompt is the authorization boundary: rejecting it aborts before any
      // signing or network call, so cancel truly means nothing was granted.
      await authenticateBiometric(`Sign in to ${clientLabel} as ${asWho}`);
    } catch {
      phase = 'review';
      return;
    }
    try {
      await confirmOAuthConsent(
        did,
        preview.requestId,
        preview.clientId,
        'approve',
        grantedScopeString(),
        preview.matchRequired ? matchNumber.trim() : undefined
      );
      phase = 'approved';
      setTimeout(() => ondone(), 1200);
    } catch (e) {
      phase = 'review';
      const c = errorCode(e);
      if (c === 'MATCH_CODE_MISMATCH') {
        // The request is still pending — a wrong number never terminates it. Re-read, retype.
        matchNumber = '';
        matchError = 'That number doesn’t match. Check the sign-in screen and try again.';
        return;
      }
      ceremonyError = decisionFailure(c);
    }
  }

  async function deny() {
    if (!preview) {
      onback();
      return;
    }
    ceremonyError = null;
    phase = 'denying';
    try {
      // Denial signs a terminal consent envelope, so it gates on biometrics too: a cancelled
      // prompt aborts before any signing or network call, exactly like the approval path.
      await authenticateBiometric(`Deny sign-in to ${clientLabel} as ${asWho}`);
    } catch {
      phase = 'review';
      return;
    }
    try {
      // Denial terminates the request on the server so the app stops waiting; it grants nothing.
      await confirmOAuthConsent(did, preview.requestId, preview.clientId, 'deny', '');
      phase = 'denied';
      setTimeout(() => ondone(), 1000);
    } catch (e) {
      phase = 'review';
      ceremonyError = decisionFailure(errorCode(e));
    }
  }
</script>

<div class="screen u-screen-lg" class:hidden={scanning}>
  <ScreenHeader title="Sign in to an app" {onback} />

  {#if phase === 'enter' || phase === 'loading'}
    <div class="body">
      <p class="lede u-body-copy">
        An app is asking to sign in as you. Scan the QR on its sign-in page, or enter the
        short code it shows — either way you see what it's asking for before anything happens.
      </p>

      <div class="scan-cta" bind:this={triggerEl}>
        <Button variant="secondary" onclick={scan} disabled={phase === 'loading'}>
          Scan QR code
        </Button>
      </div>

      {#if scanHint}
        <p class="scan-hint" role="status">
          <span class="scan-hint-ic" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>
          </span>
          <span>{scanHint}</span>
        </p>
      {/if}

      <div class="divider" aria-hidden="true"><span>or enter the code</span></div>

      <label class="field-label u-label-muted" for="consent-code">Code from the sign-in page</label>
      <TextField
        id="consent-code"
        bind:value={code}
        mono
        autocapitalize="characters"
        autocomplete="one-time-code"
        spellcheck="false"
        placeholder="e.g. 4QX9-TX7P"
        error={codeError}
        disabled={phase === 'loading'}
      />

      {#if ceremonyError}
        <div class="halt" role="alert">
          <span class="halt-ic" aria-hidden="true">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
          </span>
          <span class="halt-body u-stack-2xs">
            <span class="halt-t">{ceremonyError.title}</span>
            <span class="halt-s">{ceremonyError.body}</span>
          </span>
        </div>
      {/if}

      <div class="actions">
        <Button onclick={loadPreview} disabled={phase === 'loading'}>
          {#if phase === 'loading'}<Spinner size={18} /> Checking…{:else}Review request{/if}
        </Button>
      </div>
    </div>
  {:else if phase === 'review' || phase === 'approving' || phase === 'denying'}
    {#if preview}
      <div class="body">
        <div class="req-card">
          <p class="req-kicker">Sign-in request</p>
          <p class="req-type">
            Sign in to <strong>{clientLabel}</strong>
            {#if originLabel} at <strong>{originLabel}</strong>{/if}
            as <strong>{asWho}</strong>
          </p>
          <dl class="req-meta">
            <dt>App</dt><dd class="mono">{preview.clientId}</dd>
            {#if preview.ip}<dt>Requested from</dt><dd class="mono">{preview.ip}</dd>{/if}
          </dl>
        </div>

        {#if preview.connectorHost}
          <!-- Same words as the sign-in page's notice (custos-oauth `render_connector_notice`). -->
          <p class="notice">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.3 3.2 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.2a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>
            <span>
              <strong>This app connects through {preview.connectorHost}.</strong> Its access isn’t
              tied to your device, so anyone who gets hold of it can use it until it expires. It
              cannot change your handle, your keys or your account settings.
            </span>
          </p>
        {/if}

        {#if cards.length > 0}
          <p class="section-label" id="grant-list-label">This app wants to</p>
          <ul class="cards u-list-reset" aria-labelledby="grant-list-label">
            {#each cards as card, i (i)}
              <li
                class="pc"
                class:pc--danger={card.level === 'danger'}
                class:pc--caution={card.level === 'caution'}
              >
                <label class="pc-row">
                  <input
                    type="checkbox"
                    checked={checkedCards.has(i)}
                    onchange={() => toggleCard(i)}
                    disabled={phase !== 'review'}
                  />
                  <span class="pc-ic"><ConsentCardIcon icon={card.icon} /></span>
                  <span class="pc-b">
                    <span class="pc-t">{card.title}</span>
                    {#if card.description}<span class="pc-d">{card.description}</span>{/if}
                    {#if card.warning}
                      <span class="pc-w">
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
                        <span><strong>Warning:</strong> {card.warning}</span>
                      </span>
                    {/if}
                  </span>
                </label>
                <details class="pc-more">
                  <summary>What this includes</summary>
                  {#if card.details.length > 0}
                    <ul class="pc-lines">
                      {#each card.details as line, j (j)}<li>{line}</li>{/each}
                    </ul>
                  {/if}
                  <p class="pc-tok-label">Exact permissions</p>
                  {#each card.tokens as token, j (j)}<code class="grant-token">{token}</code>{/each}
                </details>
              </li>
            {/each}
          </ul>
          <p class="fine u-fine">
            Uncheck anything you don’t want to allow. The app may not work fully without it. You can
            revoke this app’s access later from the app itself.
          </p>
          {#if ackNeeded}
            <label class="ack">
              <input type="checkbox" bind:checked={dangerAck} disabled={phase !== 'review'} />
              <span>I understand the warnings above and trust this app with them.</span>
            </label>
          {/if}
        {:else}
          <p class="section-label" id="grant-list-label">Choose what this app may do</p>
          <ul class="grants u-list-reset" aria-labelledby="grant-list-label">
            <li class="grant grant--base">
              <span class="grant-ic" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5L20 7"/></svg>
              </span>
              <span class="grant-body">
                <span class="grant-t">Basic access to your account (always granted)</span>
                <code class="grant-token">atproto</code>
              </span>
            </li>
            {#each optionalScopes as scope (scope.token)}
              <li class="grant" class:grant--elevated={scope.elevated}>
                <label class="grant-check">
                  <input
                    type="checkbox"
                    checked={checked.has(scope.token)}
                    onchange={() => toggle(scope.token)}
                    disabled={phase !== 'review'}
                  />
                  <span class="grant-body">
                    <span class="grant-t">{scope.summary}{#if scope.elevated} <em class="grant-warn">(elevated access)</em>{/if}</span>
                    <code class="grant-token">{scope.token}</code>
                  </span>
                </label>
              </li>
            {/each}
          </ul>
          <p class="fine u-fine">
            Uncheck anything you don’t want to grant — the app will only be able to do what’s left
            checked. You can revoke this app’s access later from the app itself.
          </p>
        {/if}

        {#if preview.matchRequired}
          <!-- Number matching (mandatory for push-delivered prompts): typing the number proves
               the approver can see the sign-in screen — a prompt you didn't start is one you
               can't complete. Type-the-number (GitHub style) beats pick-from-three: there is
               nothing to guess-tap. -->
          <div class="match" class:match--error={!!matchError}>
            <label class="field-label u-label-muted" for="match-number">
              Enter the number shown on the sign-in screen
            </label>
            <p class="match-why u-fine">
              This proves you can see the screen that asked to sign in. If you didn’t start this
              sign-in and see no number anywhere, deny the request.
            </p>
            <TextField
              id="match-number"
              bind:value={matchNumber}
              mono
              inputmode="numeric"
              autocomplete="one-time-code"
              maxlength="2"
              spellcheck="false"
              placeholder="e.g. 42"
              error={matchError}
              disabled={phase !== 'review'}
            />
          </div>
        {/if}

        {#if ceremonyError}
          <div class="halt" role="alert">
            <span class="halt-ic" aria-hidden="true">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
            </span>
            <span class="halt-body u-stack-2xs">
              <span class="halt-t">{ceremonyError.title}</span>
              <span class="halt-s">{ceremonyError.body}</span>
            </span>
          </div>
        {/if}

        <div class="actions">
          <Button
            onclick={approve}
            disabled={phase !== 'review' ||
              (preview.matchRequired && !matchNumberValid) ||
              (ackNeeded && !dangerAck)}
          >
            {#if phase === 'approving'}<Spinner size={18} /> Waiting for confirmation…{:else}Approve with biometrics{/if}
          </Button>
          <Button variant="secondary" onclick={deny} disabled={phase !== 'review'}>
            {#if phase === 'denying'}<Spinner size={18} /> Denying…{:else}Deny{/if}
          </Button>
        </div>
      </div>
    {/if}
  {:else if phase === 'approved'}
    <div class="done" role="status">
      <span class="done-seal" aria-hidden="true">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
      </span>
      <p class="done-t">Signed in</p>
      <p class="done-s">Return to {clientLabel} — it will finish signing you in.</p>
    </div>
  {:else if phase === 'denied'}
    <div class="done" role="status">
      <span class="done-seal done-seal--deny" aria-hidden="true">
        <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </span>
      <p class="done-t">Request denied</p>
      <p class="done-s">Nothing was granted. The app was told the sign-in was declined.</p>
    </div>
  {/if}
</div>

{#if scanning}
  <!-- The camera is a native layer BEHIND the transparent WebView; this overlay draws only the
       framing. An opaque top bar guarantees legible text over an unknown camera image; the stage
       below is the live camera, focused by a viewfinder. -->
  <div
    class="scan"
    bind:this={overlayEl}
    role="dialog"
    aria-modal="true"
    aria-label="Scanning for a sign-in QR code"
  >
    <div class="scan-bar">
      <p class="scan-title">Scan the sign-in QR</p>
      <p class="scan-instruction" role="status">
        Point the camera at the QR on the app's sign-in page.
      </p>
    </div>

    <div class="scan-stage">
      <div class="reticle" aria-hidden="true">
        <span class="corner corner--tl"></span>
        <span class="corner corner--tr"></span>
        <span class="corner corner--bl"></span>
        <span class="corner corner--br"></span>
      </div>
    </div>

    <div class="scan-foot">
      <Button variant="secondary" onclick={cancelScan}>Cancel</Button>
    </div>
  </div>
{/if}

<style>
  .screen.hidden {
    display: none;
  }

  .scan-cta {
    display: flex;
    flex-direction: column;
  }
  .scan-hint {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    margin: 0;
    font-size: var(--text-label);
    line-height: 1.45;
    color: var(--color-muted);
  }
  .scan-hint-ic {
    color: var(--color-accent);
    flex-shrink: 0;
    margin-top: var(--space-3xs);
  }
  .divider {
    display: flex;
    align-items: center;
    gap: var(--space-sm);
    color: var(--color-muted);
    font-size: var(--text-label);
    margin: var(--space-2xs) 0;
  }
  .divider::before,
  .divider::after {
    content: '';
    flex: 1;
    height: 1px;
    background: var(--color-line);
  }

  /* ── Scan mode ──────────────────────────────────────────────────────────────
     A framed viewfinder over the native camera. An opaque top bar keeps its labels
     legible over any camera image; the transparent middle strip is the camera, dimmed
     outside the target square by a single-element spotlight so the frame reads. */
  .scan {
    position: fixed;
    inset: 0;
    z-index: var(--z-modal);
    display: flex;
    flex-direction: column;
    background: transparent;
    --scan-scrim: color-mix(in oklab, var(--color-bg) 55%, transparent);
    animation: scan-in var(--duration-base) var(--ease-standard);
  }
  .scan-bar,
  .scan-foot {
    position: relative;
    z-index: 1;
    background: var(--color-bg);
    padding: var(--space-lg);
  }
  .scan-bar {
    display: flex;
    flex-direction: column;
    gap: var(--space-xs);
    padding-top: max(var(--space-xl), env(safe-area-inset-top));
    border-bottom: 1px solid var(--color-line);
  }
  .scan-foot {
    padding-bottom: max(var(--space-lg), env(safe-area-inset-bottom));
    border-top: 1px solid var(--color-line);
  }
  .scan-title {
    margin: 0;
    font-family: var(--font-display);
    font-size: var(--text-title);
    color: var(--color-ink);
  }
  .scan-instruction {
    margin: 0;
    font-size: var(--text-body);
    line-height: 1.5;
    color: var(--color-ink);
  }
  .scan-stage {
    flex: 1;
    display: grid;
    place-items: center;
    overflow: hidden;
  }
  .reticle {
    position: relative;
    width: min(68vw, 300px); /* px-ok: one-off QR/photo review max width */
    aspect-ratio: 1;
    border-radius: var(--radius-lg);
    box-shadow: 0 0 0 100vmax var(--scan-scrim);
  }
  .corner {
    position: absolute;
    width: var(--space-xl);
    height: var(--space-xl);
    border: 3px solid var(--color-primary); /* px-ok: avatar emphasis ring, deliberately thicker than a hairline */
    filter: drop-shadow(0 0 3px color-mix(in oklab, var(--color-bg) 65%, transparent)); /* px-ok: decorative drop-shadow blur radius */
  }
  .corner--tl {
    top: 0;
    left: 0;
    border-right: none;
    border-bottom: none;
    border-top-left-radius: var(--radius-lg);
  }
  .corner--tr {
    top: 0;
    right: 0;
    border-left: none;
    border-bottom: none;
    border-top-right-radius: var(--radius-lg);
  }
  .corner--bl {
    bottom: 0;
    left: 0;
    border-right: none;
    border-top: none;
    border-bottom-left-radius: var(--radius-lg);
  }
  .corner--br {
    bottom: 0;
    right: 0;
    border-left: none;
    border-top: none;
    border-bottom-right-radius: var(--radius-lg);
  }
  @keyframes scan-in {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .scan {
      animation: none;
    }
  }
  /* Drop the opaque root + body ground so the windowed camera shows through the WebView.
     Both are needed: base.css paints <html> (anti-flash root) as well as <body>. */
  :global(html.scanning),
  :global(body.scanning) {
    background: transparent !important;
  }

  .body {
    display: flex;
    flex-direction: column;
    gap: var(--space-md);
  }

  .req-card {
    background: var(--color-surface);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-md);
    display: flex;
    flex-direction: column;
    gap: var(--space-xs);
  }
  .req-kicker {
    font-size: var(--text-label);
    font-weight: var(--weight-semibold);
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--color-muted);
    margin: 0;
  }
  .req-type {
    font-size: var(--text-title);
    color: var(--color-ink);
    margin: 0;
    line-height: 1.35;
  }
  .req-type strong {
    font-weight: var(--weight-semibold);
  }
  .req-meta {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-3xs) var(--space-sm);
    margin: var(--space-xs) 0 0;
  }
  .req-meta dt {
    font-size: var(--text-label);
    color: var(--color-muted);
  }
  .req-meta dd {
    margin: 0;
    font-size: var(--text-data);
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: var(--font-mono);
  }

  .section-label {
    font-size: var(--text-label);
    font-weight: var(--weight-semibold);
    color: var(--color-muted);
    margin: var(--space-xs) 0 0;
  }

  .notice {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    margin: 0;
    background: var(--color-warning-surface);
    border: 1px solid var(--color-warning);
    border-radius: var(--radius-lg);
    padding: var(--space-sm) var(--space-md);
    font-size: var(--text-label);
    line-height: 1.45;
    color: var(--color-ink);
    overflow-wrap: anywhere;
  }
  .notice svg {
    color: var(--color-warning);
    flex-shrink: 0;
  }

  .grant {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    background: var(--color-bg);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-sm) var(--space-md);
  }
  .grant-check {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    width: 100%;
    cursor: pointer;
  }
  .grant-check input[type='checkbox'] {
    width: var(--size-icon-2xs);
    height: var(--size-icon-2xs);
    flex-shrink: 0;
    margin-top: var(--space-3xs);
    accent-color: var(--color-accent);
  }
  .grant-ic {
    color: var(--color-safe);
    flex-shrink: 0;
    margin-top: var(--space-3xs);
  }
  .grant--elevated {
    border-color: var(--color-warning);
    background: var(--color-warning-surface);
  }
  .grant-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-2xs);
    min-width: 0;
  }
  .grant-t {
    font-size: var(--text-body);
    color: var(--color-ink);
  }
  .grant-warn {
    font-style: normal;
    font-weight: var(--weight-semibold);
    color: var(--color-warning);
  }
  .grant-token {
    font-family: var(--font-mono);
    font-size: var(--text-data);
    color: var(--color-muted);
    overflow-wrap: anywhere;
  }

  /* Capability cards: the sign-in page's cards (custos-oauth `render_cards`) in the wallet's
     own tokens. Caution and danger carry a word-led warning line, never color alone. */
  .cards {
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
  }
  .pc {
    background: var(--color-bg);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-sm) var(--space-md);
  }
  .pc--caution {
    border-color: var(--color-warning);
    background: var(--color-warning-surface);
  }
  .pc--danger {
    border-color: var(--color-critical);
    background: var(--color-critical-surface);
  }
  .pc-row {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    cursor: pointer;
  }
  .pc-row input[type='checkbox'],
  .ack input[type='checkbox'] {
    width: var(--size-icon-2xs);
    height: var(--size-icon-2xs);
    flex-shrink: 0;
    margin: var(--space-3xs) 0 0;
    accent-color: var(--color-accent);
  }
  .pc-ic {
    display: flex;
    justify-content: center;
    width: var(--size-icon-2xs);
    color: var(--color-muted);
    flex-shrink: 0;
    margin-top: var(--space-3xs);
  }
  .pc-b {
    display: flex;
    flex-direction: column;
    gap: var(--space-3xs);
    min-width: 0;
  }
  .pc-t {
    font-size: var(--text-body);
    font-weight: var(--weight-semibold);
    color: var(--color-ink);
    overflow-wrap: anywhere;
  }
  .pc-d {
    font-size: var(--text-label);
    line-height: 1.45;
    color: var(--color-muted);
  }
  .pc-w {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2xs);
    margin-top: var(--space-3xs);
    font-size: var(--text-label);
    line-height: 1.45;
    color: var(--color-warning);
  }
  .pc--danger .pc-w {
    color: var(--color-critical);
  }
  .pc-w svg {
    flex-shrink: 0;
    margin-top: var(--space-3xs);
  }
  /* Indented past the checkbox and the glyph, so it lines up under the card's title. */
  .pc-more {
    padding-left: calc(2 * (var(--size-icon-2xs) + var(--space-sm)));
    font-size: var(--text-label);
    color: var(--color-muted);
  }
  .pc-more summary {
    cursor: pointer;
    min-height: var(--size-tap-target);
    display: flex;
    align-items: center;
    color: var(--color-accent);
  }
  .pc-more .grant-token {
    display: block;
    margin-top: var(--space-3xs);
  }
  .pc-lines {
    margin: 0;
    padding-left: var(--space-md);
    line-height: 1.45;
  }
  .pc-tok-label {
    margin: var(--space-2xs) 0 0;
    font-weight: var(--weight-semibold);
  }
  .ack {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    background: var(--color-critical-surface);
    border: 1px solid var(--color-critical);
    border-radius: var(--radius-lg);
    padding: var(--space-sm) var(--space-md);
    font-size: var(--text-body);
    color: var(--color-ink);
    cursor: pointer;
  }

  /* Number-match block: framed like a checkpoint, not colored as an alarm — it is a normal,
     expected step for push-delivered prompts (status never by color alone; the words carry it). */
  .match {
    display: flex;
    flex-direction: column;
    gap: var(--space-xs);
    background: var(--color-surface);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-md);
  }
  .match--error {
    border-color: var(--color-critical);
  }

  .halt {
    display: flex;
    align-items: flex-start;
    gap: var(--space-sm);
    background: var(--color-critical-surface);
    border-radius: var(--radius-lg);
    padding: var(--space-md);
  }
  .halt-ic {
    color: var(--color-critical);
    flex-shrink: 0;
    margin-top: var(--space-3xs);
  }
  .halt-t {
    font-size: var(--text-body);
    font-weight: var(--weight-semibold);
    color: var(--color-critical);
  }
  .halt-s {
    font-size: var(--text-label);
    color: var(--color-critical-soft);
    line-height: 1.45;
  }

  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
    margin-top: var(--space-sm);
  }

  .done {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    text-align: center;
    gap: var(--space-sm);
    flex: 1;
    padding: var(--space-xl) var(--space-md);
  }
  .done-seal {
    width: var(--size-avatar-lg);
    height: var(--size-avatar-lg);
    border-radius: var(--radius-full);
    background: var(--color-safe-surface);
    color: var(--color-safe);
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: var(--space-sm);
  }
  .done-seal--deny {
    background: var(--color-critical-surface);
    color: var(--color-critical);
  }
  .done-t {
    font-size: var(--text-headline);
    font-weight: var(--weight-semibold);
    color: var(--color-ink);
    margin: 0;
  }
  .done-s {
    font-size: var(--text-body);
    color: var(--color-muted);
    margin: 0;
    max-width: 30ch;
  }
</style>
