<script lang="ts">
  import { onMount } from 'svelte';
  import {
    buildRecoveryOverride,
    submitRecoveryOverride,
    isCodedError,
    type SignedRecoveryOp,
    type RecoveryError,
    type ValueChange,
  } from '$lib/ipc';
  import { getDeadline, getUrgency } from '$lib/deadline';
  import { truncateDid } from '$lib/did-doc-utils';
  import { formatTimestamp } from '$lib/datetime';
  import UrgencyBadge from '$lib/components/ui/UrgencyBadge.svelte';
  import DiffRow from '$lib/components/ui/DiffRow.svelte';
  import Button from '$lib/components/ui/Button.svelte';
  import Spinner from '$lib/components/ui/Spinner.svelte';
  import ChevronLeftIcon from '$lib/components/ui/ChevronLeftIcon.svelte';
  import { useCountdown } from '$lib/components/ui/use-countdown.svelte';
  import { useHoldGesture } from '$lib/components/ui/use-hold-gesture.svelte';

  let {
    did,
    operationCid,
    createdAt,
    onback,
    onsuccess,
  }: {
    did: string;
    operationCid: string;
    createdAt: string;
    onback: () => void;
    onsuccess: () => void;
  } = $props();

  let loading = $state(false);
  let submitting = $state(false);
  let error = $state<string | null>(null);
  // The carried diagnostic chain, rendered subordinate to the sentence in the data register
  // (ADR-0031's detail slot) — on this screen a failed override is worth diagnosing in place.
  let errorDetail = $state<string | null>(null);
  let signedOp = $state<SignedRecoveryOp | null>(null);

  /**
   * The screen-owned sentence for a RecoveryError, per the seam rule: key on `code`, never
   * interpolate the diagnostic `message` (it renders separately, beneath the sentence).
   * `phase` picks between preparing the override (the on-mount build) and submitting it.
   */
  function describeRecoveryError(raw: unknown, phase: 'build' | 'submit'): string {
    if (!isCodedError(raw)) {
      return phase === 'build'
        ? 'Couldn’t prepare the override. Please try again.'
        : 'The override wasn’t submitted. Please try again.';
    }
    const err = raw as RecoveryError;
    switch (err.code) {
      case 'RECOVERY_WINDOW_EXPIRED':
        return phase === 'build'
          ? 'The recovery window has expired. This change can no longer be reversed.'
          : 'The recovery window has expired. This override can no longer be submitted.';
      case 'SIGNING_FAILED':
        return 'This device couldn’t sign the override. Nothing was submitted — try again.';
      case 'IDENTITY_NOT_FOUND':
        return 'This wallet doesn’t hold the key for this identity, so it can’t sign the override.';
      case 'UNAUTHORIZED_CHANGE_NOT_FOUND':
        return 'The flagged change is no longer in this identity’s public history. Go back and review the history again.';
      case 'EARLIER_CHANGE_EXPIRED':
        return 'Reversing this change would also reverse an earlier one, and the recovery window for that one has expired. Nothing was signed.';
      case 'DEVICE_KEY_OUTRANKED':
        return 'This device’s key doesn’t rank above the key that made this change, so the public record wouldn’t accept an override. Nothing was signed.';
      case 'UNDO_UNDETERMINED':
        return 'Obsign couldn’t work out from the public record how to safely reverse this change. Nothing was signed.';
      case 'PLC_DIRECTORY_ERROR':
        return phase === 'build'
          ? 'Couldn’t read this identity’s public history. Try again in a moment.'
          : 'The public record refused the override. Nothing has changed — the flagged operation is still in place. Try again.';
      case 'NETWORK_ERROR':
        return 'Couldn’t reach the identity’s public record. Check your connection and try again.';
      default:
        return 'Something went wrong. Please try again.';
    }
  }

  function beforeAfter(change: ValueChange): string {
    return `${change.old ?? 'none'} → ${change.new ?? 'none'}`;
  }

  /** The diagnostic detail carried on the error, when there is one. */
  function detailFor(raw: unknown): string | null {
    if (!isCodedError(raw)) return null;
    const message = (raw as { message?: string }).message?.trim();
    return message ? message : null;
  }

  const countdown = useCountdown(15_000);

  // Derived so the countdown stays reactive as `now` ticks.
  let deadline = $derived(getDeadline(createdAt));
  let urgency = $derived(getUrgency(deadline, countdown.now));
  let isExpired = $derived(urgency === 'expired');
  let changesNothing = $derived(
    signedOp !== null &&
      signedOp.diff.removedKeys.length === 0 &&
      signedOp.diff.addedKeys.length === 0 &&
      signedOp.diff.changedServices.length === 0 &&
      signedOp.handleChange === null &&
      signedOp.changedVerificationMethods.length === 0 &&
      !signedOp.keyOrderRestored
  );

  // Hold-to-override: a deliberate, irreversible confirmation gesture.
  const HOLD_MS = 1500;
  const hold = useHoldGesture({
    durationMs: HOLD_MS,
    oncomplete: confirmOverride,
    canStart: () => !(submitting || isExpired || !signedOp),
  });
  let holdFill = $derived(hold.state.progress); // 0..1

  function holdStart() {
    hold.start();
  }
  function holdEnd() {
    hold.end();
  }
  const holdKeydown = hold.keydown;
  const holdKeyup = hold.keyup;
  function confirmOverride() {
    hold.state.progress = 1;
    handleSubmit();
  }

  onMount(async () => {
    loading = true;
    error = null;
    errorDetail = null;

    try {
      const op = await buildRecoveryOverride(did, operationCid);
      signedOp = op;
    } catch (raw: unknown) {
      console.error('Failed to build recovery override:', raw);
      error = describeRecoveryError(raw, 'build');
      errorDetail = detailFor(raw);
    } finally {
      loading = false;
    }
  });

  async function handleSubmit() {
    submitting = true;
    error = null;
    errorDetail = null;

    try {
      await submitRecoveryOverride(did);
      submitting = false;
      onsuccess();
    } catch (raw: unknown) {
      console.error('Recovery submission failed:', raw);
      error = describeRecoveryError(raw, 'submit');
      errorDetail = detailFor(raw);
      submitting = false;
      hold.state.progress = 0; // reset so the user can retry the hold
    }
  }
</script>

<div class="screen">
  <div class="appbar">
    <button class="back" onclick={onback} disabled={loading || submitting} aria-label="Back">
      <ChevronLeftIcon />
      Back
    </button>
    <h2 class="appbar-title">Review override</h2>
    <UrgencyBadge {urgency} {deadline} now={countdown.now} />
  </div>

  <div class="content">
    <div class="hero">
      <h1 class="hero-title">Reclaim your identity</h1>
      <p class="hero-sub u-body-soft">
        Review what this does, then confirm with your device key. This reverses the change you didn’t
        authorize.
      </p>
    </div>

    <div class="identity u-stack-xs">
      <span class="id-label u-label-muted">Identity</span>
      <span class="id-did u-id-mono">{truncateDid(did)}</span>
      <span class="id-deadline">Window closes {formatTimestamp(deadline)}</span>
    </div>

    {#if loading}
      <div class="loading">
        <Spinner size={32} label="Building recovery operation" />
        <p class="loading-text">Building recovery operation…</p>
      </div>
    {:else if signedOp}
      <div class="block u-stack-sm">
        <p class="block-label u-block-label">This override will</p>
        {#if changesNothing}
          <p class="no-changes">Your identity already matches what this would restore.</p>
        {:else}
          {#if signedOp.handleChange}
            <DiffRow variant="modify" title="Restore your handle" value={beforeAfter(signedOp.handleChange)} />
          {/if}
          {#each signedOp.diff.removedKeys as key}
            <DiffRow variant="remove" title="Remove the unauthorized key" value={key} />
          {/each}
          {#each signedOp.diff.addedKeys as key}
            <DiffRow variant="restore" title="Restore your key" value={key} />
          {/each}
          {#each signedOp.diff.changedServices as service}
            {#if service.changeType === 'added'}
              <DiffRow variant="restore" title="Restore service {service.id}" value={service.newEndpoint ?? undefined} />
            {:else if service.changeType === 'removed'}
              <DiffRow variant="remove" title="Remove service {service.id}" value="was {service.oldEndpoint}" />
            {:else if service.changeType === 'modified'}
              <DiffRow variant="modify" title="Change service {service.id}" value="{service.oldEndpoint} → {service.newEndpoint}" />
            {/if}
          {/each}
          {#each signedOp.changedVerificationMethods as method}
            <DiffRow
              variant="modify"
              title={method.id === 'atproto' ? 'Restore the signing key' : `Restore key ${method.id}`}
              value={beforeAfter(method)}
            />
          {/each}
          {#if signedOp.keyOrderRestored}
            <DiffRow variant="restore" title="Restore the order of your keys" />
          {/if}
        {/if}
      </div>

      <div class="sealed">
        <span class="sealed-ic" aria-hidden="true"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="m9 11.5 2 2 4-4" /></svg></span>
        Sealed by your device key
      </div>
    {/if}

    {#if error}
      <div class="error-box" role="alert">
        <p class="error-text u-error-text">{error}</p>
        {#if errorDetail}
          <p class="error-detail">{errorDetail}</p>
        {/if}
      </div>
    {/if}
  </div>

  <div class="actions">
    {#if !loading && signedOp}
      <button
        class="hold"
        disabled={submitting || isExpired}
        onpointerdown={holdStart}
        onpointerup={holdEnd}
        onpointerleave={holdEnd}
        onpointercancel={holdEnd}
        onkeydown={holdKeydown}
        onkeyup={holdKeyup}
        aria-label="Press and hold to override"
      >
        <span class="hold-fill" style="transform: scaleX({holdFill})"></span>
        <span class="hold-label">
          {#if submitting}Submitting…{:else if isExpired}Recovery window expired{:else}Hold to override{/if}
        </span>
      </button>
      {#if !isExpired && !submitting}
        <p class="hint">Press and hold — this can’t be undone</p>
      {/if}
    {/if}
    <Button variant="secondary" onclick={onback} disabled={loading || submitting}>Cancel</Button>
  </div>
</div>

<style>
  .screen {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .appbar {
    display: flex;
    align-items: center;
    gap: var(--space-sm);
    padding: var(--space-md) var(--space-md) var(--space-sm);
  }
  .back {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2xs);
    background: none;
    border: none;
    color: var(--color-accent);
    font-family: var(--font-sans);
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    cursor: pointer;
    padding: var(--space-xs);
    min-height: var(--size-tap-target);
  }
  .back:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .appbar-title {
    flex: 1;
    text-align: center;
    font-size: var(--text-title);
    font-weight: var(--weight-semibold);
    color: var(--color-ink);
    margin: 0;
  }

  .content {
    flex: 1;
    overflow-y: auto;
    padding: var(--space-sm) var(--space-md) var(--space-md);
    display: flex;
    flex-direction: column;
    gap: var(--space-md);
  }

  .hero-title {
    font-family: var(--font-display);
    font-weight: var(--weight-regular);
    font-size: 1.75rem;
    line-height: 1.15;
    color: var(--color-ink);
    margin: 0 0 var(--space-sm);
  }

  .id-deadline {
    font-size: var(--text-label);
    color: var(--color-muted);
  }

  .loading {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-md);
    padding: var(--space-xl) 0;
  }
  .loading-text {
    font-size: var(--text-body);
    color: var(--color-muted);
    margin: 0;
  }

  .no-changes {
    font-size: var(--text-body);
    color: var(--color-muted);
    margin: 0;
  }

  .sealed {
    display: inline-flex;
    align-items: center;
    gap: var(--space-sm);
    font-size: var(--text-label);
    font-weight: var(--weight-semibold);
    color: var(--color-primary-deep);
  }

  .error-box {
    background: var(--color-critical-surface);
    border-radius: var(--radius-md);
    padding: var(--space-md) var(--space-md);
  }

  /* The carried diagnostic, subordinate to the sentence: data register, never the headline. */
  .error-detail {
    font-family: var(--font-mono);
    font-size: var(--text-label);
    color: var(--color-critical-soft);
    margin: var(--space-xs) 0 0;
    line-height: 1.4;
    word-break: break-word;
  }

  .actions {
    flex-shrink: 0;
    border-top: 1px solid var(--color-line);
    background: var(--color-surface);
    padding: var(--space-md) var(--space-md) var(--space-xl);
    display: flex;
    flex-direction: column;
    gap: var(--space-sm);
  }
  .hold {
    position: relative;
    width: 100%;
    height: var(--size-button-lg);
    border-radius: var(--radius-md);
    border: none;
    cursor: pointer;
    overflow: hidden;
    background: var(--color-critical-solid);
    touch-action: none;
    -webkit-user-select: none;
    user-select: none;
  }
  .hold:disabled {
    background: var(--color-surface-sunk);
    cursor: not-allowed;
  }
  .hold-fill {
    position: absolute;
    inset: 0;
    background: var(--color-critical-solid-deep);
    transform: scaleX(0);
    transform-origin: left;
    transition: transform 0.1s linear;
  }
  .hold-label {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    height: 100%;
    color: var(--color-on-color);
    font-family: var(--font-sans);
    font-size: var(--text-body);
    font-weight: var(--weight-semibold);
  }
  .hold:disabled .hold-label {
    color: var(--color-muted);
  }
  .hint {
    text-align: center;
    font-size: var(--text-label);
    color: var(--color-muted);
    margin: 0;
  }
</style>
