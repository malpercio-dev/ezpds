<script lang="ts">
  // "This was me": ends the alarm for one change. Shows what changed, then asks for Face ID. A
  // host or key change also needs a hold. What may be confirmed is the core's decision
  // (`confirm_identity_change`), whatever this screen was opened with.
  import {
    confirmIdentityChange,
    isCodedError,
    type ConfirmError,
    type UnauthorizedChange,
  } from '$lib/ipc';
  import { authenticateBiometric } from '$lib/biometric';
  import { DEVICE_KEY_UNUSABLE_MESSAGE } from '$lib/claim-errors';
  import { confirmCopy, describeChange } from '$lib/change-copy';
  import { truncateDid } from '$lib/did-doc-utils';
  import Button from '$lib/components/ui/Button.svelte';
  import DiffRow from '$lib/components/ui/DiffRow.svelte';
  import HoldButton from '$lib/components/ui/HoldButton.svelte';
  import ScreenHeader from '$lib/components/ui/ScreenHeader.svelte';

  let {
    did,
    change,
    onback,
    onconfirmed,
  }: {
    did: string;
    change: UnauthorizedChange;
    onback: () => void;
    /** Called with the changes still open. */
    onconfirmed: (remaining: UnauthorizedChange[]) => void;
  } = $props();

  let copy = $derived(describeChange(change));
  let confirm = $derived(confirmCopy(change));
  let busy = $state(false);
  let error = $state<string | null>(null);

  function messageFor(raw: unknown): string {
    switch (isCodedError(raw) ? (raw as ConfirmError).code : null) {
      case 'CHANGE_NOT_OPEN':
        return 'Obsign isn’t warning you about this change any more, so there’s nothing to confirm.';
      case 'EARLIER_CHANGE_OPEN':
        return 'There’s an earlier change to confirm or undo first.';
      case 'NOT_CONFIRMABLE':
        return 'This change can’t be confirmed. Obsign will keep warning you about it.';
      case 'UNDO_WINDOW_OPEN':
        return 'This change can still be undone, so it can’t be confirmed yet.';
      case 'SIGNING_FAILED':
        return 'This device couldn’t sign the confirmation. Nothing was saved. Try again.';
      case 'DEVICE_KEY_UNUSABLE':
        return DEVICE_KEY_UNUSABLE_MESSAGE;
      case 'NETWORK_ERROR':
        return 'Couldn’t reach your identity’s public record. Check your connection and try again.';
      case 'RATE_LIMITED':
      case 'LOG_UNREADABLE':
      case 'PLC_DIRECTORY_ERROR':
        return 'Couldn’t read your identity’s public record. Try again in a moment.';
      default:
        return 'The change wasn’t confirmed. Please try again.';
    }
  }

  async function submit() {
    if (busy) return;
    busy = true;
    error = null;
    try {
      await authenticateBiometric('Confirm that you made this change');
    } catch {
      busy = false;
      return; // Declined, so nothing is signed.
    }
    try {
      onconfirmed(await confirmIdentityChange(did, change.cid));
    } catch (raw: unknown) {
      console.error('Confirming a change failed:', raw);
      error = messageFor(raw);
    } finally {
      busy = false;
    }
  }
</script>

<div class="screen u-screen-lg">
  <ScreenHeader title="Confirm a change" {onback} backLabel="Back to the alarm" />

  <div class="u-stack-sm">
    <h2 class="question">{confirm.question}</h2>
    <p class="u-body-soft">{confirm.meaning}</p>
  </div>

  <div class="u-card">
    <span class="u-title-strong">{copy.title}</span>
    <p class="happened">{copy.happened}</p>
    {#each copy.rows as row}
      <DiffRow {...row} />
    {/each}
    <span class="u-id-mono">{truncateDid(did)}</span>
  </div>

  {#if error}<p class="u-error-text" role="alert">{error}</p>{/if}

  <div class="u-stack-sm">
    {#if change.review?.kind === 'handleOnly'}
      <Button disabled={busy} onclick={submit}>{busy ? 'Confirming…' : 'I made this change'}</Button>
    {:else}
      <HoldButton
        label={busy ? 'Confirming…' : 'Hold if you made this change'}
        ariaLabel="Press and hold to confirm you made this change"
        disabled={busy}
        oncomplete={submit}
      />
    {/if}
    <Button variant="secondary" disabled={busy} onclick={onback}>Cancel</Button>
  </div>
</div>

<style>
  .question {
    font-family: var(--font-display);
    font-weight: var(--weight-regular);
    font-size: 1.75rem;
    line-height: 1.15;
    color: var(--color-ink);
    margin: 0;
    overflow-wrap: anywhere;
  }
  .happened {
    margin: 0;
    overflow-wrap: anywhere;
    color: var(--color-ink);
    line-height: 1.4;
  }
</style>
