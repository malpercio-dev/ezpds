<script lang="ts">
  import { onMount } from 'svelte';
  import { getUrgency, getDeadline } from '$lib/deadline';
  import { listConfirmedChanges, type ConfirmedChange, type UnauthorizedChange } from '$lib/ipc';
  import {
    confirmable,
    describeChange,
    firstUndone,
    sameSignerNote,
    type Confirmable,
  } from '$lib/change-copy';
  import { truncateDid } from '$lib/did-doc-utils';
  import { formatTimestamp } from '$lib/datetime';
  import UrgencyBadge from '$lib/components/ui/UrgencyBadge.svelte';
  import DiffRow from '$lib/components/ui/DiffRow.svelte';
  import Button from '$lib/components/ui/Button.svelte';
  import ChevronLeftIcon from '$lib/components/ui/ChevronLeftIcon.svelte';
  import { useCountdown } from '$lib/components/ui/use-countdown.svelte';

  let {
    did,
    changes,
    onback,
    onundo,
    onconfirm,
    onclaim,
    backLabel = 'Back',
  }: {
    did: string;
    /** The open changes, oldest first. */
    changes: UnauthorizedChange[];
    onback: () => void;
    /** `createdAt` is the time the 72 hours count from, which may be an earlier change's. */
    onundo: (cid: string, createdAt: string) => void;
    /** "This was me": opens the confirm step, which is where anything is signed. */
    onconfirm: (change: UnauthorizedChange) => void;
    /** Claim the identity again; offered once this device's key no longer comes first. */
    onclaim: () => void;
    /**
     * What leaving this screen is called. "Back" when the user navigated here; "Not now"
     * when the app landed them here on launch — the takeover offers one clear action, and
     * the way out has to read as a decision they are allowed to make, not as undoing a
     * navigation they never performed.
     */
    backLabel?: string;
  } = $props();

  const countdown = useCountdown(60_000);

  function whenConfirmable({ after, earlierOpen }: Confirmable): string {
    const waits = [
      ...(after ? [`after ${formatTimestamp(after)}`] : []),
      ...(earlierOpen ? ['once the earlier change is confirmed or undone'] : []),
    ];
    return waits.join(', ');
  }

  let confirmed = $state<ConfirmedChange[]>([]);
  onMount(async () => {
    try {
      confirmed = await listConfirmedChanges(did);
    } catch (e) {
      // Only the same-key note depends on this.
      console.warn('Confirmed changes read failed:', e);
    }
  });

  let cards = $derived(
    changes.map((change) => {
      const { createdAt } = firstUndone(change, changes);
      return { change, copy: describeChange(change), createdAt, deadline: getDeadline(createdAt) };
    })
  );
  let lostControl = $derived(changes.some((c) => c.review?.deviceKeyFirst === false));
  // One change's own title is the screen's headline; otherwise each card carries its own.
  let only = $derived(!lostControl && cards.length === 1 ? cards[0] : null);
</script>

<div class="screen u-screen">
  <button class="back" onclick={onback}>
    <ChevronLeftIcon />
    {backLabel}
  </button>

  <div class="hero">
    <h1 class="hero-title">
      {#if lostControl}
        This device no longer controls your identity
      {:else}
        {only?.copy.title ?? 'Your identity was changed outside Obsign'}
      {/if}
    </h1>
    {#if lostControl}
      <p class="hero-sub u-body-soft">Another key now ranks above it.</p>
    {/if}
    {#if cards.length > 1}
      <p class="hero-sub u-body-soft">
        There are {cards.length} changes, oldest first. Undoing one can undo others too. You’ll see
        what goes back before you confirm.
      </p>
    {/if}
  </div>

  <div class="identity u-stack-xs">
    <span class="id-label u-label-muted">Affected identity</span>
    <span class="id-did u-id-mono">{truncateDid(did)}</span>
  </div>

  <div class="cards">
    {#each cards as { change, copy, createdAt, deadline } (change.cid)}
      {@const urgency = getUrgency(deadline, countdown.now)}
      {@const confirm = confirmable(change, changes, countdown.now)}
      {@const signerNote = sameSignerNote(change, changes, confirmed, countdown.now)}
      <div class="card">
        <UrgencyBadge {urgency} {deadline} now={countdown.now} />

        {#if !only}<h2 class="card-title u-title-strong">{copy.title}</h2>{/if}
        <p class="v">
          {copy.happened}
          {#if urgency === 'expired'}
            The 72 hours to undo it have passed.
          {:else}
            If that wasn’t you, undo it before {formatTimestamp(deadline)}.
          {/if}
        </p>

        {#each copy.rows as row}
          <DiffRow {...row} />
        {/each}

        <div class="field u-stack-2xs">
          <span class="k u-label-muted">Signed by</span>
          <span class="v">
            {change.signingKey
              ? 'A key that was already on your identity'
              : 'A key Obsign couldn’t identify'}
          </span>
        </div>
        {#if signerNote}<p class="u-caution">{signerNote}</p>{/if}
        {#if change.signingKey}
          <details>
            <summary>Advanced</summary>
            <span class="v mono">{change.signingKey}</span>
          </details>
        {/if}

        <Button disabled={urgency === 'expired'} onclick={() => onundo(change.cid, createdAt)}>
          {urgency === 'expired' ? 'Recovery window closed' : 'Undo this change'}
        </Button>
        {#if confirm && !confirm.after && !confirm.earlierOpen}
          <Button variant="secondary" onclick={() => onconfirm(change)}>This was me</Button>
        {:else if confirm}
          <p class="u-fine">
            If you made this change yourself, you can confirm it here {whenConfirmable(confirm)}.
          </p>
        {/if}
      </div>
    {/each}
  </div>

  {#if lostControl}
    <div class="u-stack-sm">
      <p class="u-body-soft">
        If you can’t undo it, you can claim this identity again, as long as you can still sign in to
        its account host.
      </p>
      <Button variant="secondary" onclick={onclaim}>Claim this identity again</Button>
    </div>
  {/if}
</div>

<style>
  .back {
    align-self: flex-start;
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

  .hero-title {
    font-family: var(--font-display);
    font-weight: var(--weight-regular);
    font-size: 1.75rem;
    line-height: 1.15;
    color: var(--color-ink);
    margin: 0 0 var(--space-sm);
  }

  .cards {
    display: flex;
    flex-direction: column;
    gap: var(--space-md);
  }
  .card {
    background: var(--color-surface);
    border: 1px solid var(--color-line);
    border-radius: var(--radius-lg);
    padding: var(--space-md);
    display: flex;
    flex-direction: column;
    gap: var(--space-md);
  }

  .card-title {
    margin: 0;
  }
  summary {
    display: flex;
    align-items: center;
    min-height: var(--size-tap-target);
    color: var(--color-accent);
    font-size: var(--text-label);
    font-weight: var(--weight-semibold);
    cursor: pointer;
  }

  .v {
    margin: 0;
    overflow-wrap: anywhere;
    font-size: var(--text-body);
    color: var(--color-ink);
    line-height: 1.4;
  }
  .v.mono {
    font-family: var(--font-mono);
    font-size: var(--text-data);
    word-break: break-all;
  }
</style>
