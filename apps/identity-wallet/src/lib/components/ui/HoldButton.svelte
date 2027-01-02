<script lang="ts">
  // Press-and-hold button for a step that deserves a deliberate gesture. The fill stays full
  // while `oncomplete` runs and empties when it settles, so a failed attempt can be retried.
  import { useHoldGesture } from './use-hold-gesture.svelte';

  let {
    label,
    ariaLabel,
    disabled = false,
    oncomplete,
  }: {
    label: string;
    ariaLabel: string;
    disabled?: boolean;
    oncomplete: () => Promise<void>;
  } = $props();

  const hold = useHoldGesture({
    durationMs: 1500,
    oncomplete: async () => {
      try {
        await oncomplete();
      } finally {
        hold.state.progress = 0;
      }
    },
    canStart: () => !disabled,
  });
</script>

<button
  class="hold"
  {disabled}
  onpointerdown={hold.start}
  onpointerup={hold.end}
  onpointerleave={hold.end}
  onpointercancel={hold.end}
  onkeydown={hold.keydown}
  onkeyup={hold.keyup}
  aria-label={ariaLabel}
>
  <span class="hold-fill" style="transform: scaleX({hold.state.progress})"></span>
  <span class="hold-label">{label}</span>
</button>

<style>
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
</style>
