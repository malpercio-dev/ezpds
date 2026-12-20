<script lang="ts">
  // The glyph for a consent capability card. The same Lucide-style strokes as the sign-in
  // page's cards (custos-oauth `card_icon`), so both screens read alike. An icon this build
  // doesn't know draws the neutral dot.
  let { icon }: { icon: string } = $props();
</script>

<svg
  width="16"
  height="16"
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="2"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {#if icon === 'permissionSet'}
    <path d="M21 8 12 3 3 8v8l9 5 9-5z" /><path d="m3 8 9 5 9-5" /><path d="M12 13v8" />
  {:else if icon === 'bluesky'}
    <path
      d="M12 11C10 7 6 4 3 4c0 4 1 8 5 8-3 1-4 4-2 6s5-1 6-5c1 4 4 7 6 5s1-5-2-6c4 0 5-4 5-8-3 0-7 3-9 7z"
    />
  {:else if icon === 'chat'}
    <path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z" />
  {:else if icon === 'appData'}
    <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z" /><path
      d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"
    />
  {:else if icon === 'service'}
    <path d="M9 2v6" /><path d="M15 2v6" /><path d="M6 8h12v4a6 6 0 0 1-12 0z" /><path d="M12 18v4" />
  {:else if icon === 'upload'}
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><path d="m17 8-5-5-5 5" /><path d="M12 3v12" />
  {:else if icon === 'space'}
    <path d="M13 4h3a2 2 0 0 1 2 2v14" /><path d="M2 20h20" /><path
      d="M13 20V3.5a.5.5 0 0 0-.6-.5L6 4.5V20"
    /><path d="M10 12h.01" />
  {:else if icon === 'account'}
    <circle cx="12" cy="8" r="4" /><path d="M4 21a8 8 0 0 1 16 0" />
  {:else if icon === 'email'}
    <rect x="2" y="4" width="20" height="16" rx="2" /><path d="m22 7-10 6L2 7" />
  {:else if icon === 'identity'}
    <rect x="2" y="5" width="20" height="14" rx="2" /><circle cx="8" cy="12" r="2" /><path
      d="M13 10h5"
    /><path d="M13 14h3" />
  {:else if icon === 'fullAccess'}
    <circle cx="7.5" cy="15.5" r="5.5" /><path d="m21 2-9.6 9.6" /><path d="m15.5 7.5 3 3L22 7l-3-3" />
  {:else}
    <circle cx="12" cy="12" r="3" />
  {/if}
</svg>
