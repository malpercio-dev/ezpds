/**
 * The screenshot manifest: every deterministic app image the docs sites embed.
 *
 * Each shot names a browser-harness scenario preset (the same names
 * `window.__harness.scenario(...)` accepts), an optional route to navigate to, and an
 * optional list of interaction steps to reach a screen or an injected error state. The
 * capture driver (`capture.mjs`) boots each app's harness (`VITE_HARNESS=fake`), replays
 * the steps, and writes `<out>.png` under that app's screenshot directory.
 *
 * Determinism is a hard requirement (docs.AC4.3): every shot must reach the same pixels on
 * every run. The driver freezes the browser clock to `FIXED_CLOCK` and disables animations,
 * so relative-time UI (uptime, sweep ages, recovery-window countdowns) and transitions are
 * stable. Keep steps to stable selectors — `aria-label`, visible text, or the semantic
 * classes the components already carry — never nth-child positional chains.
 *
 * Step vocabulary (each step is one key):
 *   { click: '<css selector>' }          – click the first match
 *   { clickText: '<text>' }              – click the first element whose text matches
 *   { fill: ['<selector>', '<value>'] }  – fill an input
 *   { failNext: ['<command>', <error>] } – arm a one-shot IPC failure (window.__harness.failNext)
 *   { waitFor: '<css selector>' }        – wait for a selector to be visible
 *   { waitForText: '<text>' }            – wait for text to appear
 */

/**
 * The browser clock is frozen at this instant for every shot.
 *
 * Load-bearing, not cosmetic: the harness seeds relative ages off the live clock
 * (`scenarios.ts` `isoHoursAgo`, `registry.ts` `isoInHours`) precisely so an alert stays a
 * two-hour-old alert instead of ageing into an expired recovery window. Freezing the page
 * clock here is therefore the *only* thing making those ages reproducible — the fixtures
 * hold no reference instant of their own. Changing this value changes every countdown,
 * age, and expiry in the committed PNGs.
 */
export const FIXED_CLOCK = '2026-07-15T12:00:00.000Z';

/** iPhone-ish portrait frame at 2x, so the renders read as phone screens without a device chrome. */
export const VIEWPORT = { width: 390, height: 844 };
export const DEVICE_SCALE_FACTOR = 2;

/**
 * The two harness surfaces. `port` matches each app's `vite.config.ts` dev port so the
 * orchestrator and driver agree without a handshake.
 */
export const APPS = {
  wallet: {
    label: 'Obsign (identity-wallet)',
    dir: 'apps/identity-wallet',
    port: 5173,
    outDir: 'sites/docs/public/screenshots/wallet',
  },
  admin: {
    label: 'Custos operator console (admin-companion)',
    dir: 'apps/admin-companion',
    port: 5174,
    outDir: 'sites/docs/public/screenshots/admin',
  },
};

/** Wallet (Obsign) shots — the app is a single-page state machine, so screens are reached by clicking. */
const WALLET_SHOTS = [
  {
    out: 'welcome',
    scenario: 'fresh-install',
    waitForText: "What's your situation?",
    caption: 'First launch — the wallet asks the one question a newcomer can answer, and routes from there.',
  },
  {
    out: 'create-unavailable',
    scenario: 'foreign-pds',
    steps: [
      { clickText: 'Starting fresh' },
      { clickText: 'Create identity' },
      { fill: ['[aria-label="Server URL"]', 'https://foreign.pds.local'] },
      // Not `clickText: 'Connect'` — that resolves to the screen's own "Connect to Custos"
      // heading before it reaches the button.
      { click: 'button:has-text("Connect")' },
    ],
    waitForText: "This host can't create identities",
    caption:
      'Pointed at a host that can’t create identities, the flow says so up front and offers import instead.',
    rareState: true,
  },
  {
    out: 'home',
    scenario: 'one-identity',
    waitForText: 'All identities secure',
    caption: 'The home surface: your seals, with tamper monitoring live.',
  },
  {
    out: 'home-multi',
    scenario: 'multi-identity',
    waitForText: 'Your seals',
    caption: 'Several identities held in one wallet; the root-key badge is per identity.',
  },
  {
    out: 'identity-detail',
    scenario: 'one-identity',
    // The identity screen is a hub now, so the document lives one tier in under "Manage
    // identity". Wait on "Verification keys" rather than the screen title: "DID document"
    // also appears as the hub row's own subtitle, so it would match before the tap lands.
    steps: [{ click: 'button.card' }, { clickText: 'Manage identity' }, { clickText: 'DID document' }],
    waitForText: 'Verification keys',
    caption:
      'An identity’s DID document, decoded — all three keys that can change it (device, recovery, and your host’s).',
  },
  {
    out: 'home-rekey',
    scenario: 'rekey-eligible',
    waitForText: 'Add a recovery key',
    caption:
      'An old-model identity (no recovery key yet) is offered the calm re-key upgrade on home.',
  },
  {
    out: 'app-passwords',
    scenario: 'app-password-minted',
    steps: [{ click: 'button.card' }, { clickText: 'Sign in to Bluesky' }],
    waitForText: 'Chat client',
    caption:
      'App passwords: scoped credentials for signing the official Bluesky app (and others) into a sovereign account.',
  },
  {
    out: 'settings',
    scenario: 'one-identity',
    steps: [{ click: '[aria-label="Settings"]' }],
    caption: 'Appearance and app settings.',
  },
  {
    out: 'media-backup',
    scenario: 'one-identity',
    // Drive the real opt-in so the screen lands on a populated, backed-up state (count +
    // iCloud size + "Back up now" / "Restore to server") rather than the empty prompt.
    steps: [
      { click: 'button.card' },
      { clickText: 'Manage identity' },
      { clickText: 'Backups' },
      { clickText: 'Turn on media backup' },
    ],
    waitForText: 'Back up now',
    caption:
      'User-held media backup: a content-verified copy of this account’s photos and video in iCloud Drive, restorable to the server.',
  },
  {
    out: 'media-backup-settings',
    scenario: 'one-identity',
    fullPage: false,
    steps: [{ click: '[aria-label="Settings"]' }, { scrollTo: '#media-backup-title' }],
    waitForText: 'Back up in the background',
    caption:
      'The background media-backup controls in Settings — turn it off, restrict to charging, or skip cellular data.',
  },
  {
    out: 'repo-backup',
    scenario: 'one-identity',
    fullPage: false,
    // Same screen, below the media section: drive the posts opt-in, then frame that section.
    steps: [
      { click: 'button.card' },
      { clickText: 'Manage identity' },
      { clickText: 'Backups' },
      { clickText: 'Turn on post backup' },
      { scrollTo: 'h2.section-title' },
    ],
    waitForText: 'Back up posts now',
    caption:
      'Backing up your posts: an integrity-checked snapshot of your posts and data — every post, like, follow, and profile edit — held in your iCloud Drive.',
  },
  {
    out: 'agents',
    scenario: 'agent-connected',
    steps: [{ click: 'button.card' }, { clickText: 'My agents' }],
    caption: 'Agents you have authorised to act on your behalf.',
  },
  {
    out: 'agent-more-permissions',
    scenario: 'agent-scopes-available',
    steps: [
      { click: 'button.card' },
      { clickText: 'My agents' },
      { clickText: 'Host-requested' },
      { clickText: 'More permissions available' },
    ],
    waitForText: 'everything your account host allows',
    caption:
      'Approving more permissions for an agent: the whole set your host allows, with each new one marked.',
  },
  {
    out: 'agent-suspended',
    scenario: 'agent-scopes-suspended',
    fullPage: false,
    steps: [
      { click: 'button.card' },
      { clickText: 'My agents' },
      { clickText: 'Host-requested' },
      { click: 'details.disclosure summary' },
      { scrollTo: 'details.disclosure' },
    ],
    waitForText: 'comes back without asking you',
    caption: 'A permission your server no longer allows, suspended until it does again.',
    rareState: true,
  },
  {
    // An unreversed change now takes the app over on launch rather than waiting on home, so
    // these two are reached in the opposite order from before: the alert is the landing
    // screen, and home-with-the-strip is what dismissing it ("Not now") reveals.
    out: 'home-alert',
    scenario: 'alert-active',
    steps: [{ clickText: 'Not now' }],
    waitForText: 'needs your attention',
    caption: 'A tamper alert: an unauthorised change to the public record was detected.',
    rareState: true,
  },
  {
    out: 'alert-detail',
    scenario: 'alert-active',
    waitForText: 'Recovery deadline',
    caption: 'The alert detail with a live recovery-window countdown.',
    rareState: true,
  },
  {
    out: 'recover-start',
    scenario: 'recover-sovereign',
    steps: [
      { clickText: 'I lost access to my wallet' },
      { fill: ['[aria-label="Handle"]', 'alice.harness.pds.local'] },
      { clickText: 'Find my identity' },
    ],
    waitForText: 'Found on this device',
    caption:
      'Recovery starts from a handle or DID; Share 1 is auto-loaded from the iCloud Keychain when present.',
  },
  {
    out: 'recover-shares',
    scenario: 'recover-sovereign',
    steps: [
      { clickText: 'I lost access to my wallet' },
      { fill: ['[aria-label="Handle"]', 'alice.harness.pds.local'] },
      { clickText: 'Find my identity' },
      { waitForText: 'Found on this device' },
      { clickText: 'Continue' },
    ],
    waitForText: '1 of 2 shares collected',
    caption:
      'Collecting two of the three backup shares: ask your host for its share, or enter a saved one.',
  },
  {
    out: 'recover-escrow-pending',
    scenario: 'recover-pending-delay',
    steps: [
      { clickText: 'I lost access to my wallet' },
      { fill: ['[aria-label="Handle"]', 'alice.harness.pds.local'] },
      { clickText: 'Find my identity' },
      { waitForText: 'Found on this device' },
      { clickText: 'Continue' },
      { clickText: 'Ask your host for its share' },
      { clickText: 'Email me a code' },
      { fill: ['[aria-label="Escrow release code"]', '731942'] },
      { clickText: 'Unlock the share' },
    ],
    waitForText: 'Release opened',
    caption:
      'The escrow waiting period: the server holds the share, and any signed-in device can cancel the release.',
    rareState: true,
  },
  {
    out: 'home-load-error',
    scenario: 'one-identity',
    steps: [
      { waitForText: 'All identities secure' },
      { failNext: ['list_identities', { code: 'KEYCHAIN_ERROR' }] },
      { click: '[aria-label="Refresh"]' },
    ],
    // Matched without the leading "Couldn’t": the copy carries a typographic apostrophe, and
    // a straight one here would silently never match.
    waitForText: 'load your identities',
    caption: 'An injected local failure surfaces inline with a retry, never a dead end.',
    errorState: true,
  },
];

/** Admin (Custos operator console) shots — file-based routes, so most are a direct navigation. */
const ADMIN_SHOTS = [
  {
    out: 'home',
    scenario: 'single-relay',
    waitForText: 'claim code',
    caption: 'Mint a single-use, device-signed account claim code for the active relay.',
  },
  {
    out: 'home-unpaired',
    scenario: 'unpaired',
    waitForText: 'Pair this device',
    caption: 'Before pairing: no relay is bound to this operator device yet.',
  },
  {
    out: 'pair',
    scenario: 'unpaired',
    goto: '/pair',
    caption: 'Pair a device with a relay by QR or manual entry.',
  },
  {
    out: 'accounts',
    scenario: 'multi-relay',
    goto: '/accounts',
    caption: 'Every account on one relay, searchable, with per-row blob quota.',
  },
  {
    out: 'codes',
    scenario: 'single-relay',
    goto: '/codes',
    caption: 'The claim-code inventory: outstanding credentials and history.',
  },
  {
    out: 'transfers',
    scenario: 'multi-relay',
    goto: '/transfers',
    caption: 'In-flight device transfers an operator can watch and cancel.',
  },
  {
    out: 'devices',
    scenario: 'single-relay',
    goto: '/devices',
    caption: 'Admin devices registered on one relay, with remote revoke for a lost device.',
  },
  {
    out: 'moderation',
    scenario: 'single-relay',
    goto: '/moderation',
    caption: 'Account and blob takedown/restore and credential revocation, each armed and gated.',
  },
  {
    out: 'audit',
    scenario: 'single-relay',
    goto: '/audit',
    waitForText: 'account_takedown',
    caption:
      'The server-wide admin audit log: every privileged action, newest first, attributed to the credential that signed it.',
  },
  {
    out: 'status',
    scenario: 'single-relay',
    goto: '/status',
    caption: 'One relay’s server health as it reports it — facts only.',
  },
  {
    out: 'status-degraded',
    scenario: 'degraded-health',
    goto: '/status',
    caption: 'A degraded relay: stale background sweeps flagged by glyph, never colour alone.',
    rareState: true,
  },
  {
    out: 'settings',
    scenario: 'multi-relay',
    goto: '/settings',
    caption: 'Per-relay pairings, the global admin key, and the biometric toggle.',
  },
  {
    out: 'settings-diagnostics',
    scenario: 'multi-relay',
    goto: '/settings',
    fullPage: false,
    steps: [{ scrollTo: '[aria-labelledby="diagnostics-label"]' }],
    waitForText: 'Export diagnostics',
    caption:
      'Export a redacted, per-relay network-error log for troubleshooting — operation names, hosts, and codes only.',
  },
];

/** The full manifest, keyed by app. */
export const SHOTS = {
  wallet: WALLET_SHOTS,
  admin: ADMIN_SHOTS,
};
