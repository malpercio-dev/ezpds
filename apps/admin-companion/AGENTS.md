# Admin Companion (operator console) Mobile App

Last verified: 2026-10-22
Last updated: 2026-10-22 (operator-alert taps deep-link into the named server's Accounts screen: NSE forwards `server`/`screen`, `apns.rs` gains the tap callback, `notification_routes.rs` + `$lib/notification-route` route it)

## Purpose

Tauri v2 iOS app — SvelteKit 2 + Svelte 5 frontend in a WKWebView over a Rust
backend, communicating through Tauri IPC. The operator-facing console for an ezpds
relay: generate/share account claim codes, pair admin devices via QR, and revoke
devices. A **separate product** from identity-wallet (Obsign) with its own
terminal-native design register — see [PRODUCT.md](PRODUCT.md) / [DESIGN.md](DESIGN.md)
and the design plan [docs/archive/design-plans/2026-06-26-admin-companion-app.md](../../docs/archive/design-plans/2026-06-26-admin-companion-app.md).

The relay side (pairing/auth/device endpoints, Phases 1–5) is already shipped. This
app is built across Phases 6–8.

## Browser test harness (drive the app without a simulator)

The whole frontend runs in a plain desktop browser under `vite dev`; the harness
intercepts the Tauri `invoke()` seam with the official `mockIPC` so an agent can reach
every operator screen and reproduce any state without a Mac/Xcode/simulator. Mirrors the
identity-wallet harness exactly (same `window.__harness` API shape). Design + acceptance
criteria: [docs/archive/design-plans/2026-07-12-browser-harness.md](../../docs/archive/design-plans/2026-07-12-browser-harness.md).

**Start it** (or use the `.claude/launch.json` config `admin-harness` / `admin-harness-proxy`):
- **Fake mode** (default, no backend): `pnpm --dir apps/admin-companion dev:harness` → http://localhost:5174.
- **Proxy mode** (real signed operator requests against a hermetic local PDS): `cargo build -p pds`,
  then `just harness-pds` (prints URL + admin token), then
  `VITE_HARNESS_PDS_URL=<url> VITE_HARNESS_ADMIN_TOKEN=<token> pnpm --dir apps/admin-companion dev:harness:proxy`.
  Proxy mode starts **unpaired** by default — pair for real from the Pair screen (the
  harness mints the pairing code via the admin API and self-signs the registration).
- Plain `pnpm dev` never activates the harness (double-gated on `import.meta.env.DEV && VITE_HARNESS`);
  `pnpm check:harness-absence` proves it is tree-shaken out of production builds.

**`window.__harness` console API:** `.scenario(name)` (presets: `unpaired`, `single-relay`,
`multi-relay`, `degraded-health`, `flagged-accounts`, `resync-refusals`; `.scenarios` lists them), `.failNext(command, error)`
(e.g. `window.__harness.failNext('generate_claim_code', { code: 'NOT_PAIRED' })`),
`.emit(event, payload)` (the root layout's one listener is `notification_route`, a tapped
operator alert; it re-reads the route via `take_pending_notification_route`, which the fake
always answers `null`),
`.state()` (read-only snapshot), `.mode`.

**Biometric gate:** the plugin is allowed to resolve in the browser (`plugin:biometric|authenticate`),
so signing actions proceed. To exercise the disabled path, set it off via the Settings
toggle / `set_biometric_enabled(false)` (outcome `skipped`); to force a denial, use
`window.__harness.failNext('plugin:biometric|authenticate', {})`. Do **not** try to drive
QR-scan pairing in the browser — barcode scanning is out of scope; use the Pair screen's
manual-entry fields (fake) or auto-mint (proxy).

**Proxy mode is real for the signed-request surface** — `pair_device`, `generate_claim_code`,
and `list_admin_devices` sign the canonical envelopes (`src/lib/harness/proxy/signing.ts`,
byte-for-byte the Rust `signing.rs`) with a real WebCrypto P-256 key, and the relay's
`require_admin` accepts them. Every other command falls through to the fake.

**Fake handler coverage is enforced:** every command in `$lib/ipc.ts` must have a handler in
`src/lib/harness/registry.ts` or `registry.test.ts` fails. Harness code lives in
`src/lib/harness/`, activated by `src/hooks.client.ts`.

## Current status (Phase 8 — operator screens + biometric/share)

Phases 6–8 complete: device key + token layer + Brass Console primitives (Phase 6), the
pairing + request-signing client (Phase 7), and the operator screens, biometric gate,
share sheet, and server-side self-revoke (Phase 8). Wired:
- **Device admin key** — `src-tauri/src/device_key.rs`, which pins this app's account
  names onto the shared `crates/ios-device-key` implementation (`#[cfg]` dispatch: Secure
  Enclave on a real device, software P-256 on macOS/simulator), backed by
  `src-tauri/src/keychain.rs` (service `"ezpds-admin-companion"`).
- **Canonical signing envelopes** — `src-tauri/src/signing.rs` (Functional Core): the
  registration and per-request `sign_string`s + `sha256_hex` + base64url-no-pad,
  byte-for-byte matching the relay's `crates/custos-core/src/auth/guards.rs`. Golden tests pin
  both to the relay's own pinned literals (the `pds` crate is binary-only, so the
  contract is shared by value, not import).
- **Relay client** — `src-tauri/src/relay_client.rs` (Imperative Shell, reqwest): `pair`
  (self-signed `POST /v1/admin/devices`), `generate_claim_code` (signed
  `POST /v1/accounts/claim-codes`), `revoke_self` (signed `POST /v1/admin/devices/:id/revoke`
  for the target pairing's device id), `unpair` (local-only forget — no relay call),
  `list_devices` (signed `GET /v1/admin/devices` for an id-addressed pairing; returns the
  relay's `AdminDeviceView` rows — active and revoked — as `AdminDevice`, a by-value copy
  of that wire shape pinned by a deserialization test), `revoke_device` (signed remote
  revoke of ANOTHER device on that pairing's relay; a self-target is refused with
  `SELF_REVOKE_NOT_ALLOWED` before signing — self-revoke is `revoke_self`, which also
  removes the local pairing), `get_subject_status`/`update_subject_status` (signed account or blob
  takedown lookup/write against `com.atproto.admin.getSubjectStatus`/`updateSubjectStatus` for
  an id-addressed pairing; the GET signs the **bare path** and appends `?did=` (plus `&blob=<cid>` for a blob) to the URL only —
  the relay verifies `uri.path()`, query excluded — and the POST body is exactly
  `{subject: {$type, did[, cid]}, takedown: {applied}}`, pinned because the relay's subject parse is
  deny-unknown-fields; an answer about a different subject is a `BadResponse`, because a relay
  predating blob takedowns ignores `blob` and reports on the account), `get_account_usage`/`get_account_storage` (signed GETs against
  `/v1/accounts/{did}/usage`/`…/storage` for an id-addressed pairing; the DID rides in the
  *path*, so it is inside the signed envelope — a metrics signature is bound to its account;
  `AccountStorage` also carries `uploadedBlobCount`/`uploadedBlobBytes`, the first-uploader
  reading beside the ownership figures),
  `list_accounts` (signed `GET /v1/admin/accounts` for an id-addressed pairing: flagged
  accounts first then DID order, opaque-cursor pagination + derived-status filter +
  handle/DID substring search, each row carrying its watched-labeler `flags` and the page
  carrying `flaggedTotal`; like the status lookup, the BARE path is signed and the
  paging/filter query params are appended after signing, so every page reuses the same
  envelope shape — `AccountList`/`AccountListEntry`/`AccountFlag` are by-value copies of
  the wire shape pinned by a deserialization test, with the flag fields `serde(default)`ed
  so a pre-labeler-watching relay still parses, and a per-row `didWebHosting` — whether
  Custos serves that account's did:web document),
  `get_server_health` (a signed `GET /v1/admin/health` for an id-addressed pairing — the
  Status screen's data source: version/uptime, account counts by lifecycle, blob/block
  totals, firehose state, and background-sweep last-runs as `ServerHealth`, a by-value
  copy of the wire shape pinned by a deserialization test; each sweep run carries both
  `swept` and an `errors` count — `serde(default)`ed, so a relay predating the sweep-error
  channel still parses, relays in one pairing set upgrading independently — and the relay
  reports literal facts only, so all staleness and failure judgment is client-side. The
  storage block also carries the unowned-blob pair `blobUnownedCount`/`blobUnownedBytes`.
  These three newer readouts — the unowned pair, the uploader pair, and `didWebHosting` —
  are modelled as `Option`/nullable rather than `serde(default)`ed, the opposite choice from
  the sweep `errors` field, because for each of them the zero/false value is a meaningful
  reading; defaulting would put words in an older relay's mouth, so they degrade to
  "not reported" instead),
  `list_claim_codes`/`revoke_claim_code` (the claim-code inventory: a signed
  `GET /v1/accounts/claim-codes` — bare path signed, pagination `cursor` appended to the URL
  only, like the moderation GET — and a signed `POST /v1/accounts/claim-codes/revoke` whose
  JSON body carries the code, so a revoke signature is bound to its code),
  `list_audit` (the server-wide admin audit log: a signed `GET /v1/admin/audit` — bare path
  signed, paging + exact-match `action`/`actor`/`subject` filter params appended to the URL only,
  like the account listing — returning every privileged admin action newest-first, each
  attributed to the credential that signed it; `AuditPage`/`AuditEventEntry` are by-value copies
  of the wire shape pinned by a deserialization test),
  `list_transfers`/`cancel_transfer` (in-flight device-transfer visibility/interrupt: a signed
  `GET /v1/admin/transfers` — bare path signed, pagination `cursor` appended to the URL only —
  and a signed `POST /v1/admin/transfers/{id}/cancel` whose transfer id rides in the *path*, so
  a cancel signature is bound to its transfer; the relay never reports the transfer code, and
  `TransferList`/`TransferEntry`/`CancelledTransfer` are by-value copies of the wire shape
  pinned by a deserialization test),
  `list_hosted_spaces`/`set_space_takedown` (per-space moderation for the Atproto Spaces surface:
  a signed `GET /v1/admin/spaces` — bare path signed, paging + the `status=takendown` filter
  appended to the URL only, like the account listing — returning every space the relay stores
  something about, and a signed `POST /v1/admin/spaces/takedown` whose JSON body carries the
  space URI, so a takedown signature is bound to its space. `localAuthority: false` marks a space
  governed by *another* server that this relay only stores members' repos in — the case account
  takedown cannot reach and `deleteSpace` is not the operator's to call. `HostedSpaceList`/
  `HostedSpaceEntry`/`SpaceTakedown` are by-value copies of the wire shape pinned by a
  deserialization test),
  `revoke_account_credentials` (the operator kill-switch for a compromised account: a signed
  `POST /v1/admin/accounts/{did}/revoke-credentials` — the DID rides in the *path*, so a sweep
  signature is bound to its account; the relay atomically revokes the account's sessions,
  app passwords, OAuth grants/pending codes, and promoted transfer-device tokens — never the
  main password — and reports literal per-family counts as `RevokedCredentials`, a by-value
  copy of the wire shape pinned by a deserialization test),
  `resync_account_repo` (a signed `POST /v1/admin/accounts/{did}/resync`, the DID in the
  *path* like the sweep; returns the relay's `{ did, rev, seq }` receipt as `ResyncedRepo`), plus
  pairing-document mutations (`list_pairings`, `set_active_pairing`, `rename_pairing`). Request
  construction is factored into pure `build_*` fns so a test verifies a built request with
  `crypto::verify_p256_signature` — the relay's own verifier — proving acceptance (and path-binding
  of the revoke) without a live relay.
- **Pairing + preference persistence** — `pairings.rs` (Functional Core: the versioned
  `PairingDoc` — `{ version, active, pairings[] }` with UUID-keyed entries and invariant-preserving
  append/rename/remove/set-active operations) persisted by `keychain.rs` `load_pairings`/`save_pairings`
  as ONE JSON item (account `admin-pairings`). Multiple relays pair simultaneously; one is *active*
  and all unqualified actions resolve it Rust-side. The legacy triple accounts (`admin-device-id`,
  `admin-relay-url`, `admin-device-label`) are deleted on first load (no migration — re-pair).
  `get/set_biometric_enabled` (`admin-biometric-enabled`, default on, survives unpair — a device
  setting) is unchanged.
- IPC commands: `pair_device` (relay URL, pairing code, label, nickname — appends and becomes
  active), `list_pairings` (`{ active, pairings[] }`), `set_active_pairing(id)`, `rename_pairing(id, nickname)`
  (local-only), `generate_claim_code` (acts on the active pairing; `NOT_PAIRED` when none), `revoke_self(id)`
  (signed revoke on that pairing's relay, then local removal), `unpair(id)` (local-only forget),
  `list_admin_devices(pairing_id)` (signed device list from that pairing's relay),
  `revoke_admin_device(pairing_id, device_id)` (signed remote revoke of another device;
  self-target → `SELF_REVOKE_NOT_ALLOWED`),
  `get_subject_status(pairing_id, did, blob?)` (signed takedown-status lookup; unknown DID or blob →
  `RELAY_REJECTED` 404), `update_subject_status(pairing_id, did, blob?, applied)` (signed
  account or blob takedown/restore; idempotent server-side, returns the resulting state),
  `get_account_usage(pairing_id, did)` / `get_account_storage(pairing_id, did)` (signed
  per-account usage/storage metrics reads; same error surface as the status lookup),
  `list_accounts(pairing_id, limit?, cursor?, status?, q?)` (signed account-list page read),
  `get_server_health(pairing_id)` (signed server-health readout; same error surface as the
  other signed reads),
  `list_claim_codes(pairing_id, cursor?)` (signed inventory page: every minted code with its
  derived status, newest first) / `revoke_claim_code(pairing_id, code)` (signed revoke of a
  live code; already-revoked is idempotent 200, redeemed → `RELAY_REJECTED` 409, unknown → 404),
  `list_audit(pairing_id, limit?, cursor?, action?, actor?, subject?)` (signed server-wide
  admin-audit page read; an unknown `action` filter word → `RELAY_REJECTED` 400),
  `list_transfers(pairing_id, cursor?)` (signed in-flight device-transfer page: every planned
  swap that can still advance, newest first, never the code) / `cancel_transfer(pairing_id,
  transfer_id)` (signed operator interrupt; repeat is idempotent 200, completed/expired →
  `RELAY_REJECTED` 409, unknown → 404),
  `revoke_account_credentials(pairing_id, did)` (signed account-wide credential sweep; repeat
  sweeps are idempotent 200s of zero counts, unknown DID → `RELAY_REJECTED` 404),
  `resync_account_repo(pairing_id, did)` (signed `#sync` for the account's repo head; not
  idempotent; an account that is not active or has no readable head → `RELAY_REJECTED` 409
  with the relay's reason, unknown DID → 404),
  `get_relay_status(pairing_id)` (signed federation-health read from `GET /v1/admin/relay-status`:
  whether the upstream relay is reachable/crawling us, its cursor, and the signed gap behind our
  head — verdict-free; the ok/warn/behind thresholds live in the pure, unit-tested
  `relay-status.ts`, not the endpoint) / `request_crawl(pairing_id)` (signed re-invite via
  `POST /v1/admin/request-crawl`, bypassing the auto-notify rate limit; reports each relay's outcome),
  `register_for_notifications(pairing_id)` (operator push registration on that pairing's relay —
  reports `REGISTERED` / `AWAITING_APNS_TOKEN` / `UNSUPPORTED`, all ordinary states) /
  `refresh_notification_sender_keys(pairing_id)` (re-pin that relay's sender keys + rebuild the
  NSE mirror; `null` from a relay predating notifications),
  `take_pending_notification_route()` (take-and-clear the route a tapped operator alert
  parked — `{kind, server, screen?, did?}` from the NSE's verified `ezpdsRoute` block, or
  `null`; `src-tauri/src/notification_routes.rs` is the host-tested slot, `apns.rs` the iOS
  tap callback that fills it and emits `notification_route`),
  `biometric_enabled`, `set_biometric_enabled` (plus Phase 6's `get_or_create_device_key`).
  `pairing_state` is gone — superseded by `list_pairings`.
- **Screens**: **Pair** (`src/routes/pair/` — QR/manual + required nickname, reachable while
  paired), **Home** (`src/routes/+page.svelte` — biometric-gated claim code for the *active*
  server, tappable identity block → inline switcher, explicit-pick state when no active pairing,
  plus a relay-status block — reachable / crawling / behind-by-N / not-seen as text + icon, never
  color alone, polling every 15s with a biometric-gated "Request crawl" action — and the
  **in-app flagged-accounts badge**: a best-effort `get_server_health` read on load/switch
  renders a tappable warning notice — `⚑ flagged` chip + literal count — when the active relay's
  watched labelers flag any hosted account, opening the triage-sorted Accounts list; a failed
  health read renders nothing),
  **Settings** (`src/routes/settings/` — per-server list with per-entry rename / revoke-on-server /
  forget-locally / view-devices link, global admin key display, biometric toggle, all revokes
  biometric-gated), **Devices** (`src/routes/devices/` — the loss-response screen: every
  device registered on ONE relay, active and revoked, with a biometric-gated remote revoke for a
  lost device. Pinned to a single pairing at entry — `?server=<pairingId>` from Settings, else the
  active pairing — so a concurrent active switch on Home can't redirect what it shows or signs.
  The row whose relay id equals the pairing's `deviceId` is marked "this device" and its revoke
  defers to Settings), **Accounts** (`src/routes/accounts/` — the per-account hub and
  spam/abuse triage view: every account on ONE relay, **flagged accounts first** (any
  in-force label from a relay-watched labeler; per-row `⚑ flagged: value · labeler · date`
  lines in the warning tone — glyph + text + position, never color alone — plus a
  filter-consistent `flaggedTotal` banner), then DID order, with search (handle/DID
  substring), derived-lifecycle filter chips, cursor-paged "Load more", and a per-row
  monospace blob-quota readout
  (`format.ts` `quotaBar`: `[▓▓░░░] 42.00%`, fill floors — a cell lights only when fully
  earned — with a ` !` glyph at ≥90%, never color alone) rendered by the `ui/AccountRow.svelte`
  primitive (DeviceRow's register + the quota line; lifecycle chip per row). A did:web row
  additionally carries a **hosting line** (`format.ts` `didWebHostingLine`): whether Custos
  serves that account's DID document — `served here` / `not served here` / `not reported`,
  in the same muted register as the quota, because hosting-off is a configuration and not a
  fault. Rendered ONLY for did:web accounts: the question does not arise for did:plc (whose
  document lives on plc.directory), and answering it on every row would bury the rows where
  the answer means something. The flag gates a serve path that 404s indistinguishably from
  an unknown host when off, so this line is what tells "not hosted" apart from "broken" —
  which is also why an older relay's `null` must read as `not reported` and never as `false`. Pinned to a single
  pairing at entry like Devices/Moderation; tapping a row hands the DID to **Account detail** via
  `?server=…&did=…` — replacing DID-pasting as the entry point for per-account work),
  **Account detail** (`src/routes/account/` — the read-only inspection home for one account:
  identity facts plus the **Usage & storage** readout panel — records/commits/blobs/stored
  bytes/last-active plus blob quota (used-of-total + %) and largest blob, byte figures via
  `format.ts` `formatBytes`/`formatPct`, and the **uploaded-blob figures**
  (`format.ts` `uploadedBlobsLine`) — the physical rows naming this account as first
  uploader, beside the ownership figures every other line reports. Deliberately verdict-free
  and unmarked: blobs are content-addressed and shared, so owned-not-uploaded and
  uploaded-not-owned both occur normally, and a badge on that benign divergence would only
  teach the operator to ignore badges. A note beneath the grid says so in words. `null`
  (older relay) reads as `not reported`, never as 0, which is itself a real reading —
  moved here from the moderation screen so a read-only
  inspection task no longer lives on a destructively-framed screen. Pinned to a single pairing
  at entry (`?server=…&did=…`); a "Take down or restore" entry point hands
  the same pin + DID to Moderation, which pre-fills the lookup field and runs the lookup
  immediately. Three repair panels sign from here, each an armed two-tap + biometric-gated
  action that locks the other two while it writes: email repair, reset-token issuance, and
  **Repo resync**, which renders the relay's `rev` and `seq` as a fact sheet and the relay's
  own reason on a 409 refusal), **Moderation** (`src/routes/moderation/` — account takedown/restore:
  DID lookup → status panel → armed two-tap confirmation (the first tap swaps the destructive
  button for a Confirm/Cancel pair restating the relay-confirmed target) → biometric gate →
  signed write. Pinned to a single pairing at entry like Devices; the write always targets the
  DID from the last successful *lookup*, never the raw input field, and the action area goes
  stale — auto-disarming — the moment the input drifts from what was looked up. Below the
  status panel sits **Credential revocation**, the incident-response follow-up to a takedown:
  a second, independently-armed two-tap + biometric-gated destructive action that sweeps every
  credential of the looked-up account (sessions, app passwords, OAuth grants, transfer-device
  tokens — never the main password) and renders the relay's literal per-family counts as a
  fact sheet, no optimistic edit. Last comes **Blob takedown**: a CID lookup scoped to the
  looked-up account, then the same controls as the account takedown (one shared snippet), with
  its own staleness check on the CID field. Any write in flight locks all three. The usage/storage readout that used to load here lives on
  **Account detail** now, restoring this screen to its destructive framing only),
  **Codes** (`src/routes/codes/` — the claim-code inventory:
  every code minted on ONE relay with its derived lifecycle status (`pending`/`redeemed`/
  `expired`/`revoked` — terminal events win over the clock), split by `src/lib/claim-codes.ts`
  (Functional Core: `partitionCodes`/`chipFor`/`timelineLine`, unit-tested) into an
  **Outstanding** panel (live credentials, expandable rows with a biometric-gated revoke) and a
  **History** panel (terminal codes, facts only). Pinned to a single pairing at entry like
  Devices (`?server=<pairingId>`, else active); pages older codes via the relay cursor with a
  "Load older codes" button; a revoke reloads the inventory so rows report the relay's
  post-revoke truth, never an optimistic edit. Reached from Home's Codes button),
  **Audit** (`src/routes/audit/` — the server-wide admin audit log on ONE relay: every
  privileged admin action newest-first — takedowns, credential sweeps, code mints/revokes,
  device pairings and revocations, transfer cancels, account repairs, repo resyncs, crawl requests — each
  row a mono action word + `time · actor → subject` line + a tone chip labeled with the
  relay's outcome word (`src/lib/audit.ts`, Functional Core, unit-tested: `chipFor` maps
  destructive actions to the critical tone / restore to safe / everything additive to info,
  `summaryLine`, `detailEntries`; `AUDIT_ACTIONS` mirrors the relay's `AdminAuditAction`
  vocabulary and must stay in lockstep). A horizontally-scrollable action-word filter row plus
  per-event drill-in ("All actions by this actor" / "on this subject") drive the relay's
  exact-match server-side filters; expandable rows carry the fact sheet including the `detail`
  JSON. Pinned to a single pairing at entry like Devices (`?server=<pairingId>`, else active);
  pages via the relay cursor (`createPagedList`); reads only, no biometric gate. Reached from
  Home's Audit button and the Settings per-server panel's "View admin audit log"),
  **Status** (`src/routes/status/` — ONE relay's server-health readout off
  `GET /v1/admin/health`: version/uptime, account counts by lifecycle, blob/block totals,
  firehose state, and background-sweep last-runs as literal fact sheets. Pinned to a single
  pairing at entry like Devices (`?server=<pairingId>`, else active); reads only, no
  biometric gate; Refresh uses the accounts screen's generation-counter guard. The relay
  reports raw facts with no verdicts, so all presentation judgment lives in
  `src/lib/health.ts` (Functional Core, unit-tested): `formatDuration` (uptime/ages),
  `formatBackfillWindow` (`null` → "empty log"), and `sweepLine` (`not yet run` vs
  `<age> ago · swept <n>`). A sweep has TWO independent faults and `sweepLine` names each
  so they can be told apart — `stale` at an age ≥24h (a pass that fails outright records
  nothing, so the sweep is dead) and `failed <n>` for any nonzero `errors` (the pass ran
  but skipped work: for blob GC an account whose reconcile failed, whose blobs go
  uncollected until the fault is fixed). Both faults add one trailing `!` to the line —
  glyph + text, never color alone; the names are load-bearing, since an unlabelled marker
  could not say which fault it meant on a row carrying both. `errors` counts broken
  *subjects*, not the work they cost, so it gets no severity dressing and no threshold.
  The Storage panel additionally carries the **unowned-blob readout** (`health.ts`
  `unownedBlobLine`) — stored blob rows no account claims. It is the one alertable figure
  on this screen and the only one carrying a verdict, so it sits apart from the neutral
  counts: its own named row, plus a stated consequence beneath the grid when a population
  is actually reported. It needs no threshold (collection drops a physical row together
  with its last owner, so ~0 is the real baseline) and is strictly more sensitive than the
  `blobGc` sweep line beside it, which can only report a sweep that *stopped* — this one
  fires with the sweep running on schedule. Three outcomes stay distinct and must never be
  collapsed: `not reported` (relay predates the field), `none` (a reported zero — the
  all-clear), and a marked line. Note the contrast with the sweep `errors` field, which
  safely defaults a missing value to 0: here 0 IS the all-clear, so defaulting would
  fabricate one, which is why the IPC seam carries these as nullable rather than defaulted.
  Reached from Home's Status button),
  **Transfers** (`src/routes/transfers/` — in-flight planned device swaps on ONE relay: every
  transfer that can still advance, newest first, with `src/lib/transfers.ts` (Functional Core:
  `chipFor`/`timelineLine`/`accountLabel`, unit-tested) mapping each state-machine status to
  its chip — `accepted`/`completing` get the alarm tone, since the target device already holds
  a working credential. Expandable rows carry a fact sheet and a biometric-gated **Cancel this
  transfer** (the operator interrupt: the relay flips the transfer terminal and tombstones the
  accepted device credential; the account's sessions are untouched — the credential sweep on
  Moderation composes for a compromised account). Pinned to a single pairing at entry like
  Devices (`?server=<pairingId>`, else active); pages via the relay cursor; a cancel reloads
  the list so it reports the relay's post-cancel truth. The transfer code never appears —
  the relay does not return it. Reached from Home's Transfers button),
  **Spaces** (`src/routes/spaces/` — the permissioned-data inventory of ONE relay and the
  per-space takedown. Every row states whether the space is governed by this server or another
  one, in words: that is what decides whether the operator has any option besides takedown, since
  a foreign authority's `deleteSpace` is not theirs to call. Expandable rows carry a fact sheet
  (authority, the policy type for a space this server governs, first seen, repos/records stored,
  the owner's delete and the operator's takedown)
  and the armed two-tap + biometric-gated **Take down / Restore this space**, the same friction
  Moderation's account takedown carries — one armed action for the screen, since only the
  expanded row can be armed and collapsing disarms it. A filter toggle narrows to the spaces
  already refused. Takedown destroys nothing, so restore is a true inverse, and the confirm copy
  says so. Pinned to a single pairing at entry like Devices; pages via the relay cursor; a write
  reloads the list so it reports the relay's post-write truth. Reached from Home's Spaces button).
  The
  error-state matrix (not-paired / clock-skew / revoked / unreachable / not-found) is rendered by the shared
  `ui/ErrorState.svelte` off `errors.ts`'s `classifyRelayError`. Server identity display (`src/lib/server-identity.ts`)
  pairs the operator nickname with the relay host in monospace everywhere, so staging and production
  are always disambiguated. The `ScreenShell` UI primitive reserves a server slot for the active
  pairing display.
- The error-state matrix is backed by a process-global, in-memory diagnostics ring buffer
  (`src-tauri/src/diagnostics.rs`, cap 200). The two relay HTTP exits in `relay_client.rs`
  record exactly one redacted breadcrumb for each `UNREACHABLE` transport failure or
  `RELAY_REJECTED` server verdict. Each event contains only a fixed operation name, the relay
  hostname, optional HTTP status, and fixed error code; signed envelopes, device-key data,
  admin credentials, claim/invite codes, paths, queries, and response bodies never enter the
  diagnostics module. Settings exposes the user-initiated `export_diagnostics` share action;
  nothing persists to disk.
- **New UI primitives**: `ui/Toggle.svelte` (switch; state by position + on/off text, not
  color), `ui/ErrorState.svelte` (a classified failure → chip + message + recovery CTA),
  and `CodeOutput`'s optional `onshare` Share affordance. All exercised at `/preview`.

## Contracts

### Rust backend (`src-tauri/`)
- `device_key::get_or_create() -> Result<DevicePublicKey, DeviceKeyError>` — idempotent;
  returns `{ multibase, keyId }` (camelCase for IPC). One implementation with the identity
  wallet (`crates/ios-device-key`); here the key is the device's **admin credential**
  (signs requests), not a did:plc rotation key.
- `device_key::sign(data) -> Result<Vec<u8>, DeviceKeyError>` — raw 64-byte (r‖s),
  **low-S normalized** P-256 signature (the relay's verifier rejects high-S).
- `DeviceKeyError` / `RelayClientError` serialize as `{ code: "SCREAMING_SNAKE_CASE", … }`.
  The biometric-pref IPC commands surface keychain errors through `RelayClientError::Keychain`
  (the app's single Serialize error type) rather than exposing `KeychainError` directly.
- Keychain accounts: device-key accounts unchanged (`admin-device-key-priv`, `admin-device-key-pub` +
  `admin-device-key-app-label`); `admin-pairings` (the versioned multi-relay document, replaces the
  legacy triple); `admin-biometric-enabled` (the gate preference, unchanged); plus the notification
  trio `src-tauri/src/notifications.rs` owns — `notification-key-priv` (the device-global P-256
  scalar, shared across pairings like the admin key), `notification-sender-keys` (the NSE pin
  mirror, the wallet's `{version, hosts}` shape rebuilt from the pairing document on every
  re-pin), and `notification-apns-token`. Key + mirror are written `AccessibleAfterFirstUnlock`
  into the console's **stable access group** `org.obsign.admin.shared` (declared FIRST in
  `Entitlements.ios.plist`, with the legacy bundle-id group second — ADR-0030's design,
  console-scoped and deliberately distinct from the wallet's group; the NSE is entitled to
  exactly the stable group). Removal semantics:
  a sole remaining pairing is always auto-promoted to active (unambiguous — even when the selection
  was already cleared by an earlier ambiguous removal); removing the active pairing with two or
  more remaining clears the selection and the UI must ask for an explicit pick (never silent
  relay switch). A corrupt document (parse error, version mismatch, invalid active reference) is a
  hard error surfaced as `RelayClientError::Keychain` — never a silent reset, which would be
  indistinguishable from a successful unpair. Removing a pairing returns the `NO_SUCH_PAIRING` error
  code when the id does not exist. "Unpair" is local-only (removes a pairing document entry) and keeps
  the device key (so a re-pair is recognised by the same public key) and keeps `admin-biometric-enabled`
  (a device setting, not pairing state).
- **Signing contract is single-source-of-truth and must stay in lockstep with the relay.**
  `signing.rs`'s golden tests pin the exact literals the relay's `auth.rs` tests pin; if the
  relay changes an envelope, both tests break together. Signatures are low-S P-256, raw r‖s,
  base64url-no-pad; the body field is `sha256_hex(exact_request_bytes)`. The client serializes
  a request body **once** and signs+sends those same bytes so the relay's recomputed hash matches.

### Frontend

- `src/lib/ipc.ts` is the **only** file that calls `invoke()`; pages import from it. Pure
  parsers that carry no IPC (e.g. `parsePairingPayload`) live in their own modules, not `ipc.ts`.
- **Shared route helpers** factor out the three copy-paste patterns the per-server operator
  screens repeated. The security-relevant "pin the pairing at entry so a concurrent active
  switch can't redirect what a screen reads or signs" logic lives once:
  - `src/lib/pinned-pairing.ts` (Functional Core) — `resolvePinnedPairing(state, searchParams)`
    (pin from `?server=`, else the active pairing), `loadPinnedPairing(searchParams)` (the
    `onMount` load + resolve), and `pinnedHref(path, pairingId, extra?)` (uniform `?server=…`
    link construction). Rendered by `components/ui/PinnedPairingGate.svelte`, which shows the
    three pre-flight states (checking / check-failed / no-server) and hands the resolved,
    non-null pairing to its `children` snippet. Used by Devices, Codes, Accounts, Account
    detail, Moderation, Status, Transfers.
  - `src/lib/guarded-action.svelte.ts` — `createGuardedActions()`: a reactive controller owning
    the per-row busy/error maps + one gate-hint line for a biometric-gated relay action (busy
    flag claimed synchronously before the gate await; a denial is a quiet hint). Used by
    Devices/Codes/Transfers. (Settings keeps its own revoke logic — it shares one gate hint with
    the non-gated local-forget and reloads on error, a different shape.)
  - `src/lib/paged-list.svelte.ts` — `createPagedList(fetchPage)`: a reactive controller for a
    cursor-paged relay list (loading/error/ready-with-cursor + a separate paging-error slot so a
    failed page keeps the shown rows). Used by Codes/Transfers. (Accounts keeps its own
    generation-counter pagination — it layers search + filter re-fetches on top.)
  - `src/lib/armed-action.svelte.ts` — `createArmedAction()`: a reactive controller for an armed
    two-tap + biometric-gated destructive action (arm → confirm → gate → run, with an optional
    `commit` guard so a slow write can't land under a newer lookup). Moderation runs two
    independent instances (takedown + credential sweep), each treating the other's `writing` as a
    lock so two prompts never stack.
  - `src/lib/notification-route.ts` (Functional Core, unit-tested) — `notificationHref(route,
    pairings)`: the href a tapped operator alert opens, or `null`. `server` selects among the
    pairings this device already holds (matched by normalized relay URL, the Rust pin store's
    `host_key` rule), `screen` is matched against an allowlist (`accounts`), a `did` opens the
    account detail — and the result is a `pinnedHref`, so the destination signs against that
    relay exactly as a Home tap would pin it. The root layout (`src/routes/+layout.svelte`)
    drains the route on mount (cold start) and on the `notification_route` event (warm),
    always through `takePendingNotificationRoute()` so one tap never navigates twice.
- SSR/prerender disabled globally (`src/routes/+layout.ts`); static SPA in `dist/`.
- **Pairing QR payload** is JSON `{"relayUrl","pairingCode"}` (parsed by
  `parsePairingPayload` in `src/lib/pairing-payload.ts`); the operator's code-minting tool encodes
  it. Manual entry fills the same two fields, so pairing works on the simulator (no camera).
- **Mobile-only plugins** (camera QR, biometric, share) follow one pattern: the Rust dep is
  `cfg(target_os ios/android)`-gated in `Cargo.toml`, registered behind `#[cfg(mobile)]` in
  `lib.rs`, granted in `src-tauri/capabilities/mobile.json` (`platforms: [iOS, android]`), and
  imported **dynamically** in JS so the host/desktop build never resolves it. The host build
  skips the mobile capability, so `cargo build/test -p admin-companion` stays Apple-toolchain-free.
  - `@tauri-apps/plugin-barcode-scanner` (camera QR on Pair) — `NSCameraUsageDescription`.
  - `@tauri-apps/plugin-biometric` (`barcode-scanner`/`biometric`/`sharesheet` `:default` ACLs)
    drives the **user-presence gate**: `src/lib/biometric.ts` `requireUserPresence(reason)` is
    called before every signing action (claim code, self-revoke). Needs `NSFaceIDUsageDescription`.
    Whenever the plugin is present the gate ALWAYS runs `authenticate()` (biometric-or-passcode via
    `allowDeviceCredential`) — it never pre-skips on `checkStatus().isAvailable`, which is false on a
    passcode-only device even though the passcode could still gate authentication. The gate resolves to allow only when the
    plugin module can't be imported at all (off-device desktop/host) or with the Settings toggle off;
    a cancelled/failed prompt, or no credential enrolled, blocks. The toggle is
    `set_biometric_enabled` (default on).
  - `@buildyourwebapp/tauri-plugin-sharesheet` — `src/lib/share.ts` `shareText()` opens the iOS
    Share Pane for a claim code; returns `false` off-device so the UI falls back to copy.
  - `capabilities/default.json` grants only `log:default` on all platforms (least
    privilege — the frontend uses no core API; see `docs/security/tauri-ipc-boundary.md`
    and `just cap-check`). App-defined commands are allowed by default and need no entry.
- **Design tokens are the live system.** Reference `var(--color-*)` / `var(--font-*)` /
  `var(--space-*)`; never hardcode hex/px. Every text pair in `tokens.css` is verified to
  clear **WCAG 2.2 AAA (≥7:1)** on its intended ground (the seed anchors were AA; they
  were lifted to clear AAA). Status is color **+ glyph + text**, never color alone.

## Build & run (macOS + Xcode)

```bash
nix develop --impure --accept-flake-config   # from workspace ROOT
cd apps/admin-companion && pnpm install
cargo tauri ios init                          # generates gitignored src-tauri/gen/ (renders scripts/ios/project.yml)
cd ../.. && just admin-postinit               # swift-rs check + app icon + verify (idempotent)
just admin-dev                                # simulator   (or: just admin-build)
```

Host build / tests (no Xcode): `cargo build -p admin-companion`, `cargo test -p admin-companion`.

## Key decisions

- **Toolchain scripts are SHARED, design is forked.** The iOS toolchain scripts
  (`scripts/ios-env.sh`, `ios-postinit.sh`, `ios-check.sh`) are thin wrappers over the
  single shared implementation in the repo-root `scripts/ios/` (each wrapper pins this
  app's dir and the `admin` recipe prefix), and the Xcode-project workarounds come from
  the SHARED XcodeGen template `scripts/ios/project.yml` (rendered on every
  `cargo tauri ios init` via `bundle > iOS > template`), so neither the script logic nor
  the project workarounds can diverge between the two app lanes. This app's framework
  list lives in its `tauri.conf.json` `bundle > iOS > frameworks` — just
  `SystemConfiguration`; no AuthenticationServices, this app has no in-app OAuth
  plugin. The
  OKLCH token *architecture* is forked from identity-wallet — but the token *values*,
  components, and product/design briefs are this app's own terminal-native register.
  See the root `apps/identity-wallet/AGENTS.md` for the full explanation of every iOS
  patch and the toolchain seam; it is the single source of truth for those gotchas
  (this app reuses the same swift-rs `[patch.crates-io]`).
- **Excluded from the Linux CI gate** (`just ci-pds`) like identity-wallet: it needs the
  Apple `security-framework` toolchain. Built/checked on macOS via `just admin-*`.
- **`bundle > iOS > minimumSystemVersion` is pinned to 17.0**, matching identity-wallet.
  CryptoKit's HPKE API — which the notification relay's decrypt-on-arrival extension needs —
  starts at iOS 17, and the deployment target previously rode tauri-cli's 13.0 default. This
  app has no installed base below 17, and raising both apps together keeps the SHARED
  XcodeGen template's `{{apple.ios-version}}` rendering the same value for either lane.
- **Operator push alerts (the console half of the notification relay).** One device-global
  notification P-256 keypair across every pairing (the admin key model), registered per relay
  via the signed `POST /v1/admin/notifications/register` and re-pinned against
  `GET /v1/admin/notifications/sender-keys` on every Home load/switch (fire-and-forget; a
  successful registration re-pins on the same contact). `Pairing` carries the per-relay
  `notificationSenderKeys` set (serde default — doc version stays 1 — and unknown fields now
  round-trip via flattened `extra` maps, so an older build can't strip a newer one's
  additions); `notifications.rs` mirrors all pairings' pins into the NSE-readable
  `notification-sender-keys` item. `apns.rs` is the iOS-only bridge (the wallet's add-only
  delegate pattern): the token callbacks plus the notification-**tap** callback, which reads
  the `ezpdsRoute` block the shared NSE writes only for an HPKE-verified payload (`type`,
  `server`, `screen`, `did`) and parks it in `notification_routes.rs` for the frontend — the
  deep link from an operator alert into the named server's Accounts screen. The shared template renders the NSE target for this app too, reading this app's
  keychain service via its Info.plist `EzpdsKeychainService`; the release lane needs the
  extension's own provisioning profile (`IOS_MOBILE_PROVISION_ADMIN_NSE`), and the relay must
  serve `dev.malpercio.admincompanion` as an APNs topic.
- **Grotesk UI font is provisional** (system SF Pro via `--font-sans`) until the
  `/impeccable` font pass; JetBrains Mono (the signature voice) is bundled in `static/fonts/`.
- **App icon: `app-icon.svg` is the source of truth** (brand rationale in DESIGN.md §6);
  `app-icon.png` is its 1024×1024 render and the input `cargo tauri icon` consumes.
  `just admin-postinit` regenerates the gitignored AppIcon asset catalog from
  it after every `cargo tauri ios init` (desktop/android outputs go to the gitignored
  `src-tauri/icons-build/`), and `just admin-check` verifies the catalog was built from
  the current PNG via a sha256 marker. To change the icon: edit the SVG, re-render the
  PNG at 1024×1024 (e.g. resvg), commit both, re-run `just admin-postinit`.
  **`AppIcon.icon/` is the layered Icon Composer document** (icon.json + `Assets/*.svg`
  layers split from the same master — no baked shadows; Liquid Glass supplies lighting):
  the XcodeGen template (`scripts/ios/project.yml`) references it in place as a resource
  so Xcode 26 renders the layered iOS 26 icon (the flat appiconset stays as the
  older-toolchain fallback), and `just admin-pr-check` compiles it with actool
  (`just _icon-compile`) so a bad icon.json fails the PR gate. Keep the layer geometry
  in sync with `app-icon.svg`.
- **Distinct Keychain namespace** (`"ezpds-admin-companion"`) and bundle id
  (`dev.malpercio.admincompanion`) so the two apps never collide on one device.
