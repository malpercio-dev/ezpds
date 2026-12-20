---
title: Console screens
description: A visual tour of the Custos operator console, from claim codes and accounts to moderation, the audit log, transfers, and server status.
---

A tour of the Custos operator console (the admin companion app). Every image here is
generated automatically from the app's own browser test harness across named scenarios,
including a degraded server, so the pictures track the real UI and cannot quietly drift.

:::note[These are browser renders, not device captures]
These screenshots come from running the app frontend in a browser (the test harness),
not from an iPhone. Layout, copy, and states are faithful, but device-only details are
**not** pictured: the biometric (Face ID / Touch ID) gate that precedes every signing
action, the Secure Enclave-held admin key, camera QR scanning on the Pair screen, the
system share sheet, and iOS safe-area insets and font rendering. Treat these as accurate
diagrams, not pixel-exact device photos.
:::

## Home — mint a claim code

The console opens on the active server, ready to mint a single-use, device-signed account
claim code. A **Relay federation** block up top reports whether the upstream relay is
actually crawling this server (status, exact events behind, last seen) with a
**Request crawl** re-invite (see
[Is the upstream relay seeing you?](/operator/running-a-relay/#is-the-upstream-relay-seeing-you)).

<figure>
  <img src="/screenshots/admin/home.png" alt="Custos console home screen with a Relay federation readout and a claim-code mint action" width="280" />
  <figcaption>Home: the relay-federation readout, then mint a single-use, device-signed claim code for the active server.</figcaption>
</figure>

Before any server is paired, the console asks you to pair this operator device.

<figure>
  <img src="/screenshots/admin/home-unpaired.png" alt="Custos console home screen before pairing, offering 'Pair this device'" width="280" />
  <figcaption>Before pairing: no server is bound to this operator device yet.</figcaption>
</figure>

## Pairing

Pair a device with a server by QR or manual entry.

<figure>
  <img src="/screenshots/admin/pair.png" alt="Custos console pair screen with QR and manual entry" width="280" />
  <figcaption>Pair with a server by QR or manual entry.</figcaption>
</figure>

## Accounts

Every account on one server, searchable by handle or DID, with a per-row blob-quota
readout.

<figure>
  <img src="/screenshots/admin/accounts.png" alt="Custos console accounts list with search and per-row quota bars" width="280" />
  <figcaption>Every account on one server, searchable, with per-row blob quota.</figcaption>
</figure>

## Claim codes

The claim-code inventory splits live credentials from terminal history.

<figure>
  <img src="/screenshots/admin/codes.png" alt="Custos console claim-code inventory" width="280" />
  <figcaption>Outstanding claim codes and their terminal history.</figcaption>
</figure>

## Devices

Every admin device registered on one server — active and revoked — with a remote revoke
for a lost device.

<figure>
  <img src="/screenshots/admin/devices.png" alt="Custos console devices list with remote revoke" width="280" />
  <figcaption>Admin devices on one server, with remote revoke for a lost device.</figcaption>
</figure>

## Moderation

Account takedown and restore, then credential revocation — each an armed, biometric-gated
destructive action.

<figure>
  <img src="/screenshots/admin/moderation.png" alt="Custos console moderation screen for account takedown and restore" width="280" />
  <figcaption>Account takedown/restore and credential revocation, each armed and gated.</figcaption>
</figure>

## Audit log

Every privileged operator action (takedowns, credential sweeps, code mints and
revokes, device pairings and revocations, transfer cancels, account repairs,
crawl requests) is durably recorded with the credential that signed it: the
master token or the specific paired device. The Audit screen browses the trail
reverse-chronologically, filterable by action, with per-event drill-in by actor
or subject.

<figure>
  <img src="/screenshots/admin/audit.png" alt="Custos console audit log listing admin actions with action filters and outcome chips" width="280" />
  <figcaption>Every privileged admin action, newest first, attributed to the credential that signed it.</figcaption>
</figure>

## Transfers

In-flight device transfers an operator can watch and cancel.

<figure>
  <img src="/screenshots/admin/transfers.png" alt="Custos console transfers list" width="280" />
  <figcaption>In-flight device transfers an operator can watch and cancel.</figcaption>
</figure>

## Server status

One server's health as it reports it: version and uptime, account counts, blob and block
totals, firehose state, and background-sweep last-runs. Facts only; nothing here is a
verdict.

<figure>
  <img src="/screenshots/admin/status.png" alt="Custos console server status readout" width="280" />
  <figcaption>One server's health as it reports it — facts only.</figcaption>
</figure>

On a degraded server, a troubled background sweep is flagged with a trailing `!` glyph and a
named fault: `stale` when its passes have stopped completing (the sweep is dead), or
`failed <n>` when a pass ran but recorded `n` errors (for blob GC, an account whose
reconcile failed is skipped, so its blobs stay uncollected, and its disk unreclaimed,
until the fault is fixed). Naming each fault keeps the two
legible apart on a row that carries both; status is never signaled by color alone.

<figure>
  <img src="/screenshots/admin/status-degraded.png" alt="Custos console server status for a degraded server with stale-sweep glyphs" width="280" />
  <figcaption>A degraded server: stale sweeps flagged by glyph, never color alone.</figcaption>
</figure>

## Settings

Per-server pairings, the global admin key, and the biometric toggle.

<figure>
  <img src="/screenshots/admin/settings.png" alt="Custos console settings with per-server pairings" width="280" />
  <figcaption>Per-server pairings, the global admin key, and the biometric toggle.</figcaption>
</figure>

Further down, a **Diagnostics** section exports a redacted, per-server network-error log for
troubleshooting: operation names, server hosts, statuses, and short error codes only, never
credentials, keys, signed requests, or claim codes.

<figure>
  <img src="/screenshots/admin/settings-diagnostics.png" alt="Custos console settings scrolled to the Diagnostics section with an 'Export diagnostics' button" width="280" />
  <figcaption>The diagnostics export — a redacted server-error log for handing a problem to support.</figcaption>
</figure>
