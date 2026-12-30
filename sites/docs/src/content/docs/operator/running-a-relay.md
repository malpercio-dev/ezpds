---
title: Running a server
description: Stand up the PDS, check its health, and understand what you are responsible for.
---

The PDS is a single Rust binary with a SQLite database, designed to be easy to
host.

## Health

Every deployment exposes a health endpoint the platform can watch:

```sh
curl -sS https://your-pds.example.com/xrpc/_health
```

A healthy server reports its version, derived from the same workspace version
these docs stamp, so the server and its documentation cannot claim different
versions.

:::note[Status is stated, not colored]
The operator console reports raw facts (version, uptime, counts, sweep
last-runs) and draws no `healthy`/`degraded`/`down` verdict of its own; the
thresholds are your judgment. What's wrong is made legible in place: a troubled
background sweep carries a trailing `!` glyph and a named fault beside its
figures, never a bare colored dot. A degraded server tells you _what_ degraded.
:::

<figure>
  <img src="/screenshots/admin/status.png" alt="Custos operator console server-status screen listing version, uptime, account counts, storage, firehose state, and background-sweep last-runs" width="280" />
  <figcaption>The console's server-status readout — version, uptime, account counts, storage, firehose, and background-sweep last-runs. Facts only.</figcaption>
</figure>

On a degraded server, the same readout flags each troubled background sweep with
a trailing `!` glyph and a named fault. A sweep whose last completed pass keeps
aging reads `stale`: passes have stopped completing, so the sweep is dead. One
that completed but skipped work reads `failed <n>`: it ran, yet recorded `n`
errors (for blob GC, an account whose reconcile failed is skipped, so its blobs
stay uncollected until the fault is fixed). Naming both keeps them legible apart
on a row that has both, without relying on color.

<figure>
  <img src="/screenshots/admin/status-degraded.png" alt="Custos operator console server-status screen for a degraded server, with stale background sweeps flagged by a trailing glyph" width="280" />
  <figcaption>A degraded server: stale sweeps carry a trailing <code>!</code> glyph, never color alone.</figcaption>
</figure>

## Is the upstream relay seeing you?

A healthy server that no relay is crawling is invisible to the network, and an
upstream relay can silently drop your subscription. The console's Home screen
carries a **Relay federation** block that compares your server's exact sequencer
head against what the upstream relay reports for your host: the relay's
lifecycle status, its cursor, how many events it is behind, and when it last
consumed one. **Request crawl** re-invites the relay on demand: the recovery
move when the readout says the relay has stopped listening.

<figure>
  <img src="/screenshots/admin/home.png" alt="Custos operator console home screen with a Relay federation block reporting crawling status, events behind, and a Request crawl action" width="280" />
  <figcaption>The Relay federation block on Home: crawling status, exact gap, last seen — and <strong>Request crawl</strong> when it stops listening.</figcaption>
</figure>

The same facts are served at `GET /v1/admin/relay-status` and the re-invite at
`POST /v1/admin/request-crawl` — see the [API reference](/operator/reference/api/).

## What you are responsible for

- **Durability** — the SQLite database is the identity store. Back it up.
  Production streams continuous backups to object storage with Litestream — see
  [Backups & restore](/operator/backups/).
- **Availability** — users' clients reach your server to read and write. Health
  checks and restart policy are your safety net.
- **Capacity** — the database, its write-ahead log, and every account's blobs
  share one volume, and a full volume fails every write, logins included. It
  can't clear itself once full, so keep an eye on the free space: the server
  logs a warning while space is low, refuses new blob uploads once only a
  reserve for the database is left, and reports the free and total bytes under
  `dataVolume` in `GET /v1/admin/health`. Sizing guidance and the steps to
  recover a full volume are in the repository's `docs/deploy.md`.
- **You can't lock anyone in** — you hold the lowest-precedence rotation key;
  the user's device key (`rotationKeys[0]`) and their recovery key outrank it,
  so they can move their identity to another server whenever they choose. Design
  your operations for that.

:::caution[Do not treat the DB as disposable]
Losing the database is not like losing a cache. It holds the repositories your
users depend on. Verify your restore path before you need it.
:::

## Deploy

The server deploys as an OCI image (Railway builds the `Dockerfile` directly).
The full runbook (staging vs production branches, Litestream backups, and the
security posture) lives in the repository's `docs/deploy.md`.
