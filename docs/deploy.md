# PDS Deployment

**Last verified:** 2026-07-27

## Overview

The PDS is deployed as an OCI container (Docker/Podman) running on Railway (or any Linux host with a container runtime). Secrets are injected at container start via `environmentFile` (agenix/sops-nix on NixOS, or plain env files elsewhere). The PDS's single-instance SQLite database persists to a host-mounted `/data` volume.

### Deployed services

Five Railway services in one project. Each has its own section below.

| Service | Source | Public surface | State |
|---|---|---|---|
| **PDS** (Custos) | repo-root `Dockerfile` | `pds.obsign.org`, `*.obsign.org` (not the apex — see [Domain: `obsign.org` (apex)](#domain-obsignorg-apex)) | `/data` volume, Litestream-replicated |
| **Marketing site** | `sites/marketing/` | `obsign.org` apex content | none (static) |
| **Docs site** | `sites/docs/` | `docs.obsign.org` | none (static) |
| **MCP sidecar** | `tools/mcp-sidecar/` | `mcp.obsign.org` | none — forwards credentials, holds nothing ([ADR-0024](architecture/decisions/0024-hosted-agent-credential-forwarding.md)) |
| **Notification relay** | `crates/notify-relay/` | **none** — dialed over iroh by node id | `/data` volume, disposable; the node key is not |

The relay is the odd one out: it serves no HTTP port, so it has no domain, no health check
path, and no public networking. See [Notification relay](#notification-relay).

## Container Runtime Contract

The PDS container expects the following environment variables and mounts:

### Environment Variables
- **`EZPDS_PUBLIC_URL`** (required) - Public HTTPS URL of the PDS (e.g., `https://PDS.example.com`)
- **`EZPDS_AVAILABLE_USER_DOMAINS`** (required) - Comma-separated list of allowed handle domains (e.g., `example.com,example.bsky.social`)
- **`EZPDS_RESERVED_HANDLES`** (optional, default `identitywallet,about`) - Comma-separated handle names (first DNS label) that may never be claimed under a served domain — infrastructure hostnames in the user-handle wildcard space (e.g. `identitywallet.obsign.org`; `about` stays reserved even though the marketing site now lives at the apex — retiring a subdomain must not open it up for handle impersonation). Compared case-insensitively. Set to an explicit empty value to reserve nothing.
- **`EZPDS_SIGNING_KEY_MASTER_KEY`** (required) - 64-character hex string (32 bytes); the key-encryption key (KEK) that wraps every at-rest secret in the SQLite DB (the per-account repo signing keys plus the OAuth, JWT, and Iroh keys). **Back it up separately from the database backup** — losing it is a disaster distinct from losing the DB. See [Master-Key (KEK) Backup and Disaster Recovery](#master-key-kek-backup-and-disaster-recovery).
- **`EZPDS_ADMIN_TOKEN`** (required) - Bearer token for admin-only endpoints (e.g., rotation key claiming)
- **`EZPDS_DATA_DIR`** (optional, default `/data`) - Directory where `relay.db` is persisted. Set by the Dockerfile ENV; can be overridden if the data volume is mounted elsewhere. Must be writable by the container process.
- **`PORT`** (optional, default `8080`) - Port to listen on inside the container
- **`EZPDS_EMAIL_PROVIDER`** (optional, default `log`) - Outbound email delivery: `log`, `smtp`, or `mailtrap`. The default only *logs* messages — email-confirmation, password-reset, PLC-operation, and account-delete tokens go nowhere — so a real deployment must pick a delivering provider. **On Railway, note that non-Pro plans block outbound SMTP ports entirely**; use `mailtrap` (Mailtrap's transactional HTTPS Send API) there, with `EZPDS_EMAIL_FROM` and `EZPDS_EMAIL_HTTP_TOKEN` (sealed; `EZPDS_EMAIL_HTTP_API_URL` overrides the endpoint). Where SMTP egress works (Railway Pro, self-hosting), `smtp` takes `EZPDS_EMAIL_FROM`, `EZPDS_EMAIL_SMTP_HOST`, and as needed `EZPDS_EMAIL_SMTP_PORT` / `EZPDS_EMAIL_SMTP_USERNAME` / `EZPDS_EMAIL_SMTP_PASSWORD` (sealed) / `EZPDS_EMAIL_SMTP_TLS`.
- **`EZPDS_IROH_ENABLED`** (optional, default `false`) - Set to `true` to bind the Iroh QUIC tunnel alongside the HTTP server, letting devices reach the PDS through NAT by dialing its node id. The node id is advertised via `GET /v1/devices/:id/pds` and is **stable across restarts only when `EZPDS_SIGNING_KEY_MASTER_KEY` is set** (otherwise the identity is ephemeral and rotates each boot). Iroh uses outbound UDP and the n0 discovery/relay servers for NAT traversal.
- **`EZPDS_IROH_IPV6`** (optional, default `true`) - Set to `false` on hosts with no public IPv6 egress (e.g. **Railway** — its containers carry internal v6 addresses but can't route them). With v6 enabled on such a host, iroh's v6 relay probes fail with `NetworkUnreachable` forever — one WARN every ~80s that buries real errors — even though IPv4 paths carry all traffic. `false` skips binding the IPv6 QUIC socket entirely, so those warnings never occur; the tunnel works identically over v4.
- **`EZPDS_AGENT_AUTH_SERVICE_AUTH_ENABLED`** (optional, default `false`) - Opt-in for the auth.md `service_auth` agent-registration flow (`POST /agent/identity` with a `login_hint` email → claim ceremony the account owner confirms in Obsign). Every agent-registration flow is off by default; the discovery surface (AS metadata, `/auth.md`) is served regardless, and a disabled flow answers its `*_not_enabled` error instead of acting. Sibling knobs (`anonymous_enabled`, trusted issuers, TTLs, granted scopes) are documented on `[agent_auth]` in `crates/common/src/config.rs`. The Custos MCP server's self-onboarding depends on this flag.
- **`EZPDS_WAITLIST_ENABLED`** (optional, default `false`) - Opt-in for the public interest-signup waitlist (`POST /waitlist`, the `waitlist` capability): an unauthenticated, CORS-open endpoint a marketing page posts email + optional atproto handle to, read back by the operator via `GET /v1/admin/waitlist`. The per-IP signup cap is `EZPDS_RATE_LIMIT_WAITLIST_PER_5MIN` (default 30).
- **`EZPDS_RATE_LIMIT_GET_REPO_FULL_COOLDOWN_SECS`** (optional, default `3600`) - Cooldown on repeat *full* `com.atproto.sync.getRepo` exports (no `since`): the same client IP asking for the same unchanged repo again inside the window gets `429` with `Retry-After`, counted in `rate_limit_rejections_total{limiter="get_repo_cooldown"}`. A new commit or a `since=` delta is always served, and `getRepo` stays exempt from the global per-IP cap. Exists because one indexer fleet re-downloading a 3.5 MB repo every two minutes was ~90% of production egress. `0` disables. A script that mirrors repos on a schedule should check `getLatestCommit` first and skip unchanged ones.

#### Memory allocator settings

The image sets three glibc variables so the PDS returns memory to the host after a burst of requests:

| Variable | Value | Effect |
|---|---|---|
| `MALLOC_ARENA_MAX` | `2` | Limits how many separate memory pools the PDS's threads create |
| `MALLOC_TRIM_THRESHOLD_` | `131072` | Returns free memory at the top of the main heap once it passes 128 KiB |
| `MALLOC_MMAP_THRESHOLD_` | `131072` | Gives allocations of 128 KiB and up their own mapping, returned as soon as they are freed |

The trailing underscores are part of the names. Both thresholds match glibc's starting values; setting them stops glibc from raising them as the process runs.

In a synthetic load test on 2026-12-29 (three runs each, 8 Tokio threads, glibc 2.39), the PDS's private memory after the load ended averaged 59 MB with glibc's defaults, 33 MB with the arena limit alone, and 14 MB with all three. Throughput differed by less than the variation between runs. Production has not been measured yet.

To override a value, set the same variable on the container. They have no effect on Litestream, which is written in Go and manages its own memory.

### Volumes
- **`/data`** - Host directory bind-mounted for SQLite database persistence. The PDS creates `relay.db` and `relay.db-shm`/`relay.db-wal` (WAL files) inside. Must be writable by the container's non-root user (uid 10001). Host permissions should be `0750` or `0755`.

#### Volume size

**Give `/data` at least 2 GB.** The database is not the only thing on it: the SQLite write-ahead log (`relay.db-wal`), Litestream's shadow copy of that log (`.relay.db-litestream`), and the blob files share the volume. During a bulk import, the two log copies can together outgrow the database. A 434 MB volume filled this way, and from then on every write failed, logins included. If that has already happened, follow the [full-volume runbook](operations/full-volume-runbook.md) and delete nothing until you have read it.

How to see it coming:

- `/metrics` exports `data_volume_free_bytes`, `data_volume_total_bytes`, and `sqlite_wal_bytes`, sampled every minute.
- `GET /v1/admin/health` reports the same three numbers under `dataVolume`, sampled per request.
- The PDS logs a warning, `data volume is low on space`, when less than 20% of the volume is free and that is under 5 GiB. It repeats hourly until space is freed.
- `uploadBlob` answers `507 InsufficientStorage` for a blob that would leave less than 10% of the volume free, or less than 1 GiB on a volume over 10 GiB. Logins, posts, and other database writes keep working in that reserve. Each refusal is logged.
- On Railway, `alerts` in `.railway/railway.ts` also sends Railway's own usage alerts at 80%, 95%, and 100%.

To grow the volume on Railway:

1. Raise the volume's `sizeMB` in `.railway/railway.ts`. Railway [cannot shrink a volume](https://docs.railway.com/volumes/reference), and the plan caps its size (5 GB on Hobby). It bills for space used, not for the size you set.
2. Run `railway config plan --environment <env>`, check that the volume size is the only change, then `railway config apply --environment <env>`. The dashboard's **Live Resize** button in the volume's settings also works, but update the file to match or the next plan will propose reverting it.
3. Confirm the new `totalBytes` in `GET /v1/admin/health`.

Expect a brief restart. Railway's docs call the resize live unless the volume is already full, but `railway config apply` replaced the running deployment (same commit, listening again within seconds) when production grew from 1 GB to 2 GB at 39% full. On any other host, grow the filesystem behind the bind mount; the PDS needs no restart.

### Health Check
- **`GET /xrpc/_health`** - Simple liveness probe (returns 200 OK). Container runtimes can use this for health checks and automated restarts. The body is `{"version": "custos vX.Y.Z", "db": "ok"}` — the version string is deliberately self-identifying rather than a bare number, because this is the endpoint third-party ATProto diagnostic tooling reads to fingerprint an implementation (millipds reports `millipds v…` the same way; the reference PDS returns a bare commit hash naming no software).

### Advertised Capabilities
`GET /xrpc/com.atproto.server.describeServer` returns the standard lexicon fields plus a `custos` object naming the running version and the capabilities **this** deployment offers, so clients feature-gate on what the server can actually do instead of calling an endpoint and interpreting the failure. The set is derived from the running configuration — most notably, `createCeremony` and `escrow` are advertised only when `EZPDS_SIGNING_KEY_MASTER_KEY` is set, and `agents` only when at least one `[agent_auth]` registration flow is enabled. The capability table in `crates/pds/src/capabilities.rs` is the source of truth (and a CI gate, `just capability-docs-check`, keeps the operator documentation in step with it); the operator-facing explanation of each capability lives on the docs site at `/operator/capabilities/` (`sites/docs/src/content/docs/operator/capabilities.md`).

## Railway Deployment

### Railway configuration (infrastructure as code)

[`.railway/railway.ts`](../.railway/railway.ts) declares the whole Railway project: every service (PDS, notification relay, MCP sidecar, docs and marketing sites, the Umami analytics stack), its source branch and "Wait for CI" setting, builder and Dockerfile path, watch paths, health check, restart policy, replicas, custom domains, volumes, and buckets. One file serves both environments; it branches on `ctx.isEnvironment("production")` where they differ (branch, domains, volume names, resource limits, and the production-only Umami stack, blob-backup bucket, and `pg-dumps` job with its bucket).

**Railway does not read this file when it deploys.** It replaced the per-service `railway.toml` files, which Railway read on every deploy and stops reading on 2026-12-01 ([Railway's deprecation notice](https://docs.railway.com/config-as-code)). The new file is desired state that an operator applies with the CLI:

```sh
cd .railway && npm ci && cd ..                 # once: the `railway` authoring SDK
railway config plan --environment staging      # read-only diff against the live environment
railway config apply --environment staging     # writes the diff; asks before it does
```

The consequences of that model:

- A merged change to `.railway/railway.ts` changes nothing until someone runs `railway config apply` for each environment. Plan first and read the diff; a clean tree should plan to "no changes".
- A setting changed in the Railway dashboard is drift: the next plan proposes reverting it. Change the file instead, or change both.
- The file owns the whole project. A service, volume, or bucket created in the dashboard and not added to the file shows up in the next plan as a deletion. Volume deletion is flagged destructive and needs `--confirm-destructive`.
- Deploys are unchanged: Railway's GitHub integration still builds on a push to the watched branch, after CI is green where `checkSuites: true`.

Variables and secrets are not in the file (`variables: { managed: false }`); an apply never reads or writes them.

| Config | Where | Why |
|--------|-------|-----|
| Builder, Dockerfile path, watch paths, health check, restart policy, branch, "Wait for CI", replicas, limits, custom domains, volumes, buckets | `.railway/railway.ts` (repo), applied with `railway config apply` | Reviewable in a PR; no secrets |
| `EZPDS_PUBLIC_URL` | Railway dashboard | Environment-specific (staging ≠ production) |
| `EZPDS_AVAILABLE_USER_DOMAINS` | Railway dashboard | Deployment-specific |
| `EZPDS_SIGNING_KEY_MASTER_KEY` | Railway dashboard (sealed) | Secret — never in git |
| `EZPDS_ADMIN_TOKEN` | Railway dashboard (sealed) | Secret — never in git |
| `EZPDS_AGENT_AUTH_SERVICE_AUTH_ENABLED` | Railway dashboard | Per-environment opt-in; `true` on production since 2026-07-13 (agent onboarding / Custos MCP) |
| `EZPDS_WAITLIST_ENABLED` | Railway dashboard | Per-environment opt-in; enable on production to open the marketing-site TestFlight waitlist |
| `EZPDS_DATA_DIR` | Not needed in Railway | Already set to `/data` by Dockerfile `ENV` |
| `PORT` | Not needed in Railway | Railway injects it automatically; PDS falls through to this |
| Generated `*.up.railway.app` domains | Railway dashboard | Railway assigns them; they are not written to source |

#### One-time cutover from `railway.toml`

The services were opted into config as code, and Railway refuses to plan a service that still is (`already managed by /railway.toml`). Each environment is cut over once, from a checkout of this file, staging first:

```sh
railway config migrate status                  # lists services still on config as code
railway link --environment staging             # `migrate cutover` has no --environment flag
railway config migrate cutover                 # clears each service's Railway Config File setting
railway config plan --environment staging --verbose
railway config apply --environment staging
```

Three things about the order, each learned on the staging cutover:

- **Run `cutover` and `apply` back to back.** Until the apply lands, the environment holds no builder setting, so a deploy in that window does not use the Dockerfile.
- **`apply` starts a deployment of every service** (Railway skips those it judges unchanged). A second plan afterwards reports no changes.
- **A cut-over service still auto-discovers a `railway.toml` at its root directory on the watched branch.** Cutover clears only the explicit Railway Config File setting. For the three services whose root directory is the repo root, that file is the PDS's `/railway.toml`: on staging the notification relay built the PDS image, failed the PDS health check, and stayed down, because Railway stops a volume-backed service's old instance before starting the new one. The toml files must therefore leave the watched branch immediately after the apply — on staging by merging the change that deletes them, on production by promoting a release that contains it.

The expected plan is, per service: the `DOCKERFILE` builder, the Dockerfile path where it is not `Dockerfile`, the health check path and timeout, and the restart retry limit — and nothing else. Stop if it proposes deleting or detaching anything. `railway config migrate undo` restores the config-file settings a cutover cleared.

Production has not been cut over. Expect its notification relay, and possibly the MCP sidecar, to be down from the apply until the release deploy finishes; the PDS is unaffected, since the file it would auto-discover is its own. Have the release tag cut and ready before running `cutover`.

### Setup Steps

1. **Create Railway project** for the PDS.
2. **Add a Dockerfile service:**
   - Connect the Railway service to the GitHub repo and let Railway build and deploy on its own — see **CI/CD pipeline** below. The Dockerfile builder, health check, and restart policy come from `.railway/railway.ts` (see above).
   - Set the following environment variables in the Railway dashboard:
     - `EZPDS_PUBLIC_URL` - Use the Railway domain once assigned (see chicken-and-egg note below).
     - `EZPDS_AVAILABLE_USER_DOMAINS` - Your handle domain list (comma-separated).
     - `EZPDS_SIGNING_KEY_MASTER_KEY` - 64-character hex string; generate with: `openssl rand -hex 32`
     - `EZPDS_ADMIN_TOKEN` - A secure random token.
     - `EZPDS_EMAIL_PROVIDER` + provider settings - **Required for a real deployment.** Leaving the default `log` provider silently disables outbound email — confirmation, password-reset, PLC-operation, and account-delete tokens are only logged, never sent. On Railway non-Pro plans (outbound SMTP blocked) set `mailtrap` with `EZPDS_EMAIL_FROM` + `EZPDS_EMAIL_HTTP_TOKEN` (sealed); see the container contract above for the `smtp` alternative.
     - `EZPDS_BLOB_MIRROR_BUCKET` + `EZPDS_BLOB_MIRROR_ENDPOINT` + `EZPDS_BLOB_MIRROR_ACCESS_KEY_ID` + `EZPDS_BLOB_MIRROR_SECRET_ACCESS_KEY` (sealed) - **Required for a production deployment.** Without them, blob files have no off-volume replication — Litestream covers only the database, so a volume loss destroys user media the mirror could otherwise restore. Use a bucket (or prefix namespace) separate from the Litestream replica. Optional: `EZPDS_BLOB_MIRROR_KEY_PREFIX` (default `blobs/`), `EZPDS_BLOB_MIRROR_SYNC_INTERVAL_SECS` (default 300), `EZPDS_BLOB_MIRROR_REGION` (default `auto`), `EZPDS_BLOB_MIRROR_FORCE_PATH_STYLE` (default `false`). See **Backup & rollback** below.
   - Do **not** set `PORT` or `EZPDS_DATA_DIR` — Railway injects `PORT` automatically, and `EZPDS_DATA_DIR=/data` is already set by the Dockerfile `ENV`.

3. **Add a volume:**
   - Declare a volume in `.railway/railway.ts` and mount it at `/data` (`volumeMounts`), then apply.
   - Railway persists the volume across restarts and redeploys.
   - **Note:** The Dockerfile does not contain a `VOLUME` instruction — Railway does not support that directive and rejects builds that include it. The volume is declared in `.railway/railway.ts`.

4. **Domain + HTTPS:**
   - Railway automatically provisions an HTTPS domain (e.g., `PDS-xyz.up.railway.app`).
   - If you own a custom domain, add a CNAME record to Railway's assigned domain.
   - Update `EZPDS_PUBLIC_URL` to your final domain once the Railway domain is known.

### Chicken-and-Egg: EZPDS_PUBLIC_URL

The PDS validates its public URL against the domain it's accessed through. On first deploy to Railway:
1. Set `EZPDS_PUBLIC_URL` to the Railway-assigned domain (e.g., `https://PDS-xyz.railway.app`).
2. Let the first deployment complete and verify health: `curl https://PDS-xyz.railway.app/xrpc/_health`.
3. If migrating a custom domain, update `EZPDS_PUBLIC_URL` and redeploy.

### CI/CD pipeline (GitHub Actions test gate + native Railway deploys)

CI/CD lives on **GitHub**. Deploys use **Railway's native GitHub integration** — each Railway environment is connected to the repo and watches a branch, so Railway pulls, builds the `Dockerfile`, and deploys on its own. There is **no `railway up` and no Railway token in CI**; GitHub Actions only runs the test gate.

- **Test gate — `.github/workflows/ci.yml`.** Runs the full `just ci-pds` gate — the Linux half of `just ci` (every `checks` lint plus clippy, `wasm-check`, the workspace tests, `cargo audit`, and `cargo deny`), with only the two iOS app crates excluded. The canonical gate list is in the root `AGENTS.md` → "Commands". The same job then runs two node-only conformance suites against the `pds` binary the gate already built: the stdio MCP suite (`tools/mcp`) and the OAuth suite (`tools/oauth-conformance`, type-checked first), which pins the wire contract third-party atproto clients depend on. Triggers are pull requests to `main`, pushes to `main` and `production`, and a weekly schedule that re-runs `cargo audit` against the lockfile while the repo is idle. Both PDS environments (staging and production) use **"Wait for CI"**, so this workflow's green check is the deploy gate. A second `verify-release` job runs only on the `production` branch and fails unless a `vX.Y.Z` tag points at the tip and matches the workspace version (`env!("CARGO_PKG_VERSION")`).

| Environment | Railway watches | Deploys when |
|-------------|-----------------|--------------|
| **staging** (`ezpds-staging.up.railway.app`, serverless sleep) | `main` branch | a PR merges to `main` (after CI passes) |
| **production** (`pds.obsign.org` custom domain, kept warm) | `production` branch | the `production` branch is advanced to a `v*` tag (after CI passes) |

Each environment has its own secrets (distinct master key, admin token, user-domain list) and its own `/data` volume, set in the Railway dashboard. Merging to `main` deploys **staging only** — production never moves on a `main` merge.

**Releasing to production.** Tags are the release anchors (always equal to the reported PDS version), and promoting one is a deliberate, separate step:

1. `just set-version X.Y.Z` in a reviewed PR; merge it → staging deploys.
2. `just release` from `main` cuts and pushes the annotated `vX.Y.Z` tag (does **not** deploy).
3. `just deploy-production vX.Y.Z` advances the `production` branch to that tag and pushes it. Railway sees the new tip, CI re-runs (gate + `verify-release`), and the production service deploys once it is green. Omit the tag to promote the latest; roll back to an older tag with `FORCE=1 just deploy-production vX.Y.Z`.

### Release-time documentation pass

Every release also refreshes the documentation surfaces, and the **order** is the
invariant — the changelog rolls up first, *then* the *derived* docs and
screenshots regenerate under the parity gates, *then* the *hand-authored* prose
gets a review pass, so every artifact is generated from the post-roll, version-bumped
state. That order can be executed two ways:

- **Manually**, folding all three steps into the **same `set-version` PR** (step 1
  of the production flow above); or
- **Via the release-docs Claude Code Routine**, which runs steps 2–3 as a **separate
  follow-on PR after the `set-version` PR has rolled the changelog**. The Routine
  never runs `set-version` itself (it only drafts any missing `changelog.d/`
  fragments); running it after the version bump is what keeps the regenerated
  version stamp and rolled changelog consistent. See
  [operations/release-docs-routine.md](operations/release-docs-routine.md).

Either way, the steps run in this order:

1. **Roll the changelog.** `just set-version X.Y.Z` folds the per-PR
   `changelog.d/` fragments into a dated `## [X.Y.Z]` section of `CHANGELOG.md`
   and clears the directory (this is step 1 of the production flow above). Do this
   first, before regenerating docs, so the changelog is rolled up and the version
   is bumped. This is a human step — the Routine leaves it to you.
2. **Regenerate derived docs + screenshots (gates green).**
   - `just docs-generate` — regenerate the generated reference pages (HTTP/XRPC
     routes, operator config/env, both apps' IPC surface, version stamp).
   - `just docs-screenshots` — regenerate the harness-driven app imagery
     (per-scenario PNGs, happy paths plus error/rare states).
   - Confirm all three parity gates pass and record them: `just docs-check`
     (reference coverage) and `just changelog-check` (fragment discipline), both
     part of `just ci`/`ci-pds` and enforced on the PR; and
     `just docs-screenshots-check` (image visual-diff), which is **not** in
     `just ci` — cross-runner font rendering differs, so run it where the
     baselines were generated. A red `docs-check` means a shipped
     route/config field/command has no doc entry; fix the source or reference,
     never edit generated pages by hand. A red screenshot diff is an intended UI
     change (commit the regenerated PNGs) or an unexpected one (investigate).
3. **Docs/marketing review pass.** Decide which hand-authored guides
   (`sites/docs/`) and marketing pages (`sites/marketing/`) need edits for what
   shipped in the release range, and draft them. This step is automatable as a
   **Claude Code Routine** that regenerates the derived docs + screenshots, reads
   the release diff and the merged Linear issues, drafts changelog/doc/marketing
   prose, and opens a PR that rides `docs-check` + the changelog gate for a human
   to review rather than author from scratch. See
   [operations/release-docs-routine.md](operations/release-docs-routine.md) for
   the Routine's setup and prompt.

### Backup & rollback

> The operator-facing walkthrough of this same material is published at
> [sites/docs — Backups](../sites/docs/src/content/docs/operator/backups.md).
> Unlike the master-key runbook, no parity gate links the two copies — when you
> change the backup/restore story here, update the published page too.

When `LITESTREAM_S3_BUCKET` is set on the production environment — together with `LITESTREAM_S3_ENDPOINT` and `LITESTREAM_ACCESS_KEY_ID` / `LITESTREAM_SECRET_ACCESS_KEY` — the container runs the PDS under Litestream, which streams the SQLite WAL to object storage continuously and restores on boot, so a current restore point always exists before a promote. The replica is defined in `litestream.yml` with `force-path-style: false` (virtual-hosted-style, as Railway/Tigris-style buckets require). Staging/local leave these unset and run the PDS directly.

**Litestream covers only the database.** Blob files (`{data_dir}/blobs/…` on the same volume) are replicated by the PDS's own **blob mirror**: setting `EZPDS_BLOB_MIRROR_BUCKET` — together with `EZPDS_BLOB_MIRROR_ENDPOINT` and `EZPDS_BLOB_MIRROR_ACCESS_KEY_ID` / `EZPDS_BLOB_MIRROR_SECRET_ACCESS_KEY`, the same shape as the Litestream variables — enables a periodic sweep (`EZPDS_BLOB_MIRROR_SYNC_INTERVAL_SECS`, default 300) that uploads every stored blob to an S3-compatible bucket after re-hashing it against its CID, and a restore-on-boot pass that runs **before the server takes traffic**: any blob file the volume is missing is fetched from the bucket, verified against its CID, and written back, so a Litestream database restore (or outright volume replacement) heals the blob directory automatically. A blob recoverable from neither place is logged per-CID and counted in the boot summary rather than silently 404ing later. Use a **separate bucket (or at least a distinct prefix namespace) from the Litestream replica** — the mirror owns everything under its `EZPDS_BLOB_MIRROR_KEY_PREFIX` (default `blobs/`) and deletes keys there whose blob rows have been garbage-collected. Addressing defaults to virtual-hosted style like `litestream.yml` (`EZPDS_BLOB_MIRROR_FORCE_PATH_STYLE=true` for path-style providers, e.g. MinIO), and `EZPDS_BLOB_MIRROR_REGION` defaults to `auto` (set the real region where the provider requires one). Health signals: `blob_mirror_synced_total` / `blob_mirror_last_run_timestamp` on `/metrics` and the `sweeps.blobMirror` entry in `GET /v1/admin/health` — a stale timestamp means passes are not completing.

**The blob mirror replicates; the blob scrub verifies.** A second periodic sweep re-hashes every stored blob against its `blobs` row (hash + size) and walks the blob directory for both orphan directions nothing else scans for — a row whose file is missing (the fault that blocks a migration drain mid-run) and a file no row owns. It needs no configuration to run — it is on by default at `EZPDS_BLOB_SCRUB_INTERVAL_SECS` (default 21600, i.e. every 6 hours; re-hashing every blob is I/O-heavy, so it runs far less often than the reference-reconciling blob GC). When the blob mirror is configured, a bad or missing file is auto-healed from the bucket's verified-good copy; set `EZPDS_BLOB_SCRUB_AUTO_HEAL=false` to flag such files without repairing them (auto-heal has no effect anyway when the mirror is disabled — a bad file is then only ever flagged). Health signals: `blob_scrub_flagged_total` and `blob_scrub_healed_total` on `/metrics` are **cumulative counters** — each completed pass *adds* its findings and they are never decremented, so a healed file bumps `healed` without lowering `flagged`, and a past incident leaves `flagged` permanently non-zero. **Alert on `blob_scrub_flagged_total`'s rate of increase** (new integrity problems appearing between passes), not on any non-zero value. For the *current* picture, read the `sweeps.blobScrub` entry in `GET /v1/admin/health`: its `swept` is the **most recent pass's** flagged count (missing files, hash/size mismatches, orphan files), and its `completedAt` — mirrored by `blob_scrub_last_run_timestamp` — going stale is the signal that passes are not completing. `getBlob`'s serve-time re-hash feeds the same cumulative `blob_scrub_flagged_total` channel, so that one counter covers both the background sweep and on-demand serves.

The database backup protects the *ciphertext*; it does **not** protect the KEK that decrypts it. Back up `EZPDS_SIGNING_KEY_MASTER_KEY` separately, in a different store from the Litestream replica — see [Master-Key (KEK) Backup and Disaster Recovery](#master-key-kek-backup-and-disaster-recovery).

Rollback: because migrations are **forward-only** (no down-path), redeploying a previous `v*` tag is safe only when the schema change was backward-compatible (expand-contract). Otherwise, roll back by restoring the database from the Litestream replica (`litestream restore`) to a pre-promote point. To inspect the replica **non-destructively** — restore a throwaway copy (latest state in the service container, point-in-time in the debug-kit sandbox) and query it with `sqlite3`, no rollback — see the [operator debug kit](operations/debug-kit.md#runbook-1--litestream-restore-and-inspect).

### Observability: metrics and logs

The PDS serves a Prometheus text exposition at `GET /metrics` (on by default; the
federation-health instrument set is documented in `crates/pds/AGENTS.md` → "Metrics"). The
route is deliberately outside the permissive CORS layer and rate-limit accounting — it is a
scrape/diagnostic surface, not a browser API.

**Intended posture on Railway: read it over the project's private network, not the public
domain.** Railway sandboxes join the private network with `railway sandbox create
--private-network`, and `railway ssh` reaches the service container — so an operator (or an
agent harness running in a sandbox) can `curl http://<service>.railway.internal:<port>/metrics`
for a point-in-time federation-health snapshot with zero public exposure. Because the
public Railway domain fronts the same process, `/metrics` **is** also reachable publicly by
default; operators who care should set `EZPDS_METRICS_REQUIRE_ADMIN=true` (admin-token gate,
scrape-compatible via `Authorization: Bearer`) or `EZPDS_METRICS_ENABLED=false`. The
exposition contains no per-user data either way (labels are route templates and small fixed
enums only).

`EZPDS_LOG_FORMAT=json` switches stdout logging to one JSON object per line, so `railway
logs` output can be filtered by field instead of by regex. Default stays human-readable text.

Persistent scraping/dashboards (a collector service inside the project) were out of scope for
v0.1. The post-v0.1 direction is now decided:
[ADR-0028](architecture/decisions/0028-otel-native-backend-observability.md) commits the backend to
an OpenTelemetry-native collector (traces + metrics + logs into one self-hosted OTLP backend on the
private network), not a dedicated error-tracker — standing it up is tracked follow-on work, not yet
deployed. For private-network troubleshooting — inspecting a restored DB copy
over `railway ssh`, and a ready diagnostic sandbox that can run the interop suite against the
private-network service — see the [operator debug kit](operations/debug-kit.md).

## Marketing Site (static)

The static marketing site (`sites/marketing/`, the Obsign + Custos pages) deploys as a
**second Railway service in the same project** as the PDS — grouped together, but built and
routed independently. It is a zero-build HTML/CSS/font bundle served by Caddy; there is no
Rust, no database, and no secrets.

### Build files

The image is committed under `sites/marketing/`; the service's Railway settings are the `obsign-marketing` entry in `.railway/railway.ts`:

| File | Role |
|------|------|
| `Dockerfile` | `FROM caddy:2-alpine`; copies the site into `/srv` and the `Caddyfile` into place. No build stage. |
| `Caddyfile` | Serves `/srv` on `$PORT`, gzip/zstd, clean URLs (`/custos/` → `custos/index.html`), immutable caching for `/assets/fonts/*` and short revalidation for HTML/CSS, plus `nosniff`/`Referrer-Policy`. |

### The critical setting: Root Directory

The repo-root `Dockerfile` builds the `pds` binary; the marketing service must not use it. In
`.railway/railway.ts` (`rootDirectory` on the service's `github()` source):

- **Root Directory** = `sites/marketing`. This scopes Railway's build context to that subtree,
  so `dockerfilePath: "Dockerfile"` resolves to `sites/marketing/Dockerfile`, never the root one.
- **Watch Paths** = `sites/marketing/**`, so PDS-only changes don't rebuild the site. Watch Paths
  are matched against **repo-root-relative** paths, so keep the `sites/marketing/` prefix even
  though Root Directory is already set. (Optionally also add an *ignore* path of `sites/marketing/**`
  to the **PDS** service so a copy tweak doesn't redeploy the PDS.)
- **Wait for CI** — optional. `just ci-pds` doesn't test these files, so waiting adds no real
  safety; harmless if you'd rather keep all services uniformly gated.
- **No volume, no environment variables.** Railway injects `PORT`; Caddy binds it.

### Domain: `obsign.org` (apex)

The marketing site serves at the **apex** (2026-07-24, part of the `pds.obsign.org` hostname
migration). Railway custom domains: the **PDS** service holds `pds.obsign.org` + `*.obsign.org`
(the wildcard must stay on the PDS — it serves the Host-keyed handle well-knowns and the wallet's
canonical `identitywallet.obsign.org` client metadata); the **marketing** service holds
`obsign.org`. An exact hostname on one service takes routing priority over a wildcard on another,
so the apex routes to marketing without touching the wildcard.

The former `about.obsign.org` binding was replaced by the apex. If a stale `about` CNAME still
exists at Cloudflare it will fail TLS against Railway (no matching binding) — delete the record,
or re-add `about.obsign.org` on the marketing service as a redirect if old links matter.

Verify: `curl -I https://obsign.org/` returns Caddy's 200 with the Obsign landing page, and
`https://obsign.org/custos/` loads the Custos page; `curl https://pds.obsign.org/xrpc/_health`
still answers from the PDS.

### Local check

```sh
docker build -t obsign-marketing sites/marketing
docker run --rm -p 8080:8080 obsign-marketing   # then open http://localhost:8080
```

## Documentation site (static)

The documentation site (`sites/docs/`, the Obsign user + Custos operator surfaces
built with Astro Starlight) deploys as **another Railway service in the same
project** as the PDS — grouped together, but built and routed independently,
exactly like the marketing site above. There is no Rust, no database, and no
secrets. Unlike the zero-build marketing site, Starlight compiles to static HTML,
so the build has a Node stage; the runtime image is still just Caddy serving the
generated `dist/`.

### Build files

The image is committed under `sites/docs/`; the service's Railway settings are the `obsign-docs` entry in `.railway/railway.ts`:

| File | Role |
|------|------|
| `Dockerfile` | Two stages: `node:22-alpine` runs `pnpm install --frozen-lockfile && pnpm build`; `caddy:2-alpine` copies the generated `dist/` into `/srv`. |
| `Caddyfile` | Serves `/srv` on `$PORT`, gzip/zstd, clean URLs, immutable caching for fingerprinted `/_astro/*` and `/pagefind/*` assets and short revalidation for HTML, plus `nosniff`/`Referrer-Policy`. |

### The critical setting: Root Directory

The repo-root `Dockerfile` builds the `pds` binary; the docs service must not use
it. In `.railway/railway.ts` (`rootDirectory` on the service's `github()` source):

- **Root Directory** = `sites/docs`. This scopes Railway's build context to that
  subtree, so `dockerfilePath: "Dockerfile"` resolves to `sites/docs/Dockerfile`,
  never the root one — the same mechanism the marketing service relies on.
- **Watch Paths** = `sites/docs/**`, so PDS-only changes don't rebuild the docs.
  Watch Paths are matched against **repo-root-relative** paths, so keep the
  `sites/docs/` prefix even though Root Directory is already set. (Optionally also
  add an *ignore* path of `sites/docs/**` to the **PDS** service so a docs edit
  doesn't redeploy the PDS.)
- **Wait for CI** — optional. `just ci-pds` doesn't compile these files, so waiting
  adds no real safety; harmless if you'd rather keep all services uniformly gated.
- **No volume, no environment variables.** Railway injects `PORT`; Caddy binds it.

### Domain: `docs.obsign.org`

`pds.obsign.org` + `*.obsign.org` are already Railway custom domains on the **PDS**
service (DNS at Cloudflare), and the wildcard means `docs.obsign.org` currently
resolves to the PDS. To route it to the docs service instead:

1. In the **docs** service → Settings → Networking, add the custom domain
   `docs.obsign.org`. An **exact** hostname on one service takes routing priority
   over a **wildcard** (`*.obsign.org`) on another, so this steals just `docs`
   without touching the wildcard, the PDS, or the marketing site's `about`.
2. DNS: the `*.obsign.org` wildcard already covers `docs` at the DNS layer, so no
   new Cloudflare record is strictly required. Adding an explicit `docs` CNAME
   (matching the wildcard's orange/grey-cloud mode) is clearer and avoids surprises
   if the wildcard is ever narrowed.
3. Verify: `curl -I https://docs.obsign.org/` returns Caddy's 200 (not the PDS),
   and `https://docs.obsign.org/operator/` loads the operator surface. If it still
   hits the PDS, the exact domain didn't register on the docs service — re-check
   step 1.

### Local check

```sh
docker build -t obsign-docs sites/docs
docker run --rm -p 8080:8080 obsign-docs   # then open http://localhost:8080
```

## MCP sidecar (`mcp.obsign.org`)

The credential-forwarding MCP sidecar (`tools/mcp-sidecar/`) deploys as **another Railway
service in the same project** as the PDS — the hosted tier of the Custos MCP. It serves the
`tools/mcp` tool surface over Streamable HTTP, authenticates each caller via OAuth against
Custos, and **forwards** the caller's token per request while holding nothing durable
([ADR-0024](architecture/decisions/0024-hosted-agent-credential-forwarding.md)). It reaches the
PDS over **private networking** (`*.railway.internal`), so forwarded traffic never leaves the
project's private network. There is no database, no volume, and **no secret** — the whole point
of the forwarding posture.

### Build files

The service's Railway settings are the `obsign-mcp` entry in `.railway/railway.ts` (Dockerfile
builder, `healthcheck: "/"` — the sidecar answers 200 there, touching no credential).

| File | Role |
|------|------|
| `tools/mcp-sidecar/Dockerfile` | Two stages on `node:22-alpine`: install prod deps for `tools/mcp` **and** `tools/mcp-sidecar`, then run `src/server.ts` (Node strips TypeScript natively — no compile step). Runs as the non-root `node` user. |

### The critical difference from the static sites: build context

The marketing and docs services are **self-contained**, so they set **Root Directory** to their
subtree and Railway resolves the `Dockerfile` there. The sidecar is
**not** self-contained: it single-sources the tool surface from `tools/mcp` (a relative import —
Node will not type-strip a `.ts` resolved under `node_modules`), so its build context must
include **both** packages. It therefore builds from the **repo root**, which needs a different
wiring than the Root-Directory trick:

- **Root Directory** = repo root (no `rootDirectory` on the source). The service's
  `dockerfilePath` is repo-root-relative (`tools/mcp-sidecar/Dockerfile`) and the Dockerfile
  `COPY`s `tools/mcp` alongside `tools/mcp-sidecar`. The repo-root `.dockerignore` already
  excludes `node_modules`/`target`/`.git`, so the context stays small.
- **Watch Paths** should be `tools/mcp-sidecar/**` **and** `tools/mcp/**` — the sidecar must rebuild
  when either the sidecar or the shared tool surface changes. Both environments currently watch
  only `tools/mcp-sidecar/**`, and `.railway/railway.ts` records them as found. (Optionally add an *ignore* path of
  `tools/**` to the **PDS** service so a sidecar edit doesn't redeploy the PDS.)
- **Wait for CI** — optional, same reasoning as the static sites: `just ci-pds` does not run the
  sidecar's Node suite, so waiting adds no real safety; harmless if you'd rather gate uniformly.
- **Environment:** `MCP_SIDECAR_PDS_ORIGIN` = the PDS's private address
  (`http://<pds-service>.railway.internal:<port>`) and `MCP_SIDECAR_PUBLIC_ORIGIN` =
  `https://mcp.obsign.org`. The OAuth resource identifier the sidecar advertises is that
  origin plus `/mcp`. For MCP connectors such as Claude to sign in, set
  `EZPDS_OAUTH_CONNECTOR_RESOURCES=https://mcp.obsign.org/mcp` on the **PDS** service; the
  two values must match, and leaving it unset keeps connector sign-in off (ADR-0042).
  `MCP_SIDECAR_PDS_ORIGIN` is **required** — the sidecar parse-fails loudly rather
  than defaulting to a public URL. Both origins must carry an explicit
  `http://`/`https://` scheme: a bare `pds.railway.internal:8080` technically
  *parses* as a URL (the host becomes the scheme), so the sidecar refuses it at
  startup rather than failing illegibly on the first forwarded call.
  The **public authorization server** advertised to clients is not configured here —
  the sidecar reads the PDS's own RFC 8414 `issuer` over the private origin. A
  separate `MCP_SIDECAR_AUTH_SERVER_ORIGIN` used to hold a copy of it and went
  stale at the `pds.obsign.org` migration, dead-ending OAuth discovery (MM-536);
  **delete that variable** from the service if it is still set — it is now ignored.
  **No volume, no secret.** Railway injects `PORT`.

### Domain: `mcp.obsign.org`

Same as the other services: `*.obsign.org` is a Railway custom domain on the **PDS**, so
`mcp.obsign.org` currently resolves there via the wildcard. Add the **exact** domain
`mcp.obsign.org` on the **sidecar** service (Settings → Networking); an exact hostname takes
routing priority over the wildcard, stealing just `mcp` without touching the wildcard, the PDS,
or the other services. The wildcard already covers `mcp` at the DNS layer; an explicit `mcp`
CNAME (matching the wildcard's cloud mode) is clearer if the wildcard is ever narrowed.

### Local check

```sh
docker build -t custos-mcp-sidecar -f tools/mcp-sidecar/Dockerfile .   # repo-root context
docker run --rm -p 8080:8080 -e MCP_SIDECAR_PDS_ORIGIN=http://host.docker.internal:8080 \
  custos-mcp-sidecar
curl -s localhost:8080/.well-known/oauth-protected-resource   # names Custos as the AS
```

## Notification relay

The notification relay (`crates/notify-relay/`) deploys as a **separate Railway service in
the same project**: the blind courier that carries HPKE-sealed push payloads from
self-hosted Custos instances to APNs. Pushing to an app requires a token-auth key belonging
to the Apple team that owns its bundle id, so a self-hosted instance structurally cannot
push to the official apps for itself. It shares nothing with the PDS at runtime — its own
binary, its own SQLite database, its own iroh identity — and it never sees notification
plaintext or any key material belonging to an instance or a device.

Operator-facing runbook, including the enrollment ceremony and running a relay of your own:
[`docs/operations/self-relay-runbook.md`](operations/self-relay-runbook.md).

### Build files

The service's Railway settings are the `custos-notify-relay` entry in `.railway/railway.ts`
(Dockerfile builder + restart policy, and **no health check** — see below).

| File | Role |
|------|------|
| `crates/notify-relay/Dockerfile` | Same builder pattern as the repo-root image, pointed at `cargo build --release --locked -p notify-relay` (the root image is single-binary, `-p pds`). Non-root runtime user, state at `/data`. **No Litestream.** |
| `crates/notify-relay/docker-entrypoint.sh` | Materializes the two secrets from env vars into the files the relay reads, then drops privileges via `gosu`. Passes subcommands through, so `mint-code` runs through the same image. |

### What is different from every other service: there is no HTTP surface

The relay serves no TCP port at all. It speaks QUIC over iroh and is dialed by **node id**,
staying reachable through iroh's relay servers without inbound ingress. Three consequences
for the Railway wiring:

- **No public networking, no custom domain, no health check path.** There is nothing to
  route to and nothing to probe. Liveness is the process plus the restart policy; the
  readiness signal is the startup log line `notification relay listening`, which also prints
  the node id instances dial.
- **Root Directory** left at the repo root, with a repo-root-relative `dockerfilePath`
  (`crates/notify-relay/Dockerfile`) — the same wiring the MCP sidecar needs, and for the same
  reason: the build context must be the repo root (cargo resolves every workspace member and
  the swift-rs `[patch.crates-io]` path even for a single `-p`), so the Root-Directory trick
  the static sites use is unavailable.
- **Watch Paths** = `crates/notify-relay/**` plus the crates it builds against
  (`crates/common/**`, `Cargo.toml`, `Cargo.lock`) — the workspace context means an unrelated
  crate edit does not need to redeploy the relay.

### Volume and secrets

A volume at `/data` holds the SQLite database and the node secret key. The database is
**disposable**: every row is rebuilt when instances re-enroll and devices re-register,
which is why there is no Litestream sidecar here. Losing it is not free, though — enrollment
codes go with it, so each instance needs a freshly minted code before it can re-enroll
(unless the relay runs `open_enrollment`).

The **node secret key is not disposable**: it is the relay's address, pinned by every
enrolled instance as `[notifications] relay = "<node id>"`. Losing it fails quietly — the
relay comes up healthy on a fresh identity and simply never hears from anyone again. Set
`EZPDS_NOTIFY_NODE_SECRET` so the platform's secret store, not the volume, is the source of
truth; the entrypoint writes it 0600 and refuses to start if it disagrees with a key already
on the volume rather than guessing which one you meant.

| Variable | Value |
|---|---|
| `EZPDS_NOTIFY_NODE_SECRET` | 64 hex characters. The relay's identity — back it up separately, like the PDS's KEK. |
| `EZPDS_NOTIFY_APNS_KEY_P8` | The APNs `.p8` PEM text, verbatim. Written to `/run`, never to the volume. |
| `EZPDS_NOTIFY_APNS_KEY_ID` / `_TEAM_ID` | The key's `kid` and the Apple team id. Credentials are all-or-nothing: an incomplete or malformed set is a hard startup failure, not a warning. |
| `EZPDS_NOTIFY_APNS_TOPICS` | Comma-separated bundle ids this relay will push to. Empty means any topic. |
| `EZPDS_NOTIFY_APNS_SANDBOX` | `true` for Apple's sandbox host (development builds). |
| `EZPDS_NOTIFY_OPEN_ENROLLMENT` | Leave `false` on the official relay — enrollment is by operator-minted code. |
| `EZPDS_NOTIFY_IPV6` | **Set `false` on Railway.** Same reason as `EZPDS_IROH_IPV6` on the PDS: Railway containers carry internal v6 addresses they cannot route, so iroh's v6 relay probes fail `NetworkUnreachable` forever — a WARN every ~80s burying real errors — while v4 carries all traffic regardless. The relay defaults to `true`, which is right on a dual-stack host and wrong here. |

`EZPDS_NOTIFY_DATABASE_URL` and `EZPDS_NOTIFY_SECRET_KEY_PATH` are already set in the image;
override them only if the volume mounts somewhere other than `/data`.

### Enrollment codes

Codes are minted at the relay's own shell — there is deliberately no remote admin surface,
so no privileged network API exists to misconfigure:

```sh
railway ssh --service notify-relay
notify-relay mint-code --ttl 24h
```

The ceremony (who gets a code, and what the instance operator does with it) is documented in
the self-relay runbook. Distribution policy for the official relay is manual in v1.

### Local check

```sh
docker build -t notify-relay -f crates/notify-relay/Dockerfile .   # repo-root context
docker run --rm -v notify-relay-data:/data notify-relay            # prints the node id
docker run --rm -v notify-relay-data:/data notify-relay mint-code --ttl 1h
```

## Colmena / NixOS oci-containers Deployment

For self-hosted NixOS with colmena, use `nixosModules.default` from the flake:

```nix
# colmena target config
services.ezpds.enable = true;
services.ezpds.image = "ghcr.io/your-org/PDS@sha256:...";  # Digest-pinned image
services.ezpds.publicUrl = "https://PDS.example.com";
services.ezpds.availableUserDomains = ["example.com" "example.bsky.social"];
# services.ezpds.reservedHandles = ["identitywallet" "about"];  # optional; null keeps server defaults
services.ezpds.environmentFile = "/etc/ezpds-secrets.env";   # agenix/sops-managed secrets
services.ezpds.dataDir = "/var/lib/ezpds";

# Ensure a container backend is enabled:
virtualisation.oci-containers.backend = "podman";
```

The `environmentFile` contains secrets not stored in Nix (via agenix or sops-nix):
```bash
EZPDS_SIGNING_KEY_MASTER_KEY=<64-hex-chars>
EZPDS_ADMIN_TOKEN=<secure-token>
```

The module creates a systemd unit `podman-ezpds.service` that starts the container, binds the data directory, and injects the secrets.

## Image Distribution

For the **Railway** path no registry is required — Railway pulls the connected GitHub repo and builds the `Dockerfile` itself. A published image is only needed for the **secondary** colmena/NixOS path, via **GHCR** (GitHub Container Registry):

```bash
# Build locally (development):
docker build -t ghcr.io/your-org/PDS:latest .

# Push to GHCR:
docker push ghcr.io/your-org/PDS:latest

# For reproducibility in production, capture the digest from the push output or inspect:
docker buildx imagetools inspect ghcr.io/your-org/PDS:latest | grep Digest
# Then update references to use the returned digest:
ghcr.io/your-org/PDS@sha256:abc123...
```

The primary CI/CD path (GitHub Actions gate → native Railway deploys, above) needs none of this. For the colmena/NixOS path, publish to GHCR and pin the image by digest in the NixOS module.

## Master-Key (KEK) Backup and Disaster Recovery

`EZPDS_SIGNING_KEY_MASTER_KEY` is the key-encryption key (KEK) that wraps every at-rest secret in the SQLite DB, including each account's repo signing key (`verificationMethods.atproto` / `rotationKeys[1]`, which signs every commit). Losing or leaking the KEK is a disaster distinct from losing the database, and the two are recovered differently.

### Golden rule: back up the KEK separately from the DB

**Store the KEK in a secrets manager (or offline vault) that is separate from where the database backup lives.** Backing the KEK up *next to* the Litestream snapshot hands an attacker who reaches that one location both halves — the ciphertext and the key that decrypts it — which defeats the at-rest encryption entirely. Give the KEK the same backup rigor as the database, kept apart from it.

This single practice is what turns a *lost* KEK from a catastrophe into a non-event: if the key is recoverable from its own backup, restore the env var and boot normally.

### Why a lost or leaked KEK is serious

Three of the KEK-wrapped secrets — the OAuth signing key, the JWT secret, and the Iroh node key — are **self-healing**: delete the single row and the loader (`crates/custos-core/src/auth/signing_key.rs`, `load_or_create_*`) re-mints a fresh one under the current KEK on next boot. The cost is bounded (sessions re-auth; the Iroh node id changes and devices re-resolve it via `GET /v1/devices/:id/pds`).

The per-account **repo signing keys are the hard part.** Each is published in the account's DID document, so a fresh value can only be installed by a PLC operation signed by a *current* rotation key — and the PDS's own key is exactly the one being replaced. Recovery is therefore **wallet-driven and per-account**: the user's wallet holds the higher-priority `rotationKeys[0]` and signs a PLC op repointing `verificationMethods.atproto` (and `rotationKeys[1]`) to a fresh PDS-generated key, through the `/v1/repo-keys/rotation` + `/complete` surface ([ADR-0025](architecture/decisions/0025-wallet-driven-repo-key-rotation.md), [identity-and-key-custody](architecture/identity-and-key-custody.md)). A lost or compromised KEK means every affected account must go through this rotation — prioritize active accounts — which is precisely why the golden rule matters.

The PDS-held Shamir recovery share in `accounts.recovery_share` is also KEK-wrapped. A lost KEK makes Share 2 unavailable; it cannot be re-minted without invalidating the user's other shares. Recovery then requires the user's Share 1 and Share 3. A database-only leak, however, exposes no share plaintext.

### Recovery pointers

- **Rotating a still-known KEK** (planned rotation, or re-wrapping the surviving blobs under a new key after a leak): use the offline `pds rewrap-master-key` subcommand — see [Rotating the Master Key](#rotating-the-master-key). Re-wrapping preserves the same key *material*; after a leak it is necessary hygiene but does **not** by itself replace keys the attacker already knows in the clear.
- **Replacing repo signing-key material** (after loss or compromise): wallet-driven per-account rotation via `/v1/repo-keys/rotation` ([ADR-0025](architecture/decisions/0025-wallet-driven-repo-key-rotation.md)).
- **A leaked KEK almost certainly means the rest of the env store leaked too.** Rotate `EZPDS_ADMIN_TOKEN` (the break-glass bearer credential — most urgent) and the mail-provider tokens (`EZPDS_EMAIL_*`) as well, not just the KEK, and audit the exposure path.
- **Full operator step ordering for both the loss and the compromise scenario** — which rows to drop, and the order to rotate secrets in — lives in the [Master-Key (KEK) Disaster Runbook](operations/master-key-disaster-runbook.md). This section is the prevention-and-pointers summary; the runbook is the incident checklist. An operator-facing rewrite of the same runbook, for operators who haven't cloned the repo, is published at [docs.obsign.org/operator/master-key-runbook](https://docs.obsign.org/operator/master-key-runbook/).

## Rotating the Master Key

`EZPDS_SIGNING_KEY_MASTER_KEY` can be rotated with the offline `pds rewrap-master-key`
subcommand, which decrypts every KEK-wrapped secret in the SQLite DB with the old key and
re-encrypts it under the new one in a single atomic transaction (no key material changes —
no PLC op, no firehose event; minutes-scale on a small DB). The server must be stopped
(the DB pool is single-connection). Old/new keys are read from environment variables only,
never CLI arguments:

```bash
# 1. Stop the service (or run against a Litestream restore).
# 2. Re-wrap (same EZPDS_DATABASE_URL / config the server uses):
EZPDS_REWRAP_OLD_MASTER_KEY=<current-64-hex> \
EZPDS_REWRAP_NEW_MASTER_KEY=$(openssl rand -hex 32) \
pds rewrap-master-key
# 3. Set EZPDS_SIGNING_KEY_MASTER_KEY to the new key.
# 4. Start the service.
```

A wrong old key (or a re-run after a completed rotation — diagnosed distinctly) aborts
with no writes, so the DB is always uniformly under exactly one key. Each completed
rotation bumps a `kek_generation` counter in `server_metadata`.

## Security Posture

The PDS image is hardened with:
- **Non-root workload** - The PDS process runs as uid 10001 (the `relay` user created in the Dockerfile). The entrypoint itself starts as root — it must, to `chown` the root-owned `/data` volume mount — then execs the server via `gosu relay` (see `docker-entrypoint.sh`), so the long-running workload is unprivileged even though PID 1 briefly is not.
- **NoNewPrivileges** - Set by the ezpds NixOS module on the generated `podman-ezpds.service` unit; prevents privilege escalation. Compatible with the root-entrypoint-then-`gosu`-drop above: it blocks escalation via setuid execve, not root voluntarily dropping to a lower uid.
- **No secrets in image** - All runtime secrets injected via `environmentFile` or env vars, not baked into the image.
- **Read-only root (where possible)** - SQLite writes to `/data` only; rest of the image can be read-only (optional; set `read_only = true` in container config if desired).

## Reproducibility Tradeoff

The PDS switched from Nix-built reproducibility (`flake.nix` → `packages.<system>.PDS`) to a **Dockerfile-based container**. This is an **intentional tradeoff** accepted for a solo/experimental PDS:

### What We Lose
- **Full Nix/flake reproducibility** - The Docker image is pinned by a Dockerfile digest build (not a Nix hash).
- **Nix-level caching and build inputs** - Docker builds use standard layer caching, not Nix's fine-grained dependency tracking.

### What We Gain
- **Industry-standard deployment** - Dockerfile + container runtime is universal (no Nix knowledge needed to deploy).
- **CI/CD simplicity** - GitHub Actions can build and push without Nix; Railway builds Dockerfiles natively.
- **Faster iteration** - Smaller build context (no full Nix evaluation).

### How We Mitigate Reproducibility
1. **Digest-pinned base images** - `Dockerfile` specifies base images by digest (e.g., `FROM rust:1.84.1@sha256:...`), not floating tags.
2. **Locked Cargo dependencies** - `Cargo.lock` (committed) is used with `cargo build --locked`, ensuring Rust dependency reproducibility.
3. **Asset pinning in CI** - Published images are tagged with commit SHA and digest, enabling rollback and traceability.

### Acceptable Trade-off
For a solo/experimental PDS (Wave 1–2), this is the right balance. When Wave 3 (multi-user/production) arrives, consider:
- Running colmena+NixOS everywhere (abandon Dockerfile).
- Using Nix to build the Dockerfile base image, or
- Staying with Dockerfile + Cargo.lock and accepting the modest reproducibility gap (many teams do this).

This decision is orthogonal to the PDS's architecture and data model; it can be revisited without breaking changes.
