# ezpds

Last verified: 2026-12-20

## Tech Stack
- Language: Rust (pinned to an exact stable version in rust-toolchain.toml, currently 1.96.0)
- Build: Cargo workspace (resolver v2)
- Database: SQLite via sqlx 0.8 (runtime-tokio + sqlite features)
- Dev Environment: Nix flake + devenv (direnv integration via .envrc)
- Task Runner: just

## Commands

Each `just` gate's script carries its rationale in its header; read it before changing what a gate guards.

**Daily loop**
- `just check-changed [base]` - The pre-push gate: `just checks`, then clippy, nextest, and doctests for only the packages changed since `base` (default `origin/main`) plus their dependents (scripts/changed-packages.sh). `just test-changed [base]` runs the tests alone
- `just test` - `cargo nextest run --workspace` (profiles in `.config/nextest.toml`) plus `cargo test --doc`. `cargo test -p <crate> <filter>` still runs a single test
- `cargo build` / `cargo clippy --workspace -- -D warnings` / `cargo fmt --all --check`
- `just ci` - The full local gate, everything CI runs. `just ci-pds` is the Linux variant without the two iOS apps; `just checks` is its repo-wide half (~40s)

**Environment**
- `nix develop --impure --accept-flake-config` - Enter the dev shell. Both flags are required: `--impure` for devenv's CWD detection, `--accept-flake-config` for the Cachix cache (a cold build takes 20+ minutes without it)
- `just nix-check` - Validate the flake and NixOS module
- `docker build -t pds .` / `just docker-build` - Build the PDS OCI image

**Drift gates** (all part of `just checks`; script in `scripts/`)
- `just bruno-check` - Every route has a `.bru` request and vice versa (bruno-parity.sh)
- `just lexgen` / `just lexgen-check` - Regenerate or drift-check the TypeScript types `tools/` imports from the vendored lexicons. Run `just lexgen` after any lexicon bump
- `just docs-check` / `just capability-docs-check` - Generated docs reference and the operator capability docs match `crates/pds/src/capabilities.rs`
- `just changelog-check` - A PR that changes a shipped surface adds a `changelog.d/` fragment
- `just font-check` - The five vendored font copies stay byte-identical (font-parity.sh)
- `just cap-check` - Tauri IPC capability allowlists stay minimal ([tauri-ipc-boundary.md](docs/security/tauri-ipc-boundary.md))
- `just px-check` - Mobile app CSS takes every size from a token (px-token-check.sh; `px-ok:` escapes one line)
- `just ticket-ref-check` - No Linear ticket or AC references in Rust source or AGENTS.md
- `just raw-did-check` - No new raw-string DID parameters in `pds` auth/routes; DIDs cross as `common::Did`. A per-file ratchet against `scripts/raw-did-baseline.txt`: lower a count in the change that drops it (`--print-counts`)
- `just adr-ref-check` - No `ADR-NNNN` citation points at a superseded or missing ADR
- `just plan-status-check` - A plan that says it shipped moves to `docs/archive/` with its triad
- `just workspace-dep-check` - Member manifests use `{ workspace = true }` or `path =`, never their own version
- `just runbook-parity-check` - The master-key runbook's two copies agree on the golden rule and step order
- `just gc-guard-check` - `just gc` never targets the main worktree from a secondary one
- `just bundle-identity-check` - An iOS bundle-id rename can't ship without its Keychain/iCloud migration ([ADR-0030](docs/architecture/decisions/0030-stable-keychain-group-and-frozen-icloud-container.md))
- `just ios-paths-check` / `just ios-template-check` / `just swift-rs-check` - The iOS lanes' `paths:` filters, XcodeGen template, and swift-rs fork stay in sync with the apps (Linux-runnable)
- `just wasm-check` - `obsign-core` builds for `wasm32-unknown-unknown`, proving it platform-free (ADR-0039)
- `just core-platform-check` - `obsign-core` names no Apple crate, `tauri`, or `cfg(target_os)`, including iOS-gated code `wasm-check` compiles out (ADR-0039)
- `just deny` / `just audit` - License + supply-chain policy (`deny.toml`) and RustSec advisories (`.cargo/audit.toml`)

**Node suites and tools** (need node/pnpm; each has a `*-setup` recipe and a README)
- `just mcp-test` / `just mcp-sidecar-test` / `just oauth-conformance-test` - MCP and OAuth conformance suites against a hermetic local PDS. The MCP stdio and OAuth suites also run in CI's PDS lane
- `just mcp-package` / `just mcp-package-test` - Build and pack the npm package `@ezpds/custos-mcp` (one bundled file, `tools/mcp/scripts/build.mjs`); `-test` runs the conformance suite against the installed tarball
- `just harness-pds` - Hermetic local PDS for the mobile apps' browser-harness proxy mode (needs `cargo build -p pds`)
- `just docs-screenshots` / `-check` - Regenerate the docs sites' app screenshots from the browser harnesses (`tools/screenshots/`). The `-check` is not in `just ci`: font rendering differs across runners
- `just interop <args>` - Interop CLI against a live deployment (`tools/interop/`)
- `just reference-pds [up|smoke|build] [N]` - The Atproto Spaces reference PDS at its frozen pin, for interop runs (`tools/interop/README.md`)

## CI/CD

GitHub Actions, in two lanes: a Linux **PDS** lane (`ci.yml` runs `just ci-pds` plus the MCP and OAuth conformance suites) and macOS **iOS** lanes (`ios-pr-check.yml` on PRs; TestFlight on `main`). Railway deploys from its own GitHub integration, never from CI: `main` deploys staging, and the `production` branch deploys production once advanced to a `vX.Y.Z` tag. Release flow: `just set-version X.Y.Z` (PR) → merge → `just release` → `just deploy-production vX.Y.Z`. Full detail, including the path-filtered lanes and Railway settings: [docs/ci.md](docs/ci.md), [docs/deploy.md](docs/deploy.md), [docs/ios-cicd.md](docs/ios-cicd.md).

## Dev Environment
- Managed entirely by Nix flake + devenv; do not install tools globally
- direnv auto-activates via `.envrc` (`use flake . --impure --accept-flake-config`)
- **Always run `nix develop` from the workspace root**, not from a subdirectory — `CARGO_HOME` and `RUSTUP_HOME` resolve relative to devenv root
- Rust toolchain managed by **rustup** (not Nix's `rust-default`); pinned in `rust-toolchain.toml` to an **exact version** (currently 1.96.0 — not the moving `stable` channel, so local and CI never diverge on rustfmt/clippy; bump deliberately), with rustfmt + clippy + rust-analyzer + iOS targets. On first shell entry, `enterShell` runs `rustup toolchain install` automatically.
- Shell provides: just, cargo-audit, sqlite (runtime binary + dev headers/library for sqlx's libsqlite3-sys), pkg-config, cargo-tauri, node (22.x), pnpm, rustup, shellcheck, jq, cmake (needed by aws-lc-sys)
- `LIBSQLITE3_SYS_USE_PKG_CONFIG=1` is set automatically by devenv (links sqlx against Nix-provided SQLite instead of bundled)
- `DEVELOPER_DIR` and the Apple iOS toolchain are resolved dynamically by `apps/identity-wallet/scripts/ios-env.sh` (sourced by both `enterShell` and the Xcode Run Script, so CLI and Xcode builds agree; iOS-host `CC`/`AR`/linker overrides are gated on `EZPDS_IOS_BUILD=1`, so a plain `cargo build --workspace` / `cargo run -p pds` is unaffected). Full toolchain gotchas: [`apps/identity-wallet/AGENTS.md`](apps/identity-wallet/AGENTS.md).
- **Claude Code cloud sessions** have no Nix shell: the SessionStart hook `scripts/cloud-session-setup.sh` installs the pinned `just` and `cargo-nextest` (`scripts/install-tool.sh`, shared with CI) and the pinned toolchain with only the Linux + wasm targets `just ci-pds` needs, and sets `RUSTUP_TOOLCHAIN` so rustup skips the file's iOS/macOS targets. Only the PDS lane runs there; the iOS apps need macOS
- Binary cache: devenv.cachix.org (activated by `--accept-flake-config`); speeds up cold shell builds significantly
- nixpkgs pin: `cachix/devenv-nixpkgs/rolling` (devenv's own nixpkgs fork — package versions may differ from upstream nixpkgs.search.dev)

## Project Structure

Every crate and app below has its own AGENTS.md; read it before editing there.

- `apps/identity-wallet/` - Obsign, the identity wallet (Tauri v2, iOS)
- `apps/admin-companion/` - The operator console, "Brass Console" (Tauri v2, iOS)
- `crates/pds/` - The Custos server binary (axum); composes the feature crates below
- `crates/custos-core/` - Runtime every Custos feature shares: `CoreState`, token/DPoP verification, identity resolution, lexicons, rate limits, sweeps, middleware. Never depends on `pds` or a feature crate
- `crates/custos-db/` - SQLite pool, the one migration log, and shared query modules. No HTTP stack
- `crates/custos-agents/` - auth.md agents: registration, claim ceremony, sovereign child agents, `/v1/agents`
- `crates/custos-oauth/` - OAuth authorization server (PAR, consent, token, discovery); pinned by `tools/oauth-conformance/`
- `crates/custos-spaces/` - Atproto Spaces surface and its auth seam
- `crates/custos-blobs/` / `crates/custos-firehose/` - Blob routes and sweeps; `subscribeRepos` and relay status
- `crates/notify-relay/` - Blind push relay, its own binary and Railway service ([self-relay runbook](docs/operations/self-relay-runbook.md))
- `crates/repo-engine/` - ATProto repo engine over atrium-repo: MST, commits, CAR, validators, STAR archives
- `crates/crypto/` / `crates/common/` - Key generation, did:key/did:plc, encryption; shared types
- `crates/ceremony-journal/` - Typed-step persisted cursor for resumable ceremonies. Dependency-free
- `crates/obsign-core/` / `crates/obsign-platform-ios/` - The wallet's platform-free core (ADR-0039) and its iOS trait implementations
- `crates/custos-client/` - Tauri-free Bearer-session/XRPC client the wallet uses
- `crates/ios-device-key/` - The console's per-device P-256 key
- `ios/` - Shared Swift: the wallet's Notification Service Extension
- `nix/` - NixOS module for the OCI container
- `sites/marketing/` / `sites/docs/` - Static marketing site and the Starlight docs site
- `tools/mcp/` / `tools/mcp-sidecar/` - Custos MCP: stdio server (self-hosted) and Streamable-HTTP sidecar (hosted, ADR-0023/0024)
- `tools/agent-kit/` - Agent-agnostic skill + MCP config for using Custos, wrapped as a Claude Code plugin; the root `.claude-plugin/marketplace.json` lists it (`claude plugin validate`)
- `tools/oauth-conformance/` / `tools/interop/` / `tools/lexgen/` / `tools/screenshots/` - OAuth wire-contract suite, live interop CLI, lexicon type generator, docs screenshots
- `vendor/atrium-repo-patch/` - atrium-repo with the MST split fix ([ADR-0034](docs/architecture/decisions/0034-vendored-atrium-repo-mst-patch.md))
- `docs/` - Specs, plans, `architecture/` (ADRs in `decisions/`), `security/` (threat model, IPC boundary), `operations/` (runbooks, scheduled agents). Shipped plans live in `docs/archive/`

## Mobile

- `apps/identity-wallet/` — Tauri v2 iOS app (SvelteKit 2 + Svelte 5 frontend, Rust backend)
- **Browser test harness** — both mobile apps run in a plain desktop browser with no simulator: the Tauri `invoke()` seam is intercepted by `mockIPC` and backed by a stateful in-memory fake (scriptable via a `window.__harness` console API) or a proxy mode against a hermetic local PDS (`just harness-pds`). This is how an agent drives every screen and reproduces error states. Start with `pnpm --dir apps/identity-wallet dev:harness` / `pnpm --dir apps/admin-companion dev:harness` (or the `.claude/launch.json` `*-harness` configs). Full runbook in each app's AGENTS.md "Browser test harness" section; design + ACs in [docs/archive/design-plans/2026-07-12-browser-harness.md](docs/archive/design-plans/2026-07-12-browser-harness.md).
- Developer setup and iOS workstation guide: see [`apps/identity-wallet/AGENTS.md`](apps/identity-wallet/AGENTS.md)
- iOS build commands: `just ios-dev` / `just ios-build` (run from repo root; macOS + Xcode required). Toolchain resolved by `apps/identity-wallet/scripts/ios-env.sh`. The Xcode-project workarounds live in the committed XcodeGen template `scripts/ios/project.yml` (rendered by every `cargo tauri ios init` via `bundle > iOS > template`); run `just ios-postinit` after each init (swift-rs fork check + app icon + full verification).
- The per-app `scripts/ios-{env,postinit,check}.sh` files are thin wrappers over ONE shared implementation in `scripts/ios/` (repo root) — each wrapper pins its app dir and recipe prefix (per-app framework lists live in each app's `tauri.conf.json` `bundle > iOS > frameworks`). Edit the shared scripts, never a wrapper copy.

## Design Context

Two UI surfaces, two briefs, deliberately different registers. Read the app's brief before any frontend work, and point `/impeccable` at that app's path. Never cross-apply one app's visual system to the other.

- **identity-wallet (Obsign)** → root [PRODUCT.md](PRODUCT.md) + [DESIGN.md](DESIGN.md). A humane security instrument in the Proton / 1Password lane. Its token layer and UI primitives are mapped in [apps/identity-wallet/AGENTS.md](apps/identity-wallet/AGENTS.md#design-system)
- **admin-companion** → [apps/admin-companion/PRODUCT.md](apps/admin-companion/PRODUCT.md) + [DESIGN.md](apps/admin-companion/DESIGN.md). A terminal-native operator console: cool slate, sealing-wax gold, monospace-forward

Shared by both: WCAG 2.2 AAA, status never by color alone, and **never hardcode hex or px** (`just px-check`).

## Flake Outputs
- `nixosModules.default` - NixOS module for PDS OCI container deployment (see `nix/AGENTS.md`)
- `devShells.<system>.default` - Development shell via devenv

## Bruno API Collection
- `bruno/` - Bruno HTTP client collection for all PDS endpoints
- Open in Bruno desktop app; select the `local` environment and set `adminToken` to your PDS admin token
- **Mandatory:** When adding, removing, or changing any route (path, method, request body, response shape, auth), update the corresponding `.bru` file in `bruno/`. New routes get a new `.bru` file with the next `seq` number.
- **CI-enforced (path coverage):** `just bruno-check` (`scripts/bruno-parity.sh`, part of `just ci`/`ci-pds`) fails the gate if a registered route has no matching `.bru` request or a `.bru` targets a removed route. It checks paths only — method/body/auth changes still rely on the rule above.

## Project Status / Planning
- **Milestone state:** **v0.1 — Mobile-Only PDS is COMPLETE (2026-07-13)** — validated live (official-app OAuth/posts/video, bsky.social migration round trip); see the closure banners in `docs/unified-milestone-map.md` and `docs/archive/2026-07-08-daily-driver-readiness-audit.md`. Current work targets post-v0.1 phases (v0.2+ in the milestone map).
- **Live status:** Linear is the source of truth. To see where the project stands, call `linear_wave_status` (team `MM`, `label_prefix: "Wave"`) — one call returns every wave with Done/In Progress/Backlog tallies and percent complete. Prefer this over manually scanning the backlog.
- For exhaustive label/wave scans use `linear_list_issues` with the `label` filter and `limit=50+`. `linear_search_issues` is relevance-ranked full-text search (good for keyword lookups, NOT for "list every issue in Wave N").
- **Static plan:** [`docs/v01-issue-plan.md`](docs/v01-issue-plan.md) is the original wave breakdown (does not track live Done/Backlog state — use Linear for that). [`docs/unified-milestone-map.md`](docs/unified-milestone-map.md) is the phase model (v0.1–v2.0+).
- Wave labels: Wave 2 (Auth), Wave 3 (Key Sovereignty), Wave 4 (Repo + Blobs), Wave 5 (Federation), Wave 7 (Hardening), Wave 8 (auth.md), Wave 9 (Obsign Anywhere), Wave 10 (Spaces), Wave 11 (v2 In Place), Wave 12 (Groups). Tag new issues with their wave on creation.
- **When creating a Linear issue, always set the project to `ezpds`** (team `MM` alone is not enough — the project field is frequently missed, and wave labels don't attach the issue to the project).
- **Capture before close.** Surveys, audits, and tiered recommendation lists produced during a design/research session must land somewhere durable — the design doc in `docs/design-plans/` or Linear issues — before the session ends. Findings that live only in conversation are lost at the next `/clear`.

## PDS Architecture

See [`crates/pds/AGENTS.md`](crates/pds/AGENTS.md) for PDS-specific module structure,
hard rules (route isolation, pattern comments, DB ownership), and step-by-step guides for
adding routes and DB queries.

## Conventions

- **Branch from a fresh base.** Before starting work on an issue, `git fetch origin main` and create the branch from `origin/main` — never from a possibly-stale local HEAD. If the issue depends on or overlaps sibling issues already marked Done in Linear, verify their PRs are actually in the branch base before concluding a feature is "missing". Treat "Linear says Done but the code isn't here" as a stop-and-verify signal (your base is probably stale), not a cue to build the missing piece.
- Workspace-level dependency versions in root Cargo.toml; crates use `{ workspace = true }`. The workspace `tokio` default is the portable subset `just wasm-check` needs; a server crate declares its own `rt-multi-thread`/`net`/`fs`/`signal`
- All crates share a single version (see `[workspace.package]` in Cargo.toml — bumped via `just set-version`) and edition (2021) via workspace.package
- publish = false (not intended for crates.io)
- **Dependency hygiene (CI-gated).** `just lock-check` (`cargo metadata --locked`) fails if `Cargo.lock` drifts from the manifests, so every dependency change surfaces as a reviewable `Cargo.lock` diff; `just audit` (`cargo audit`) scans the lockfile against the RustSec advisory DB on every CI run. Accepted/ignored advisories and their rationale live in [`.cargo/audit.toml`](.cargo/audit.toml) — never pass `--ignore` on the command line. `just deny` (`cargo deny`) is the complementary license + supply-chain gate: it enforces the [`deny.toml`](deny.toml) license allowlist, the duplicate-major version guard-bans (the crates root `Cargo.toml` comments deliberately keep single-major), and the allowed crate sources. It deliberately does **not** check advisories (that stays with `cargo audit`, so the same CVE is never double-reported). Every exception in `deny.toml` — an allowed weak-copyleft/data license, a version guard-ban — carries a rationale comment, the same discipline as `.cargo/audit.toml`. When a PR adds or bumps a dependency, explain why in the PR description.
- **No `unwrap`/`expect` outside tests (clippy-denied).** `[workspace.lints.clippy]` denies `unwrap_used` and `expect_used`; `clippy.toml` exempts test code. Prefer `?`, or `unwrap_or_else(PoisonError::into_inner)` for a mutex. An `expect` survives only under `#[allow(clippy::expect_used, reason = "<the invariant that makes it unreachable>")]` on the statement or fn; integration-test helper files carry a file-level `#![allow(...)]`. New crates add `[lints] workspace = true`.
- **Every `unsafe` block carries a `// SAFETY:` comment (clippy-denied).** `undocumented_unsafe_blocks` sits in the same table, enforced on the iOS-only FFI by `just ios-pr-check` / `just admin-pr-check`; the vendored plugins are outside it (see `vendor/tauri-plugin-auth-session/VENDORED.md`). A SAFETY comment that cannot be written truthfully is a bug to fix, not a comment to soften.
- **No ticket or AC references in source code.** Do not add Linear ticket identifiers or numbered acceptance-criteria identifiers to `.rs` files or AGENTS.md files. ADRs, design plans, and test plans in `docs/` are the right home for ticket traceability. Source code comments should describe *why* in terms of the system, not which ticket required it.
- **Extend the shared helper; never copy a sibling.** Agent-written code accretes by copying the nearest similar file and editing it. Before adding a struct, query, fixture, loop, or CSS block that resembles an existing one, diff against it and extend or parametrise it instead. Each crate's AGENTS.md carries a shared-helpers index (`crates/pds/AGENTS.md` → "Shared helpers index"); a helper defined in two places is a bug, and a `#[allow(dead_code)]` outside `#[cfg(test)]` needs a one-line reason that is true.
- **Rationale lives in one place.** Module docs or ADRs own the *why*; inline comments and test comments point at it rather than restating it. A decision explained three times (module doc, handler comment, test comment) drifts three ways.
- **Prose and comments follow the style guide.** [docs/writing-style.md](docs/writing-style.md) defines the audience for each documentation tier, the voice rules for user-facing prose, and the budget for code comments and AGENTS.md files. Comments state constraints, ADRs own rationale, and AGENTS.md is a map that points at module docs rather than a second copy of them.

## Boundaries
- Never edit: `flake.lock` by hand (managed by `nix flake update`)
- Never edit: `devenv.local.nix` is gitignored for local overrides only
- `flake.nix` is intentionally minimal: it exposes only the devenv `devShells.<system>.default` and `nixosModules.default` (no crane/rust-overlay inputs, no `packages.<system>.*` build outputs). The PDS binary is built via the root `Dockerfile` (`cargo build --release --locked -p pds`), not by Nix — deploy as an OCI image, not a Nix-built binary. See `docs/deploy.md`.

## Agent skills

### Issue tracker

Linear, team `MM`, project `ezpds` (via the Linear MCP connector; no `gh issue`). See `docs/agents/issue-tracker.md`.

### Triage labels

Four state labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`) plus the `Canceled` status for wontfix; categories are the existing `Bug` / `Feature` / `Improvement`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` at the root (lazily created), ADRs in `docs/architecture/decisions/`. See `docs/agents/domain.md`.
