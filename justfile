# Release/versioning recipes and the iOS/admin app lanes live in split files, imported
# here so `just <recipe>` and `just --list` see them as one namespace. This root keeps
# the daily cargo gates. NOTE: the iOS workflows' `paths:` filters and
# scripts/ios-paths-check.sh's INFRA list watch these imported files by name — add any
# new import to both in the same change (ios-paths-check failing is the forcing function).
import 'just/release.just'
import 'just/ios.just'

check:
    cargo check --workspace

build:
    cargo build --workspace

# nextest runs each test in its own process (profiles in .config/nextest.toml); it does not run
# doctests, so `cargo test --doc` runs beside it.
test:
    cargo nextest run --workspace
    cargo test --doc --workspace

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

# Lint all crates; all warnings (Clippy and rustc) are treated as errors
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

run-pds:
    cargo run -p pds

# Build the Docker image locally (requires Docker)
docker-build:
    docker build -t pds:latest .

# Spawn a hermetic local PDS for the mobile apps' browser-harness proxy mode: mock
# plc.directory (no live network), throwaway admin token, ephemeral data dir. Prints the
# URL + token and the VITE_HARNESS_PDS_URL line to point a `dev:harness:proxy` server at.
# Needs a built pds binary (`cargo build -p pds`). Ctrl-C stops and wipes it.
# See apps/*/AGENTS.md "Browser test harness" and docs/design-plans/2026-07-12-browser-harness.md.
harness-pds:
    scripts/harness-pds.sh

# Reclaim disk: prune MERGED git worktrees (+ their multi-GB target/ caches) and
# merged/[gone] local branches. `gc` is a dry run (reports what it would remove);
# `gc-apply` actually removes. Only work provably already in main is touched —
# unmerged/in-review worktrees and branches are kept. See scripts/gc.sh.
gc:
    scripts/gc.sh

gc-apply:
    scripts/gc.sh --apply

# Security audit against the RustSec advisory database. Accepted/ignored advisories
# and their rationale live in .cargo/audit.toml (read automatically by cargo audit).
audit:
    cargo audit

# Dependency license + supply-chain gate (cargo-deny; policy in deny.toml). Checks the license
# allowlist, the duplicate-major version guard-bans, and crate sources. Advisories are NOT checked
# here — `just audit` (cargo-audit) owns the RustSec scan, so we don't double-report the same CVEs.
deny:
    cargo deny check licenses bans sources

# Verify Cargo.lock is in sync with the Cargo.toml manifests. `--locked` makes cargo
# error instead of silently regenerating the lockfile, so accidental dependency drift
# (an edited manifest with a stale lock) fails CI instead of being merged. `metadata`
# resolves the whole workspace — including the iOS app that the Linux ci-pds build
# excludes — so the lockfile is verified end-to-end even where it cannot be compiled.
lock-check:
    cargo metadata --locked --format-version 1 > /dev/null

# Verify route ⇄ Bruno parity: every route registered in crates/pds/src/app.rs has a
# matching request in bruno/, and no .bru targets a route that no longer exists. This
# is the automated backstop for the "Mandatory" rule in AGENTS.md (Bruno API Collection).
bruno-check:
    scripts/bruno-parity.sh

# Regenerate and verify the high-drift published references (registered routes,
# operator configuration, both mobile IPC registries, and workspace version).
docs-generate:
    node scripts/generate-docs-reference.mjs

docs-check:
    scripts/docs-check.sh

# Regenerate the TypeScript types the Node tools import from the vendored lexicons
# (crates/custos-core/lexicons → tools/lexgen/types). Run after any lexicon bump.
lexgen:
    node tools/lexgen/generate.mjs

# Fail if the committed tools/lexgen/types drift from the vendored lexicons.
lexgen-check:
    node tools/lexgen/generate.mjs --check

# Regenerate the docs sites' app imagery by Playwright-driving each mobile app's browser
# harness (VITE_HARNESS=fake) across its named scenarios — happy paths plus error/rare states
# (migration-in-flight, degraded-health, failNext-injected failures) — into
# sites/docs/public/screenshots/. Deterministic (frozen clock, no network) and Linux-runnable
# (no macOS/Tauri shell). Pass through flags, e.g. `just docs-screenshots --app admin`.
docs-screenshots *args:
    scripts/docs-screenshots.sh {{args}}

# Visual-diff gate: re-render every screenshot and fail if any drifts from the committed PNG
# (an unintended UI change) or is missing a baseline. Not part of `just ci` — cross-runner
# font rendering can differ; run it where the baselines were generated. Regenerate + commit
# with `just docs-screenshots` when a change is intentional.
docs-screenshots-check:
    scripts/docs-screenshots.sh --check

# Validate changelog fragment names/content and, when CHANGELOG_BASE_REF (or an explicit
# argument) identifies a PR base, require a fragment for changes to shipped surfaces.
changelog-check base="":
    scripts/changelog-check.sh {{base}}

# Hermetic regression coverage for the fragment gate and set-version roll-up.
changelog-test:
    scripts/changelog-test.sh

# Verify parity across the five vendored font copies (identity-wallet, admin-companion,
# PDS assets, marketing site, docs site): a font file bundled under the same name in more
# than one copy must be byte-identical everywhere, so a re-fetch or re-optimization of one
# copy cannot silently fork the brand type. Each copy may bundle a subset of the families.
font-check:
    scripts/font-parity.sh

# Verify the Tauri IPC capability allowlists stay minimal (no core:default), reference the
# mobile schema, and keep withGlobalTauri off. The static minimality-lock half of the
# least-privilege IPC boundary in docs/security/tauri-ipc-boundary.md (Tauri v2 has no runtime
# ACL-denial test); fails if an edit re-widens the surface. Runs on Linux — parses JSON only.
cap-check:
    scripts/capability-check.sh

# Verify the two mobile apps' "never hardcode px" design-token rule stays true: every
# gap/padding/margin/radius/font-size/dimension in apps/*/src CSS must come from a
# --space-*/--radius-*/--text-*/--size-* token, not a bare `Npx` literal. Narrow allowlist
# (0/0.5/1px hairlines, media/container breakpoints, a per-line `px-ok:` escape hatch) —
# see scripts/px-token-check.sh for the full rationale.
px-check:
    scripts/px-token-check.sh

# Fail if Rust source carries a Linear ticket / AC reference in a comment (AGENTS.md hard
# rule — traceability belongs in docs/, not `.rs`). #227 swept these out; #266 put sixteen
# back a day later. This is the forcing function so that regression can't recur silently.
ticket-ref-check:
    scripts/ticket-ref-check.sh

# Fail on a new raw-string DID parameter/field (`did: &str` / `String`) in crates/pds/src/auth
# or routes. Per-file ratchet against scripts/raw-did-baseline.txt while those trees migrate to
# common::Did; `scripts/raw-did-check.sh --print-counts` regenerates it after a slice.
raw-did-check:
    scripts/raw-did-check.sh

# Fail if an ADR-NNNN citation outside the ADR log itself points at a superseded ADR or an
# ADR number with no file — a stale citation reads as still-governing rationale to the next
# reader. Excludes docs/architecture/decisions/ and docs/archive/.
adr-ref-check:
    scripts/adr-ref-check.sh

# Fail if a plan under docs/{design,test,implementation}-plans/ declares itself shipped,
# landed, superseded, or complete — that plan's whole triad belongs in docs/archive/
# (docs/archive/README.md), moved together, not left live.
plan-status-check:
    scripts/plan-status-check.sh
# Fail if a member manifest (crates/*/Cargo.toml, apps/*/src-tauri/Cargo.toml) pins its own
# dependency version/features instead of { workspace = true } (AGENTS.md: "crates use
# { workspace = true }") — the copy-a-sibling drift that silently duplicates a version or a
# feature set across crates instead of sharing one workspace.dependencies entry.
workspace-dep-check:
    scripts/workspace-dep-check.sh

# Guard the master-key disaster runbook against drift between its canonical copy
# (docs/operations/master-key-disaster-runbook.md) and its published, operator-facing
# rewrite on the docs site (sites/docs/.../operator/master-key-runbook.md): the golden
# rule and the quick-reference step ordering must read identical in both.
runbook-parity-check:
    scripts/runbook-parity-check.sh

# Guard the operator capability documentation against drift from the capability table in
# crates/pds/src/capabilities.rs — the source of truth for what describeServer advertises
# under the `custos` extension and which config gates each capability. Fails if a
# capability is added, renamed, or re-gated without the operator page moving with it (a
# stale "how do I turn this on" answer is worse than none — an operator acts on it).
capability-docs-check:
    scripts/capability-docs-check.sh

# Prove scripts/gc.sh never targets the real main working tree for pruning when run from a
# secondary worktree (the normal agent workflow) — regression guard for MM-390. Spins up a
# throwaway worktree, runs gc.sh dry-run from it, asserts the main checkout is skipped.
gc-guard-check:
    scripts/gc-guard-check.sh

# Verify the iOS workflows' `paths:` trigger filters match the apps' real dependency
# graph (cargo metadata), both directions: every in-repo crate an app links is watched
# (a new workspace-crate dependency can't ship without widening the filters), and no
# entry is broader than the graph (pure-PDS changes can't re-acquire the macOS lanes
# through a re-widened crates/** or scripts/**). Runs on Linux — reads metadata + YAML.
ios-paths-check:
    scripts/ios-paths-check.sh

# Verify the swift-rs --disable-sandbox fork ([patch.crates-io] in Cargo.toml) is both
# DECLARED and ACTUALLY APPLIED (Cargo.lock resolves swift-rs from the path, not the
# registry). Cargo silently stops applying a [patch] when a dependency bump requires a
# semver-incompatible swift-rs — this reads only Cargo.toml/Cargo.lock, so the Linux PR
# gate catches that before it breaks the macOS build with an EPERM far from the cause.
swift-rs-check:
    scripts/swift-rs-patch-check.sh

# Verify the forked XcodeGen iOS project template (scripts/ios/project.yml, wired via
# bundle > iOS > template in both apps' tauri.conf.json) is in lockstep with the
# tauri-cli version the workflows pin, still carries every required workaround, and is
# still referenced by both apps. Runs on Linux — greps only; the macOS-side
# `just ios-check`/`admin-check` verifies the same invariants in the GENERATED project.
ios-template-check:
    scripts/ios-template-check.sh

# Refuse a bundle-id rename that arrives without its migration. The wallet's bundle id used to
# double as the Keychain access group AND the iCloud container id, and both fail SILENTLY when
# it moves — the app comes up looking like a clean install with every device key, Share 1, and
# backup unreachable. Pins both apps' identifiers, asserts the stable access group is declared
# first with the legacy one still present, and asserts the iCloud container stays frozen.
# Runs on Linux — greps only. See ADR-0030.
bundle-identity-check:
    scripts/bundle-identity-check.sh

# Install dependencies for the interop CLI (tools/interop) — one-time setup.
interop-setup:
    cd tools/interop && pnpm install

# Run the interop CLI against a live deployment (default: staging). Exercises account
# provisioning, identity, sync, firehose, and scoped network interactions — see
# tools/interop/README.md for the runbook and the safety ground rules.
interop *args:
    tools/interop/bin/interop {{args}}

# Unit-check the interop CLI's pure pieces (DPoP proof construction, CAR parsing).
# Offline and fast; the live scenarios are the `interop` commands above.
interop-test:
    cd tools/interop && pnpm test

# Build the Atproto Spaces reference PDS from source at the frozen pin (atproto
# @atproto/pds@0.6.0 @ fd0f815, cached under ~/.cache/ezpds/reference-pds) and run
# packages/dev-env's multi-PDS setup on configurable ports (PLC on EZPDS_REFERENCE_PORT,
# default 2680, PDS i on +i): `just reference-pds` serves N (default 2) http loopback
# PDSes + a local PLC in the foreground and prints their URLs;
# `just reference-pds smoke` starts them, runs the interop account steps against each,
# and stops. `just reference-pds spaces` adds a local debug Custos (`cargo build -p pds`) on
# the same PLC and runs the cross-host Spaces scenario both ways (`spaces-up` leaves it up).
# Needs node/pnpm + network; not part of `just ci`. See tools/interop/README.md.
reference-pds mode="up" count="2":
    tools/interop/bin/reference-pds {{mode}} {{count}}

# Install dependencies for the Custos MCP server (tools/mcp) — one-time setup.
mcp-setup:
    cd tools/mcp && pnpm install

# Run the Custos MCP server (or `just mcp reset` to clear cached credentials).
# Configure via CUSTOS_PDS_URL / CUSTOS_MCP_EMAIL — see tools/mcp/README.md;
# MCP clients should launch tools/mcp/bin/custos-mcp directly.
mcp *args:
    tools/mcp/bin/custos-mcp {{args}}

# Run the auth.md agent-auth conformance suite (client half of the Wave 8 story):
# spawns a hermetic local PDS (built here first; plc.directory is mocked, nothing
# touches the live network) and drives discovery → register → claim → exchange →
# tool calls through the real MCP server. See tools/mcp/README.md.
mcp-test:
    cargo build -p pds
    cd tools/mcp && pnpm test

# Build the publishable @ezpds/custos-mcp (one bundled file, tools/mcp/scripts/build.mjs) into
# tools/mcp/dist/package and pack it to tools/mcp/dist/. Publish with
# `npm publish tools/mcp/dist/package` (see tools/mcp/README.md → "Publishing").
mcp-package:
    cd tools/mcp && pnpm build
    cd tools/mcp/dist/package && npm pack --pack-destination ..

# The stdio conformance suite against the packed package installed from its tarball, so the
# artifact npm users get is what is tested rather than the checkout.
mcp-package-test: mcp-package
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -p pds
    root="{{justfile_directory()}}"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    (cd "$tmp" && npm init -y >/dev/null && npm install --no-audit --no-fund "$root"/tools/mcp/dist/*.tgz >/dev/null)
    cd tools/mcp && CUSTOS_MCP_TEST_SERVER_BIN="$tmp/node_modules/.bin/custos-mcp" pnpm test

# Install dependencies for the credential-forwarding MCP sidecar (tools/mcp-sidecar)
# — one-time setup. The sidecar single-sources the tool surface from tools/mcp, so
# run `just mcp-setup` too (it provides tools.ts's transitive deps at runtime).
mcp-sidecar-setup:
    cd tools/mcp-sidecar && pnpm install

# Run the MCP sidecar (Streamable-HTTP, credential-forwarding). Requires
# MCP_SIDECAR_PDS_ORIGIN (and, in prod, MCP_SIDECAR_PUBLIC_ORIGIN) — see
# tools/mcp-sidecar/README.md. A long-running HTTP service, not a stdio launcher.
mcp-sidecar *args:
    tools/mcp-sidecar/bin/custos-mcp-sidecar {{args}}

# Run both sidecar suites: the scaffold half (per-caller registry, credential
# forwarding, in-memory-only sessions, redaction, transport, config — stub PDS on
# loopback, node-only, what mcp-check.yml runs in CI) and the MM-370 end-to-end
# half, which spawns the real `pds` binary via the tools/mcp harness (built here
# first; plc.directory mocked, nothing touches the live network) and drives
# mint-child → forwarded token → create_post through the sidecar exactly as a
# real MCP client would. Needs `just mcp-setup` once. See its README.
mcp-sidecar-test:
    cargo build -p pds
    cd tools/mcp-sidecar && pnpm test && pnpm test:e2e

# Install dependencies for the OAuth conformance suite (tools/oauth-conformance).
oauth-conformance-setup:
    cd tools/oauth-conformance && pnpm install

# Drive real OAuth client behaviour against a hermetic local PDS: full
# PAR → consent → token → authenticated-call flows, asserting the wire contract
# third-party atproto clients actually depend on. Every regression the
# 2026-08-03 interop audit found is pinned here. See its README.
oauth-conformance-test:
    cargo build -p pds
    cd tools/oauth-conformance && pnpm test

# Shared gate list both `ci` variants run before their clippy/test/audit/deny tail.
# Adding a check here covers `just ci` (macOS/full) and `just ci-pds` (Linux) at once —
# the old design re-stated all twelve checks in each, so a gate added to one and
# forgotten in the other was a silent gap.
checks: fmt-check lock-check bruno-check docs-check lexgen-check changelog-check changelog-test font-check cap-check px-check capability-docs-check ticket-ref-check raw-did-check adr-ref-check plan-status-check workspace-dep-check runbook-parity-check gc-guard-check ios-paths-check swift-rs-check ios-template-check bundle-identity-check core-platform-check

# The CI gate scoped to what changed since BASE: every repo-wide check (`just checks`, ~40s),
# then clippy and the tests for only the packages scripts/changed-packages.sh reports (the touched
# members plus everything that depends on them), plus wasm-check when obsign-core is among them.
# A fast pre-push answer for an agent or a human; `just ci-pds` (and CI) still run everything.
check-changed base="origin/main": checks
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t pkgs < <(scripts/changed-packages.sh {{base}})
    if [ "${#pkgs[@]}" -eq 0 ]; then
      echo "✓ no Rust package changed since {{base}}; repo-wide checks passed"
      exit 0
    fi
    echo "Changed packages and their dependents: ${pkgs[*]}"
    args=()
    for p in "${pkgs[@]}"; do args+=(-p "$p"); done
    cargo clippy "${args[@]}" --all-targets -- -D warnings
    if printf '%s\n' "${pkgs[@]}" | grep -qx obsign-core; then just wasm-check; fi
    cargo nextest run "${args[@]}"
    cargo test --doc "${args[@]}"

# Only the tests of the packages changed since BASE and their dependents (no lint, no checks).
test-changed base="origin/main":
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t pkgs < <(scripts/changed-packages.sh {{base}})
    if [ "${#pkgs[@]}" -eq 0 ]; then echo "✓ no Rust package changed since {{base}}"; exit 0; fi
    args=()
    for p in "${pkgs[@]}"; do args+=(-p "$p"); done
    cargo nextest run "${args[@]}"

# Fail if obsign-core's manifest or source names an Apple crate, tauri, or `cfg(target_os)`
# (ADR-0039). Covers what `wasm-check` compiles out: anything gated to iOS. Text only, no build.
core-platform-check:
    scripts/core-platform-check.sh

# Prove obsign-core is platform-free (ADR-0039): a target with no OS and no Apple SDK compiles it
# or fails on the first ungated Apple crate, OS API, or OS-only tokio feature. With
# `test-support`, so the in-memory `KeyStore` and the fakes a shell-less core runs over are in.
wasm-check:
    cargo build -p obsign-core --features test-support --target wasm32-unknown-unknown --locked

# Run the full CI pipeline locally (all crates; use on macOS where the iOS app builds)
ci: checks clippy wasm-check test audit deny

# CI gate for the Linux pds pipeline (GitHub Actions, .github/workflows/ci.yml). Excludes the
# iOS apps (identity-wallet, admin-companion), which need the Apple toolchain (security-framework)
# absent in CI; the mobile apps are built and checked via `just ios-*` / `just admin-*` on macOS.
ci-pds: checks
    cargo clippy --workspace --exclude identity-wallet --exclude admin-companion --all-targets -- -D warnings
    just wasm-check
    cargo nextest run --workspace --exclude identity-wallet --exclude admin-companion --profile ci
    cargo test --doc --workspace --exclude identity-wallet --exclude admin-companion
    just audit
    just deny

# Validate that the flake evaluates correctly (devShells + nixosModules).
nix-check:
    nix flake check --impure --accept-flake-config
