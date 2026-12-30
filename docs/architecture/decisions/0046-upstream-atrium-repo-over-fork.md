# ADR-0046: Track upstream atrium-repo and drop the atproto-repo migration

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** malpercio
- **Related:** supersedes [ADR-0034](0034-vendored-atrium-repo-mst-patch.md) · keeps
  [ADR-0014](0014-atrium-repo-for-repo-engine.md) ·
  [evaluation](../../design-plans/2026-12-29-mst-engine-exit.md) ·
  `crates/repo-engine/tests/mst_split_gate.rs`

## Context

ADR-0034 vendored atrium-repo 0.1.8 with a fix for a split bug that destroyed records. Upstream
looked unmaintained, so the v2 plan chose atproto-repo as the way out of carrying a fork.

atrium-repo 0.3.0 (2026-12-16) contains the split fix and refuses malformed CARs and MSTs. In the
evaluation it built the same tree as our patched copy across 30,000 random operations, and the
server's tests passed on it with no source changes. atproto-repo 0.15.0 also produced identical
bytes, but using it means writing our own traversal, commit and CAR-reading code.

## Decision

We will depend on `atrium-repo` 0.3.0 from crates.io, delete `vendor/atrium-repo-patch`, and not
migrate to atproto-repo.

## Consequences

- No fork to maintain, and stored blocks need no migration.
- We still depend on a small project with one crates.io owner. It took five months to release the
  split fix.
- `mst_split_gate.rs` and the record count check in `commit_repo_write` stay. They catch lost keys
  whichever engine built the tree.

## Alternatives considered

- **Migrate to atproto-repo.** About six PRs, and little of the crate would be in use afterwards.
- **Own the MST in `repo-engine`.** Permanent sole maintenance, with nothing forcing it now.
