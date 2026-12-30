# MST engine exit: atproto-repo evaluation

Status: accepted 2026-12-30, slice A1 in progress. Design plan for MM-521, the S4 "MST exit" in
[v2 in place](2026-09-06-v2-in-place.md) §3.8. Jake chose the bump over the migration;
[ADR-0046](../architecture/decisions/0046-upstream-atrium-repo-over-fork.md) records it.

## Recommendation

**No-go on migrating to atproto-repo. Move to upstream atrium-repo 0.3.0 and delete the fork.**

atproto-repo passes every technical test the issue set: it runs over our SQLite block store,
`getRepo` can keep streaming, and commit, MST and CAR bytes are identical. What changed is the
reason for leaving. The issue and the now superseded [ADR-0034](../architecture/decisions/0034-vendored-atrium-repo-mst-patch.md)
assumed atrium-repo was unmaintained and would never fix its split bug. It has since released
0.2.0 (2026-10-27) and 0.3.0 (2026-12-16). Version 0.3.0 contains the split fix and hardens MST and
CAR parsing against hostile input.

| | atrium-repo 0.3.0 | atproto-repo 0.15.0 |
|---|---|---|
| Fixes the split data loss | Yes | Never had it |
| Source changes in our crates | None: a 4-line manifest change | 74 references across 20 files, plus traversal code we would write |
| Tests in every server crate that uses the engine | 2,764 of 2,764 pass | Not run: needs the port first |
| Builds on our pinned Rust 1.96 | Yes | No, needs 1.97 |
| Deletes `vendor/atrium-repo-patch` | Yes | Yes |
| Page of a collection listing | Reads a few nodes | Loads the whole tree |

The fallback in the v2 plan (own the MST) isn't triggered either. Its two conditions were that
atproto-repo can't sit over SQLite or can't stream, and neither holds.

## What was tested

A throwaway spike, outside the workspace, linked four engines side by side: our patched
atrium-repo 0.1.8, atrium-repo 0.3.0, atproto-repo 0.15.0 and atproto-repo 0.14.5. It used the
real `repo-engine` and `custos-db` crates and their migrations. A separate scratch checkout of
`main` took only the atrium version bump and ran the existing suites.

## Findings

### 1. Can its storage sit over our SQLite block store? Yes.

atproto-repo's `BlockStorage` trait is async, and its futures are `Send`, so it works from axum
handlers. An adapter over the existing `custos_db::blocks` queries is about 20 lines:

```rust
impl BlockStorage for SqliteStorage {
    async fn put(&mut self, cid: &Cid, data: Vec<u8>) -> Result<(), StorageError> { /* put_block */ }
    async fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> { /* get_block */ }
    async fn contains(&self, cid: &Cid) -> Result<bool, StorageError> { /* get_block */ }
    // remove, clear, memory_usage, block_count, cids: see below
}
```

After 5,000 inserts through it into a real SQLite file, the root matched patched atrium-repo.
Averaged over the last 200 inserts, both engines cost the same: 8.0 block reads and 7.2 node writes.

Two rough edges:

- **Five trait methods have no good SQLite answer.** `memory_usage`, `block_count` and `cids` are
  synchronous, so they can't query the database. The spike made them, `remove` and `clear` panic,
  and no MST operation called them. `CarWriter::write_from_storage` does call `cids`, so a port
  would have to avoid it.
- **`Cid` is a different type.** `atproto_dasl::Cid` is a newtype over the `cid::Cid` that
  `repo-engine` re-exports, so every crossing needs a wrap or an unwrap.

### 2. Can getRepo keep streaming? Yes, and the engine isn't what decides it.

`get_repo.rs` already frames the CAR itself (`car_v1_header`, `car_v1_block_frame`) and reads one
block at a time. The engine's only job is `collect_reachable_cids`, which lists the blocks first.

atproto-repo has no call that lists a tree's node blocks, so we would write that walk using its
node decoder. The spike did, as a lazy walk that emits each block as it reaches it, through a
16 KiB pipe:

| 5,000 records, 6,368 blocks, 1.7 MB CAR | CIDs held in memory |
|---|---|
| Today: list everything, then stream | 6,368 |
| Lazy walk | 89 at peak |

`repo-engine` can do the same today, because `car_export.rs` already has its own node decoder.
There are two costs. The block order changes from CID order to tree order, which CARv1 allows but
which ends byte equality with today's exports. The walk also stays on an old root for longer,
which makes the race below worse. A lazy walk should wait until that race is fixed.

**The cut-off downloads under write load.** Today's load test saw `getRepo` responses cut short or
returning a 500 while the same repo was being written to. The spike reproduced a mechanism that
produces both, using our current engine:

- One write plus its garbage collection, landing after the block list was built, deleted 4 of the
  125 listed blocks. The stream ends with an error at the first missing one.
- If garbage collection runs before the walk opens the old root, the walk fails and the route
  returns a 500.

`getRepo` doesn't take the repo write lock, and garbage collection deletes superseded blocks right
after each commit. The spike didn't replay the load test, so this is the likely cause rather than a
confirmed one. Changing engines won't fix it. It needs its own issue, probably a grace period
before superseded blocks are deleted. Holding a read transaction open for the whole download isn't
an option while the pool has one connection.

### 3. Are commit, MST and CAR bytes identical? Yes on 0.15.0, no on 0.14.5.

| Check, against patched atrium-repo 0.1.8 | atproto-repo 0.15.0 | atrium-repo 0.3.0 |
|---|---|---|
| MST root after each of 30,000 random operations (302 trees) | 0 mismatches | 0 mismatches |
| All keys still present at the end of each tree | Yes | Yes |
| 4,933 node blocks compared byte for byte | Identical | Identical |
| Unsigned commit, signed commit and commit CID | Identical | Not compared; test suite passes |
| Full CAR, 377 blocks in our order, and the empty-root header | Identical | Not compared; byte fixtures pass |
| Proof nodes for 400 absent keys | Identical | Not compared; test suite passes |

The operations were about 21,100 inserts, 3,000 updates and 5,900 deletes, over four collections
with random keys.

**atproto-repo 0.14.5 writes different bytes.** Its root differs from ours on the first insert,
because it left out empty `l` and `t` links instead of writing them as null. Its own documentation
records the fix for 0.15.0. This affects the precedent the issue relies on: kan merged its migration
on 2026-07-16, when 0.14.5 was the newest release. kan's 25,000 insert and read-back cycles show
that no keys were lost. They couldn't show whether the bytes matched the network's.

### 4. What else a port would have to handle

- **No streaming listing.** `entries()` and `list_collection()` build the whole tree in memory. In a
  5,000-record repo, `list_collection` read 1,368 blocks. atrium-repo read 21 for the first page of
  50. `listRecords`, `describeRepo` and the per-write record count would all need our own walker.
- **Writes are more permissive.** Inserting an existing key overwrites it and deleting a missing key
  succeeds. atrium-repo returns an error for both. `create` in `apply_writes` relies on that error
  to refuse duplicates, so a port needs an explicit check first.
- **An empty tree has no root.** Genesis and "delete the last record" must write the empty node
  themselves.
- **No commit builder or typed repository writes.** `Repository` is read-only, so opening, signing
  and advancing a repo becomes our code.
- **Toolchain.** All four atproto crates at 0.15.0 refuse to build on Rust 1.96.

Dependencies are not a concern. A port adds four crates (`atproto-repo`, `atproto-dasl`,
`atproto-identity`, `atproto-record`), all from the same workspace, with no second copy of the
p256, k256 or ecdsa crates.

After a port, the only parts of atproto-repo we would use are the node codec, insert, delete and
get. That is close to owning the MST, but with a dependency under it.

### 5. Maintenance, compared again

| | atrium-repo | atproto-repo |
|---|---|---|
| Latest release | 0.3.0, 2026-12-16 | 0.15.0, 2026-11-27 |
| Release before that | 0.2.0, 2026-10-27 | 0.14.5, 2026-04-02 |
| Response to the split bug | Reported 2026-07-16, fixed in a release five months later | Not applicable |
| Owners on crates.io | One | One |
| Downloads of the latest version | 34 | 148 |

Neither is a large project. atrium-repo's five-month wait is a real mark against it, and we keep
two protections of our own: `mst_split_gate.rs`, and the per-write record count in
`commit_repo_write`, which refuses a commit that loses keys whichever engine built it.

## Plan if the recommendation is accepted

Each slice is one PR.

| Slice | Contents | Size |
|---|---|---|
| **A1. Bump and delete the fork** | `atrium-repo` 0.3.0 and `atrium-api` 0.27. Remove `vendor/atrium-repo-patch`, its `[patch.crates-io]` entry and workspace exclude. New ADR, so ADR-0034 becomes superseded. Update the ADR index, threat model, AGENTS.md, v2 plan §3.8 and the gate test's header. Changelog fragment. | ~150 lines by hand, ~2,700 vendored source lines deleted |
| **A2. Stress harness** | Extend `mst_split_gate.rs`: thousands of random operations per tree, the root must not depend on insertion order, and CAR round trips. Runs in the normal test lane. | ~150 lines, tests only |
| **A3. Live check** | On staging: a full `getRepo`, a `since` export, and a firehose read through a relay, before and after A1. Record the result on MM-521. | No code |

A1's risk is low. It was tried on `main` at `e1d1593`: the five crates that name atrium
(`repo-engine`, `custos-db`, `custos-blobs`, `custos-firehose`, `pds`) and the four others that sit on
top of it (`custos-core`, `custos-spaces`, `custos-oauth`, `custos-agents`) compile without source
changes and all their tests pass, including the split gate and the interop byte fixtures. Clippy is clean on `repo-engine`,
`custos-db`, `custos-blobs` and `custos-firehose`. Not yet run: clippy on the rest, `just deny`,
`just audit` and the node conformance suites. A1's CI covers those.

**Stored data needs no migration.** Block bytes don't change, so A1 can be rolled back by
redeploying the previous version. The new limits in 0.3.0 (1,024-byte keys, 128 levels, bounded key
expansion per node) sit above anything a valid record path can produce.

**Release order:** A2 can merge before A1, so the stronger test first passes on the engine in
production and then has to pass on the new one. A3 gates the production tag.

## Plan if you still want atproto-repo

This is viable, at roughly 1,500 to 2,000 lines over six PRs. These sizes are estimates.

| Slice | Contents | Size |
|---|---|---|
| **B1. Toolchain** | Pin Rust 1.97 or later. Fix new lints. | ~100 |
| **B2. Close the seam** | `repo-engine` owns its `Repository`, block-store trait and in-memory store. No other crate names `atrium_repo`. | ~500 |
| **B3. Own the walks** | One lazy walker for export, listing, prefix and reverse, on our node decoder. | ~350 |
| **B4. Own commits and CAR reading** | Commit open, build and sign, plus CAR import, without `CarStore`. | ~350 |
| **B5. Swap insert and delete** | atproto-repo behind the seam, with explicit exists and missing checks and empty-tree handling. Tests run both engines and compare roots. | ~300 |
| **B6. Remove atrium** | Drop the crates and the fork. New ADR. | ~100, plus the fork |

B5 is the only slice that changes which code builds the tree. It would need A3's live check too.
Until it lands we would still be carrying the fork, so A1 is worth doing first either way.

## Decisions for Jake

1. **Which exit?** *Decided 2026-12-30: the bump, and drop the migration.* Recommended: take the atrium-repo 0.3.0 bump and drop the migration. The
   alternatives are to bump now and still migrate later, or to migrate now. This reverses the
   2026-09-06 decision recorded in the v2 plan, so it is yours to make.
2. **What would reopen the question?** Recommended: any new MST correctness bug that upstream
   leaves without a fix for 30 days, or a dependency upgrade that atrium-repo blocks. If either
   happens, compare B again with owning the MST outright, since B leaves so little of
   atproto-repo in use.
3. **Should the `getRepo` race get its own issue now?** Recommended: yes. It affects relays and
   account migrations from busy repos, and it doesn't depend on decision 1.

## Not verified

- Production or staging repos. All spike data was synthetic.
- The upstream issue's current state. The fix is confirmed from the 0.3.0 changelog, its source
  and our gate test, not from GitHub.
- atproto-repo's CAR reader on hostile input. A port would keep our own `validate_car` in front.
- CPU time and memory under load. Only block reads, node writes and pending CIDs were measured.
