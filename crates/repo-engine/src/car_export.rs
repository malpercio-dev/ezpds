// repo-engine: CAR file export + reachability for ATProto repositories.
//
// Exports a repository as a CARv1 file for com.atproto.sync.getRepo, and computes
// the set of blocks reachable from a root commit (used by CAR export and block GC).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use atrium_repo::blockstore::{AsyncBlockStoreRead, AsyncBlockStoreWrite, CarStore, SHA2_256};
use atrium_repo::repo::Repository;
use atrium_repo::Cid;
use futures::StreamExt;

/// Errors from CAR export / reachability operations.
#[derive(Debug, thiserror::Error)]
pub enum CarExportError {
    #[error("blockstore error: {0}")]
    BlockStore(String),
}

/// Collect every block reachable from a repo's root commit: the commit itself, all
/// MST node blocks, and every record block referenced by an MST entry.
///
/// This deliberately does NOT follow the commit's `prev` link — that is repo history,
/// not part of the current repo's block set. The result is the live block set for the
/// given root, used both to export a complete CAR and to identify garbage for GC.
pub async fn collect_reachable_cids<S>(store: &mut S, root: Cid) -> Result<Vec<Cid>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let mut repo = Repository::open(&mut *store, root)
        .await
        .map_err(|e| CarExportError::BlockStore(format!("open repo: {e}")))?;

    // The commit block + every MST node block.
    let mut reachable: HashSet<Cid> = repo
        .export()
        .await
        .map_err(|e| CarExportError::BlockStore(format!("export: {e}")))?
        .collect();

    // Every record block (the value CID of each MST entry).
    {
        let mut tree = repo.tree();
        let mut entries = Box::pin(tree.entries());
        while let Some(res) = entries.next().await {
            let (_key, value) =
                res.map_err(|e| CarExportError::BlockStore(format!("walk entries: {e}")))?;
            reachable.insert(value);
        }
    }

    Ok(reachable.into_iter().collect())
}

/// Export a repository as a CARv1 file given its root CID.
///
/// The CAR contains the signed commit (declared as the CAR root), all MST nodes, and
/// all record blocks — a complete repo that another implementation can re-import.
pub async fn export_repo_car<S>(store: &mut S, root_cid: Cid) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let reachable = collect_reachable_cids(&mut *store, root_cid).await?;
    build_car(store, root_cid, reachable).await
}

/// Export a single commit as the CARv1 file the firehose attaches to its `#commit` frame.
///
/// Computes the blocks the commit introduced (`reachable(new_root) − reachable(prev_root)`) and
/// hands them to [`build_commit_car`] with `op_keys`, the MST key of every record the commit
/// created, updated, or deleted.
///
/// `prev_root` is `None` only for a repo's first commit (genesis), where every reachable
/// block is new. Both roots' block sets must still be present in `store` — call this
/// before any post-commit GC reclaims the superseded blocks.
pub async fn export_commit_blocks_car<S>(
    store: &mut S,
    prev_root: Option<Cid>,
    new_root: Cid,
    op_keys: &[impl AsRef<str>],
) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let added = collect_commit_diff_cids(&mut *store, prev_root, new_root).await?;
    build_commit_car(store, new_root, added, op_keys).await
}

/// Build the CARv1 file for a `#commit` frame: the blocks the commit introduced (`added`, from
/// [`collect_commit_diff`]) plus the covering proof of every key in `op_keys`.
///
/// A consumer verifies a `#commit` by undoing each op against the new MST and comparing the result
/// with `prevData`, reading nothing but this CAR. Undoing an op can read MST nodes the commit left
/// unchanged, for example the subtree beside a deleted key, which the re-added key must split.
/// The covering proof supplies them. It is the reference PDS's `MST.getCoveringProof`, taken on
/// the new tree for every op: the node path to the key (or to where the key would sit), plus the
/// paths to the leaves directly before and after it. The record block of a key that is present is
/// included too, because a created record whose bytes the repo already held is not in `added`.
///
/// Proof blocks are not new blocks. Only `added` may drive the per-block revision tag.
pub async fn build_commit_car<S>(
    store: &mut S,
    new_root: Cid,
    added: Vec<Cid>,
    op_keys: &[impl AsRef<str>],
) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let mut cids = added;
    if !op_keys.is_empty() {
        let mst_root = Repository::open(&mut *store, new_root)
            .await
            .map_err(|e| CarExportError::BlockStore(format!("open repo: {e}")))?
            .commit()
            .data();
        let mut proof = HashSet::new();
        let mut nodes = HashMap::new();
        for key in op_keys {
            covering_proof(&mut *store, &mut nodes, mst_root, key.as_ref(), &mut proof).await?;
        }
        cids.extend(proof);
    }
    build_car(store, new_root, cids).await
}

/// One slot of an MST node, in key order: a link to a lower subtree, or a record entry.
enum MstItem {
    Tree(Cid),
    Leaf { key: Vec<u8>, value: Cid },
}

/// The wire shape of an MST node (<https://atproto.com/specs/repository#mst-structure>).
#[derive(serde::Deserialize)]
struct MstNodeData {
    l: Option<Cid>,
    e: Vec<MstEntryData>,
}

#[derive(serde::Deserialize)]
struct MstEntryData {
    p: usize,
    #[serde(with = "serde_bytes")]
    k: Vec<u8>,
    v: Cid,
    t: Option<Cid>,
}

/// Decode an MST node block into its slots, expanding the prefix-compressed keys.
fn parse_mst_node(cid: Cid, bytes: &[u8]) -> Result<Vec<MstItem>, CarExportError> {
    let bad = |why: String| CarExportError::BlockStore(format!("decode MST node {cid}: {why}"));
    let node: MstNodeData =
        serde_ipld_dagcbor::from_slice(bytes).map_err(|e| bad(e.to_string()))?;

    let mut items = Vec::with_capacity(node.e.len() * 2 + 1);
    items.extend(node.l.map(MstItem::Tree));
    let mut prev_key: Vec<u8> = Vec::new();
    for entry in node.e {
        let mut key = prev_key
            .get(..entry.p)
            .ok_or_else(|| bad("key prefix longer than the previous key".to_string()))?
            .to_vec();
        key.extend_from_slice(&entry.k);
        prev_key.clone_from(&key);
        items.push(MstItem::Leaf {
            key,
            value: entry.v,
        });
        items.extend(entry.t.map(MstItem::Tree));
    }
    Ok(items)
}

/// Add the covering proof of `key` in the MST at `mst_root` to `proof`: every node on the path to
/// the key (or to where it would sit), on the path to the leaf directly before it, and on the path
/// to the leaf directly after it, plus the key's record block when the key is present.
///
/// The three walks are `proofForKey`, `proofForLeftSib`, and `proofForRightSib` of the reference
/// MST. They share one descent and part ways only at the node that holds the key. `nodes` caches
/// decoded nodes across the keys of one commit.
async fn covering_proof<S>(
    store: &mut S,
    nodes: &mut HashMap<Cid, Vec<MstItem>>,
    mst_root: Cid,
    key: &str,
    proof: &mut HashSet<Cid>,
) -> Result<(), CarExportError>
where
    S: AsyncBlockStoreRead,
{
    #[derive(Clone, Copy)]
    enum Walk {
        Key,
        LeftSibling,
        RightSibling,
    }

    for walk in [Walk::Key, Walk::LeftSibling, Walk::RightSibling] {
        let mut next = Some(mst_root);
        while let Some(cid) = next {
            proof.insert(cid);
            let items = match nodes.entry(cid) {
                Entry::Occupied(node) => node.into_mut(),
                Entry::Vacant(slot) => {
                    let mut bytes = Vec::new();
                    store.read_block_into(cid, &mut bytes).await.map_err(|e| {
                        CarExportError::BlockStore(format!("read MST node {cid}: {e}"))
                    })?;
                    slot.insert(parse_mst_node(cid, &bytes)?)
                }
            };

            // The first leaf at or after `key`. `items.len()` when every leaf sorts before it.
            let index = items
                .iter()
                .position(|item| matches!(item, MstItem::Leaf { key: k, .. } if k.as_slice() >= key.as_bytes()))
                .unwrap_or(items.len());
            let held = match items.get(index) {
                Some(MstItem::Leaf { key: k, value }) if k.as_slice() == key.as_bytes() => {
                    Some(*value)
                }
                _ => None,
            };
            proof.extend(held);

            // Below the node that holds the key (or when the key is absent) every walk follows the
            // subtree just before `index`, which is the only one whose range can contain the key.
            let step = match (walk, held) {
                (Walk::Key, Some(_)) => None,
                (Walk::RightSibling, Some(_)) => Some(index + 1),
                _ => index.checked_sub(1),
            };
            next = match step.and_then(|i| items.get(i)) {
                Some(MstItem::Tree(child)) => Some(*child),
                _ => None,
            };
        }
    }
    Ok(())
}

/// A single commit's block-diff results, both derived from one walk of the new root (plus one of
/// the previous root for the `added` direction).
///
/// A repo write both needs the blocks it *introduced* (to ship the firehose diff) and wants to
/// reclaim the blocks it left behind (post-commit GC). Both fall out of `reachable(new)`, so
/// computing that set once and returning it here lets the GC reuse it as its keep-set instead of
/// re-walking the whole repo — which is the whole point: the reachability walk is the expensive,
/// O(repo-size) part of a commit, and it should happen at most once per commit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CommitDiff {
    /// `reachable(new) − reachable(prev)`: the blocks this commit introduced — its commit block,
    /// any MST nodes the write rewrote, and any newly created record blocks. Drives the per-block
    /// revision tag for `com.atproto.sync.getRepo?since`, and is the base of the firehose `#commit`
    /// CAR, which [`build_commit_car`] completes with the ops' covering proofs.
    pub added: Vec<Cid>,
    /// `reachable(new)`: the complete live block set of the new root. A post-commit GC reuses this
    /// as its keep-set — every block the account owns that is *not* in this set (superseded MST
    /// nodes, intermediate blocks from a multi-write batch, orphans from conflicted writes) is
    /// garbage — so it need not re-walk the repo to identify what to reclaim.
    pub new_reachable: Vec<Cid>,
}

/// Compute a commit's [`CommitDiff`] — its introduced blocks (`added`) and the new root's full
/// reachable set (`new_reachable`) — from a single walk of `new_root` (and one of `prev_root`).
///
/// `added` (`reachable(new) − reachable(prev)`) is the source of truth for the per-block revision
/// tag that drives `com.atproto.sync.getRepo?since`, and the base of the firehose `#commit` CAR
/// ([`build_commit_car`]); tagging exactly these CIDs (rather than every untagged block
/// for the account) keeps the rev stamp correct under concurrent writes to the same repo, since two
/// commits' diff sets are disjoint. `new_reachable` (`reachable(new)`) is the keep-set a post-commit
/// GC reclaims against without a second reachability walk.
///
/// `prev_root` is `None` only for a repo's first commit (genesis), where every reachable block is
/// new. Both roots' block sets must still be present in `store` — call this before any post-commit
/// GC reclaims the superseded blocks.
pub async fn collect_commit_diff<S>(
    store: &mut S,
    prev_root: Option<Cid>,
    new_root: Cid,
) -> Result<CommitDiff, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let new_reachable = collect_reachable_cids(&mut *store, new_root).await?;
    let new_set: HashSet<Cid> = new_reachable.iter().copied().collect();

    let prev_set: HashSet<Cid> = match prev_root {
        Some(prev) => collect_reachable_cids(&mut *store, prev)
            .await?
            .into_iter()
            .collect(),
        None => HashSet::new(),
    };

    Ok(CommitDiff {
        added: new_set.difference(&prev_set).copied().collect(),
        new_reachable,
    })
}

/// Compute the CIDs introduced by a single commit: `reachable(new_root) − reachable(prev_root)`.
///
/// Thin wrapper over [`collect_commit_diff`] for callers that only need the `added` direction. See [`CommitDiff::added`] for the exact set and its guarantees.
pub async fn collect_commit_diff_cids<S>(
    store: &mut S,
    prev_root: Option<Cid>,
    new_root: Cid,
) -> Result<Vec<Cid>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    Ok(collect_commit_diff(store, prev_root, new_root).await?.added)
}

/// Build a CARv1 file declaring `root` as its root and containing exactly the blocks in `cids`.
///
/// For callers that have already computed the block set (e.g. via [`collect_commit_diff_cids`] so
/// they can both tag and package the same blocks) and want to avoid recomputing the reachable set.
pub async fn build_car_from_cids<S>(
    store: &mut S,
    root: Cid,
    cids: Vec<Cid>,
) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    build_car(store, root, cids).await
}

/// Export a single record together with its MST proof as a CARv1 file.
///
/// The CAR's declared root is the signed commit and always carries the commit block plus the MST
/// node path from the tree root down to the node that holds — or *would* hold — `key`. The proof
/// it encodes depends on whether the record exists:
///
/// * **Record present** → an *inclusion* proof: the node path plus the record block itself. A
///   consumer verifies the record is committed by walking `commit.data` → MST root → … → the
///   record CID, checking each block hashes to the CID that references it.
/// * **Record absent** → an *exclusion* proof: the covering MST nodes that prove no entry for
///   `key` exists, and no record block. A consumer verifies absence by walking the same path and
///   finding the key missing from the covering node.
///
/// This matches the reference PDS, whose `getRecord` lexicon returns the blocks needed to prove
/// "the existence or non-existence of a record". `key` is the MST key (`<collection>/<rkey>`).
/// The repo's blocks must be present in `store`; a genuinely missing block (corruption) surfaces
/// as an error, not as a (false) exclusion proof.
pub async fn export_record_proof_car<S>(
    store: &mut S,
    root_cid: Cid,
    key: &str,
) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    let mut repo = Repository::open(&mut *store, root_cid)
        .await
        .map_err(|e| CarExportError::BlockStore(format!("open repo: {e}")))?;

    let mut tree = repo.tree();

    // Proof path: every MST node CID from the tree root down to the node that holds the key
    // (present) or that would hold it (absent). For a present key `extract_path` also appends the
    // record block; for an absent key it yields only the covering nodes — an exclusion proof, not a
    // 404. Collect while `tree` is still borrowed — the returned iterator captures it.
    let mut blocks: HashSet<Cid> = tree
        .extract_path(key)
        .await
        .map_err(|e| CarExportError::BlockStore(format!("extract proof path: {e}")))?
        .collect();

    // Add the commit block (the declared CAR root). For a present key the record block is already
    // in `blocks` via `extract_path`'s append (the `HashSet` would dedup a duplicate anyway), so we
    // deliberately avoid a second `tree.get` walk just to re-insert it. That the record block is
    // always carried is pinned end to end by `record_proof_car_resolves_record_from_proof_blocks_only`.
    blocks.insert(root_cid);

    build_car(store, root_cid, blocks.into_iter().collect()).await
}

/// Build a CARv1 file with NO declared root (an empty `roots` array, matching the reference
/// PDS's `blocksToCarStream(null, …)`) from already-fetched `(cid, bytes)` pairs.
///
/// Backs `com.atproto.sync.getBlocks`: a caller asks for specific block CIDs (intermediate MST
/// nodes, records) and the response CAR carries exactly those blocks without asserting any
/// root — unlike `getRepo`/`getRecord` CARs whose declared root is the signed commit. A
/// consumer reads the blocks by the CIDs it asked for, not by walking from a root.
///
/// The caller is responsible for ownership scoping (the blocks belong to the requested repo)
/// and for detecting any requested CIDs that are absent — this function only frames the blocks
/// it is handed, in deterministic CID order with entries deduplicated. Each block's multihash
/// must be SHA2-256 (the only multihash ezpds stores; enforced by `SqliteBlockStore`), so the
/// CID `write_block` recomputes from `bytes` matches the requested `cid`.
pub async fn build_blocks_car(mut blocks: Vec<(Cid, Vec<u8>)>) -> Result<Vec<u8>, CarExportError> {
    // Deterministic order: CID lexicographic. No root-first sort — there is no declared root.
    blocks.sort_by_key(|(c, _)| *c);
    blocks.dedup_by_key(|(c, _)| *c);

    let mut car_buf = Vec::new();
    {
        let mut car: CarStore<Cursor<&mut Vec<u8>>> =
            CarStore::create_with_roots(Cursor::new(&mut car_buf), [])
                .await
                .map_err(|e| CarExportError::BlockStore(format!("create blocks CAR: {e}")))?;

        for (cid, bytes) in blocks {
            let written = car
                .write_block(cid.codec(), SHA2_256, &bytes)
                .await
                .map_err(|e| CarExportError::BlockStore(format!("write block {cid}: {e}")))?;
            if written != cid {
                return Err(CarExportError::BlockStore(format!(
                    "block bytes do not hash to requested CID {cid}"
                )));
            }
        }
    }

    Ok(car_buf)
}

/// CARv1 header shape, serialized as DAG-CBOR. Mirrors the `{version, roots}` field order
/// of the header `CarStore` writes, so a hand-streamed CAR (see [`car_v1_header`]) is parsed
/// identically by `CarStore::open` and by any other CARv1 reader.
#[derive(serde::Serialize)]
struct CarV1Header {
    version: u64,
    roots: Vec<Cid>,
}

/// Append `n` as an unsigned LEB128 varint — the length prefix CARv1 puts before its header
/// and before every block frame.
fn write_uvarint(buf: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        buf.push((n as u8) | 0x80);
        n >>= 7;
    }
    buf.push(n as u8);
}

/// Encode the length-prefixed CARv1 header declaring `root` as the file's single root.
///
/// Emit this once, before any block frames, to stream a CAR without buffering the whole archive
/// in memory: a consumer reads the header, then each [`car_v1_block_frame`] as it arrives. The
/// bytes are identical to what [`build_car`] (via `CarStore`) would write for the same root.
pub fn car_v1_header(root: Cid) -> Vec<u8> {
    car_v1_header_roots(vec![root])
}

/// Encode the length-prefixed CARv1 header declaring `roots` (in order) as the file's roots.
///
/// The multi-root variant of [`car_v1_header`], for CARs whose format pins more than one root —
/// the Atproto Spaces `getRepo` export declares two (signed commit, then DRISL index).
#[allow(
    clippy::expect_used,
    reason = "a CAR header is a fixed-shape map that DAG-CBOR encodes infallibly"
)]
pub fn car_v1_header_roots(roots: Vec<Cid>) -> Vec<u8> {
    let header = CarV1Header { version: 1, roots };
    // The header is a tiny fixed-shape map; DAG-CBOR encoding cannot fail.
    let header_bytes = serde_ipld_dagcbor::to_vec(&header).expect("encode CAR header");

    let mut out = Vec::with_capacity(header_bytes.len() + 2);
    write_uvarint(&mut out, header_bytes.len() as u64);
    out.extend_from_slice(&header_bytes);
    out
}

/// Encode one length-prefixed CARv1 block frame: `uvarint(len(cid) + len(data)) || cid || data`.
///
/// `data` must be the exact bytes that hash to `cid` (the caller reads them straight from the
/// blockstore). Pairs with [`car_v1_header`] to stream a CAR block-by-block.
pub fn car_v1_block_frame(cid: Cid, data: &[u8]) -> Vec<u8> {
    let cid_bytes = cid.to_bytes();

    let mut frame = Vec::with_capacity(cid_bytes.len() + data.len() + 4);
    write_uvarint(&mut frame, (cid_bytes.len() + data.len()) as u64);
    frame.extend_from_slice(&cid_bytes);
    frame.extend_from_slice(data);
    frame
}

/// Build a CARv1 file declaring `root` as its single root and containing exactly `cids`, each
/// block once.
///
/// Shared by [`export_repo_car`] (full repo) and [`build_commit_car`] (one commit);
/// every CID in `cids` must be readable from `store`.
///
/// Blocks are written in a deterministic, root-first order: the CARv1 spec does not mandate
/// block ordering, but many streaming parsers and interop tools expect the declared root
/// block first, and the inputs here are `HashSet`-derived (otherwise non-reproducible). The
/// root sorts ahead of everything else; the remaining blocks follow in CID order.
async fn build_car<S>(
    store: &mut S,
    root: Cid,
    mut cids: Vec<Cid>,
) -> Result<Vec<u8>, CarExportError>
where
    S: AsyncBlockStoreRead,
{
    cids.sort_unstable_by_key(|c| (*c != root, *c));
    cids.dedup();

    let mut car_buf = Vec::new();
    {
        let mut car: CarStore<Cursor<&mut Vec<u8>>> =
            CarStore::create_with_roots(Cursor::new(&mut car_buf), [root])
                .await
                .map_err(|e| CarExportError::BlockStore(format!("create CAR: {e}")))?;

        for cid in cids {
            let mut block = Vec::new();
            store
                .read_block_into(cid, &mut block)
                .await
                .map_err(|e| CarExportError::BlockStore(format!("read block {cid}: {e}")))?;
            car.write_block(cid.codec(), SHA2_256, &block)
                .await
                .map_err(|e| CarExportError::BlockStore(format!("write block to CAR: {e}")))?;
        }
    }

    Ok(car_buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atrium_repo::blockstore::MemoryBlockStore;

    use atrium_repo::mst::Tree;

    use crate::genesis::create_genesis_repo;
    use crate::records::{apply_writes, WriteOp};
    use crate::test_support::test_signer;

    /// Build a repo with one record. Returns (store, new_root, record_cid).
    async fn repo_with_record() -> (MemoryBlockStore, Cid, Cid) {
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let root = create_genesis_repo(&mut store, "did:plc:cartest", &signer)
            .await
            .unwrap();
        let mut repo = Repository::open(&mut store, root).await.unwrap();
        let record = serde_json::json!({ "text": "hello" });
        let record_cid =
            crate::records::put_record(&mut repo, &signer, "app.bsky.feed.post/abc", &record)
                .await
                .unwrap();
        let new_root = repo.root();
        (store, new_root, record_cid)
    }

    #[tokio::test]
    async fn collect_reachable_includes_commit_mst_and_records() {
        let (mut store, root, record_cid) = repo_with_record().await;
        let reachable = collect_reachable_cids(&mut store, root).await.unwrap();
        assert!(reachable.contains(&root), "must include the commit (root)");
        assert!(
            reachable.contains(&record_cid),
            "must include the record block"
        );
        // commit + at least one MST node + the record.
        assert!(
            reachable.len() >= 3,
            "got {} reachable cids",
            reachable.len()
        );
    }

    #[tokio::test]
    async fn commit_blocks_car_contains_only_the_diff() {
        // genesis → commit A (record r1) → commit B (record r2). The diff CAR for the
        // B commit must include B's commit block and r2, but NOT r1 (carried over from A).
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let genesis = create_genesis_repo(&mut store, "did:plc:diff", &signer)
            .await
            .unwrap();

        let mut repo = Repository::open(&mut store, genesis).await.unwrap();
        let r1 = crate::records::put_record(
            &mut repo,
            &signer,
            "app.bsky.feed.post/r1",
            &serde_json::json!({ "text": "one" }),
        )
        .await
        .unwrap();
        let root_a = repo.root();

        let mut repo = Repository::open(&mut store, root_a).await.unwrap();
        let r2 = crate::records::put_record(
            &mut repo,
            &signer,
            "app.bsky.feed.post/r2",
            &serde_json::json!({ "text": "two" }),
        )
        .await
        .unwrap();
        let root_b = repo.root();

        let car = export_commit_blocks_car(&mut store, Some(root_a), root_b, &[""; 0])
            .await
            .unwrap();

        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        assert_eq!(
            car_store.roots().collect::<Vec<_>>(),
            vec![root_b],
            "diff CAR root must be the new commit"
        );

        // New commit block and the newly added record are present...
        let mut buf = Vec::new();
        car_store
            .read_block_into(root_b, &mut buf)
            .await
            .expect("new commit block must be in the diff CAR");
        car_store
            .read_block_into(r2, &mut buf)
            .await
            .expect("newly added record block must be in the diff CAR");
        // ...but the record carried over from the previous commit is not.
        assert!(
            car_store.read_block_into(r1, &mut buf).await.is_err(),
            "unchanged record from the prior commit must be excluded from the diff"
        );
    }

    #[tokio::test]
    async fn commit_diff_reports_added_and_full_reachable_set() {
        // genesis → commit A (record r1) → commit B (update r1 to a new value). `added` carries B's
        // commit block and r1's new value but not r1's old value; `new_reachable` is exactly
        // reachable(B) and excludes A's superseded commit + old value, so a GC keeping only
        // `new_reachable` reclaims the superseded blocks and nothing live.
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let genesis = create_genesis_repo(&mut store, "did:plc:ciddiff", &signer)
            .await
            .unwrap();

        let mut repo = Repository::open(&mut store, genesis).await.unwrap();
        let r1_old = crate::records::put_record(
            &mut repo,
            &signer,
            "app.bsky.feed.post/r1",
            &serde_json::json!({ "text": "one" }),
        )
        .await
        .unwrap();
        let root_a = repo.root();

        let mut repo = Repository::open(&mut store, root_a).await.unwrap();
        let r1_new = crate::records::put_record(
            &mut repo,
            &signer,
            "app.bsky.feed.post/r1",
            &serde_json::json!({ "text": "one, revised" }),
        )
        .await
        .unwrap();
        let root_b = repo.root();
        assert_ne!(r1_old, r1_new, "updated record must have a new CID");

        let diff = collect_commit_diff(&mut store, Some(root_a), root_b)
            .await
            .unwrap();
        let added: HashSet<Cid> = diff.added.iter().copied().collect();
        let new_reachable: HashSet<Cid> = diff.new_reachable.iter().copied().collect();

        // `added` is the commit's introduced blocks.
        assert!(added.contains(&root_b), "new commit block is added");
        assert!(added.contains(&r1_new), "new record value is added");
        assert!(
            !added.contains(&r1_old),
            "carried-over old value is not 'added'"
        );

        // `new_reachable` equals reachable(new) exactly — the GC keep-set.
        let expected_reachable: HashSet<Cid> = collect_reachable_cids(&mut store, root_b)
            .await
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            new_reachable, expected_reachable,
            "new_reachable must equal reachable(new)"
        );
        // The superseded blocks fall outside the keep-set, so an exhaustive GC reclaims them.
        assert!(
            !new_reachable.contains(&root_a),
            "old commit block is not in the keep-set"
        );
        assert!(
            !new_reachable.contains(&r1_old),
            "old record value is not in the keep-set"
        );
        // Everything `added` is, of course, still live.
        assert!(
            added.is_subset(&new_reachable),
            "introduced blocks are part of the new reachable set"
        );
    }

    #[tokio::test]
    async fn commit_diff_genesis_added_equals_reachable() {
        // With prev_root = None (genesis emission), every reachable block is "new": `added` and
        // `new_reachable` coincide.
        let (mut store, root, record_cid) = repo_with_record().await;
        let diff = collect_commit_diff(&mut store, None, root).await.unwrap();

        let added: HashSet<Cid> = diff.added.iter().copied().collect();
        let new_reachable: HashSet<Cid> = diff.new_reachable.iter().copied().collect();
        assert_eq!(added, new_reachable, "genesis adds every reachable block");
        assert!(added.contains(&root), "genesis adds the commit block");
        assert!(added.contains(&record_cid), "genesis adds the record block");
    }

    #[tokio::test]
    async fn commit_blocks_car_is_deterministic() {
        // HashSet iteration order is not stable across runs; the root-first sort in build_car
        // must make the CAR byte-identical every time (and the declared root the first block).
        let (mut store, root, _record_cid) = repo_with_record().await;

        let car_a = export_commit_blocks_car(&mut store, None, root, &[""; 0])
            .await
            .unwrap();
        let car_b = export_commit_blocks_car(&mut store, None, root, &[""; 0])
            .await
            .unwrap();
        assert_eq!(car_a, car_b, "CAR output must be deterministic across runs");
    }

    #[tokio::test]
    async fn commit_blocks_car_with_no_prev_is_full_repo() {
        // With prev_root = None (genesis emission), every reachable block is "new", so the
        // diff CAR equals the full export: commit + MST + record block.
        let (mut store, root, record_cid) = repo_with_record().await;
        let car = export_commit_blocks_car(&mut store, None, root, &[""; 0])
            .await
            .unwrap();

        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        let mut buf = Vec::new();
        car_store
            .read_block_into(root, &mut buf)
            .await
            .expect("commit block must be in the CAR");
        car_store
            .read_block_into(record_cid, &mut buf)
            .await
            .expect("record block must be in the CAR");
    }

    #[tokio::test]
    async fn record_proof_car_contains_commit_and_record() {
        // The proof CAR's declared root is the commit, and it carries both the commit block
        // and the target record block (plus the MST nodes between them).
        let (mut store, root, record_cid) = repo_with_record().await;
        let car = export_record_proof_car(&mut store, root, "app.bsky.feed.post/abc")
            .await
            .unwrap();

        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        assert_eq!(
            car_store.roots().collect::<Vec<_>>(),
            vec![root],
            "proof CAR root must be the commit CID"
        );

        let mut buf = Vec::new();
        car_store
            .read_block_into(root, &mut buf)
            .await
            .expect("commit block must be in the proof CAR");
        car_store
            .read_block_into(record_cid, &mut buf)
            .await
            .expect("record block must be in the proof CAR");
    }

    #[tokio::test]
    async fn record_proof_car_missing_record_is_exclusion_proof() {
        // An absent record yields an exclusion-proof CAR (not None): root is the commit, the commit
        // block is present, and there is no record block for the non-existent key.
        let (mut store, root, record_cid) = repo_with_record().await;
        let car = export_record_proof_car(&mut store, root, "app.bsky.feed.post/nope")
            .await
            .unwrap();

        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        assert_eq!(
            car_store.roots().collect::<Vec<_>>(),
            vec![root],
            "exclusion-proof CAR root must be the commit CID"
        );

        let mut buf = Vec::new();
        car_store
            .read_block_into(root, &mut buf)
            .await
            .expect("commit block must be in the exclusion-proof CAR");

        // The only record in the repo lives at a different key; its block is not part of the
        // exclusion proof for `nope`, confirming the CAR carries covering MST nodes only.
        assert!(
            car_store
                .read_block_into(record_cid, &mut buf)
                .await
                .is_err(),
            "exclusion proof must not carry an unrelated record block"
        );
    }

    #[tokio::test]
    async fn record_proof_car_exclusion_resolves_absent_from_proof_blocks_only() {
        // End-to-end exclusion verification: re-open the proof CAR as the *only* blockstore and walk
        // commit → MST root → … → covering node, confirming the key resolves to absent. If
        // `extract_path` ever returned an incomplete covering path, a block read during the walk
        // would fail and this resolution would error — a structural presence check wouldn't catch it.
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let root = create_genesis_repo(&mut store, "did:plc:exclusionwalk", &signer)
            .await
            .unwrap();
        // Enough records to push the MST past a single node, so the covering path has interior nodes.
        let mut repo = Repository::open(&mut store, root).await.unwrap();
        for i in 0..64 {
            crate::records::put_record(
                &mut repo,
                &signer,
                &format!("app.bsky.feed.post/rec{i:03}"),
                &serde_json::json!({ "text": format!("post {i}") }),
            )
            .await
            .unwrap();
        }
        let root = repo.root();

        // A key that is absent but sorts among the present keys, so its covering node is interior.
        let absent_key = "app.bsky.feed.post/rec042missing";
        assert!(
            repo.tree().get(absent_key).await.unwrap().is_none(),
            "test key must genuinely be absent"
        );

        let proof = export_record_proof_car(&mut store, root, absent_key)
            .await
            .unwrap();

        // Resolve the key using nothing but the blocks carried in the proof CAR.
        let car_store = CarStore::open(Cursor::new(&proof)).await.unwrap();
        let mut proof_repo = Repository::open(car_store, root)
            .await
            .expect("commit block must be readable from the exclusion-proof CAR");
        let resolved = proof_repo
            .tree()
            .get(absent_key)
            .await
            .expect("MST walk must succeed using only the proof blocks");
        assert_eq!(
            resolved, None,
            "exclusion proof must resolve the absent key to None by walking commit → MST → covering node"
        );
    }

    #[tokio::test]
    async fn record_proof_car_excludes_sibling_records() {
        // The proof is a path, not the whole tree: it carries the target record block but NOT
        // sibling record blocks, even though both exist in the full repo export.
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let root = create_genesis_repo(&mut store, "did:plc:proofsubset", &signer)
            .await
            .unwrap();
        let mut repo = Repository::open(&mut store, root).await.unwrap();
        let mut record_cids = Vec::new();
        for i in 0..8 {
            let cid = crate::records::put_record(
                &mut repo,
                &signer,
                &format!("app.bsky.feed.post/rec{i}"),
                &serde_json::json!({ "text": format!("post {i}") }),
            )
            .await
            .unwrap();
            record_cids.push(cid);
        }
        let root = repo.root();

        let proof = export_record_proof_car(&mut store, root, "app.bsky.feed.post/rec3")
            .await
            .unwrap();

        // The full export holds every record block, including the sibling rec0.
        let full = export_repo_car(&mut store, root).await.unwrap();
        let mut full_store = CarStore::open(Cursor::new(&full)).await.unwrap();
        let mut buf = Vec::new();
        full_store
            .read_block_into(record_cids[0], &mut buf)
            .await
            .expect("sibling record block must be in the full export");

        // The proof holds the target record block but not the sibling's.
        let mut proof_store = CarStore::open(Cursor::new(&proof)).await.unwrap();
        proof_store
            .read_block_into(record_cids[3], &mut buf)
            .await
            .expect("target record block must be in the proof CAR");
        assert!(
            proof_store
                .read_block_into(record_cids[0], &mut buf)
                .await
                .is_err(),
            "a sibling record block must NOT be in a single-record proof"
        );
    }

    #[tokio::test]
    async fn record_proof_car_resolves_record_from_proof_blocks_only() {
        // End-to-end proof verification: re-open the proof CAR as the *only* blockstore and walk
        // commit → MST root → … → record. If `extract_path` ever returned an incomplete path
        // (e.g. skipping an intermediate MST node), a block read during the tree walk would fail
        // and this resolution would error — structural presence checks alone wouldn't catch that.
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let root = create_genesis_repo(&mut store, "did:plc:proofwalk", &signer)
            .await
            .unwrap();
        // Enough records to push the MST past a single node, so the proof has intermediate nodes.
        let mut repo = Repository::open(&mut store, root).await.unwrap();
        for i in 0..64 {
            crate::records::put_record(
                &mut repo,
                &signer,
                &format!("app.bsky.feed.post/rec{i:03}"),
                &serde_json::json!({ "text": format!("post {i}") }),
            )
            .await
            .unwrap();
        }
        let root = repo.root();

        let key = "app.bsky.feed.post/rec042";
        let expected = repo.tree().get(key).await.unwrap().expect("record present");

        let proof = export_record_proof_car(&mut store, root, key)
            .await
            .unwrap();

        // Resolve the record using nothing but the blocks carried in the proof CAR.
        let car_store = CarStore::open(Cursor::new(&proof)).await.unwrap();
        let mut proof_repo = Repository::open(car_store, root)
            .await
            .expect("commit block must be readable from the proof CAR");
        let resolved = proof_repo
            .tree()
            .get(key)
            .await
            .expect("MST walk must succeed using only the proof blocks");
        assert_eq!(
            resolved,
            Some(expected),
            "proof must resolve the record CID by walking commit → MST → record"
        );
    }

    #[tokio::test]
    async fn exported_car_round_trips_records() {
        let (mut store, root, record_cid) = repo_with_record().await;
        let car = export_repo_car(&mut store, root).await.unwrap();

        // Re-open the CAR and confirm the record block is present — proves the CAR is
        // complete (commit + MST + record), not just the commit block (the old stub).
        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        let mut commit_block = Vec::new();
        car_store
            .read_block_into(root, &mut commit_block)
            .await
            .expect("commit block must be in the CAR");
        let mut record_block = Vec::new();
        car_store
            .read_block_into(record_cid, &mut record_block)
            .await
            .expect("record block must be in the CAR");
        assert!(!record_block.is_empty());
    }

    #[tokio::test]
    async fn streamed_car_frames_parse_as_a_valid_car() {
        // A CAR assembled by hand from car_v1_header + car_v1_block_frame (the streaming path)
        // must be byte-compatible with a real CARv1 reader: re-open it with atrium's CarStore and
        // confirm the declared root and every block resolve. This pins the framing wire format.
        let (mut store, root, record_cid) = repo_with_record().await;
        let reachable = collect_reachable_cids(&mut store, root).await.unwrap();

        let mut car = car_v1_header(root);
        for cid in &reachable {
            let mut block = Vec::new();
            store.read_block_into(*cid, &mut block).await.unwrap();
            car.extend_from_slice(&car_v1_block_frame(*cid, &block));
        }

        let mut car_store = CarStore::open(Cursor::new(&car)).await.unwrap();
        assert_eq!(
            car_store.roots().collect::<Vec<_>>(),
            vec![root],
            "streamed CAR must declare the commit as its root"
        );
        let mut buf = Vec::new();
        car_store
            .read_block_into(root, &mut buf)
            .await
            .expect("commit block must be readable from the streamed CAR");
        car_store
            .read_block_into(record_cid, &mut buf)
            .await
            .expect("record block must be readable from the streamed CAR");
    }

    #[tokio::test]
    async fn streamed_car_header_matches_carstore_header() {
        // The hand-rolled header must be byte-identical to the one CarStore writes, so both export
        // paths (buffered build_car and the streaming framing) emit the same bytes for a given root.
        let (mut store, root, _record_cid) = repo_with_record().await;

        // build_car with only the root yields: [uvarint len][header][root block frame]. Slice off
        // the header portion and compare against car_v1_header.
        let buffered = build_car(&mut store, root, vec![root]).await.unwrap();
        let streamed_header = car_v1_header(root);

        assert_eq!(
            &buffered[..streamed_header.len()],
            streamed_header.as_slice(),
            "streamed header bytes must match CarStore's header bytes"
        );
    }

    /// A repo of `n` records under one collection, written one commit per record. Returns the
    /// store, the head commit, and the record keys in MST order.
    async fn repo_with_records(n: usize) -> (MemoryBlockStore, Cid, Vec<String>) {
        let mut store = MemoryBlockStore::new();
        let signer = test_signer();
        let genesis = create_genesis_repo(&mut store, "did:plc:proof", &signer)
            .await
            .unwrap();
        let keys: Vec<String> = (0..n)
            .map(|i| format!("blue.moji.collection.item/k{i:04}"))
            .collect();
        let creates: Vec<WriteOp> = keys
            .iter()
            .map(|key| WriteOp::Create {
                key: key.clone(),
                value: serde_json::json!({ "name": key }),
            })
            .collect();
        let mut repo = Repository::open(&mut store, genesis).await.unwrap();
        apply_writes(&mut repo, &signer, &creates).await.unwrap();
        let root = repo.root();
        (store, root, keys)
    }

    /// Apply `writes` as one commit on top of `prev_root`, then undo every op against a store that
    /// holds only the commit's own CAR. Asserts that each op key's path is walkable inside the CAR
    /// and that the undone tree is the previous commit's MST root, which is the check a Sync 1.1
    /// consumer runs against `prevData`.
    async fn assert_commit_car_inverts(
        store: &mut MemoryBlockStore,
        prev_root: Cid,
        writes: &[WriteOp],
    ) {
        let signer = test_signer();
        let mut repo = Repository::open(&mut *store, prev_root).await.unwrap();
        let prev_data = repo.commit().data();
        let outcomes = apply_writes(&mut repo, &signer, writes).await.unwrap();
        let new_root = repo.root();
        let new_data = Repository::open(&mut *store, new_root)
            .await
            .unwrap()
            .commit()
            .data();

        let keys: Vec<&str> = outcomes.iter().map(|o| o.key.as_str()).collect();
        let car = export_commit_blocks_car(&mut *store, Some(prev_root), new_root, &keys)
            .await
            .unwrap();

        assert!(
            car.len() < 2_000_000,
            "a #commit frame's blocks are capped at 2 MB; got {} bytes",
            car.len()
        );

        // The CAR doubles as the consumer's whole blockstore: reads see only its blocks, and the
        // nodes the inversion writes are appended to it.
        let mut car_store = CarStore::open(Cursor::new(car)).await.unwrap();
        for cid in outcomes.iter().filter_map(|o| o.cid) {
            car_store
                .read_block(cid)
                .await
                .expect("a created or updated record block must be in the commit CAR");
        }
        let unwalkable: Vec<&str> = {
            let mut tree = Tree::open(&mut car_store, new_data);
            let mut missing = Vec::new();
            for key in &keys {
                if tree.extract_path(key).await.is_err() {
                    missing.push(*key);
                }
            }
            missing
        };
        assert!(
            unwalkable.is_empty(),
            "{} of {} op keys need an MST block the commit CAR omits: {unwalkable:?}",
            unwalkable.len(),
            keys.len(),
        );

        let mut tree = Tree::open(&mut car_store, new_data);
        for outcome in outcomes.iter().rev() {
            match (outcome.prev, outcome.cid) {
                (None, Some(_)) => tree.delete(&outcome.key).await,
                (Some(prev), Some(_)) => tree.update(&outcome.key, prev).await,
                (Some(prev), None) => tree.add(&outcome.key, prev).await,
                (None, None) => Ok(()),
            }
            .unwrap_or_else(|e| panic!("undo {} from the commit CAR alone: {e}", outcome.key));
        }
        assert_eq!(
            tree.root(),
            prev_data,
            "undoing every op from the commit CAR alone must reach prevData"
        );
    }

    #[tokio::test]
    async fn bulk_delete_commit_car_inverts_to_prev_data() {
        let (mut store, prev_root, keys) = repo_with_records(600).await;

        // Every sixth key: scattered deletes leave neighbouring subtrees untouched, which is where
        // the plain block diff has nothing to say about a deleted key's surroundings.
        let deleted: Vec<&String> = keys.iter().step_by(6).collect();
        assert_eq!(deleted.len(), 100);
        assert!(
            deleted
                .iter()
                .any(|k| crate::mst::leading_zero_bitpairs(k.as_bytes()) >= 1),
            "the delete set must include a key above MST layer 0"
        );
        let writes: Vec<WriteOp> = deleted
            .into_iter()
            .map(|key| WriteOp::Delete { key: key.clone() })
            .collect();

        assert_commit_car_inverts(&mut store, prev_root, &writes).await;
    }

    #[tokio::test]
    async fn mixed_commit_car_inverts_to_prev_data() {
        let (mut store, prev_root, keys) = repo_with_records(600).await;

        let mut writes = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            match i % 20 {
                3 => writes.push(WriteOp::Delete { key: key.clone() }),
                9 => writes.push(WriteOp::Update {
                    key: key.clone(),
                    value: serde_json::json!({ "name": "renamed" }),
                }),
                // A new key between two existing ones. Its value repeats the neighbour's bytes, so
                // the record block is one the repo already held.
                15 => writes.push(WriteOp::Create {
                    key: format!("{key}a"),
                    value: serde_json::json!({ "name": key }),
                }),
                _ => {}
            }
        }
        assert_eq!(writes.len(), 90);

        assert_commit_car_inverts(&mut store, prev_root, &writes).await;
    }

    #[tokio::test]
    async fn commit_car_without_ops_is_the_plain_diff() {
        let (mut store, prev_root, keys) = repo_with_records(8).await;
        let signer = test_signer();
        let mut repo = Repository::open(&mut store, prev_root).await.unwrap();
        crate::records::delete_record(&mut repo, &signer, &keys[0])
            .await
            .unwrap();
        let new_root = repo.root();

        let added = collect_commit_diff_cids(&mut store, Some(prev_root), new_root)
            .await
            .unwrap();
        let plain = build_car(&mut store, new_root, added.clone())
            .await
            .unwrap();
        let no_ops = build_commit_car(&mut store, new_root, added.clone(), &[""; 0])
            .await
            .unwrap();
        assert_eq!(no_ops, plain);

        // Listing a block twice must not write it twice.
        let doubled = [added.clone(), added].concat();
        assert_eq!(
            build_car(&mut store, new_root, doubled).await.unwrap(),
            plain
        );
    }

    /// One entry of the vendored `commit-proof-fixtures.json`.
    #[derive(serde::Deserialize)]
    struct CommitProofFixture {
        comment: String,
        #[serde(rename = "leafValue")]
        leaf_value: String,
        keys: Vec<String>,
        adds: Vec<String>,
        dels: Vec<String>,
        #[serde(rename = "rootAfterCommit")]
        root_after: String,
        #[serde(rename = "blocksInProof")]
        blocks_in_proof: Vec<String>,
    }

    #[tokio::test]
    async fn covering_proof_matches_the_reference_proof_fixtures() {
        let fixtures: Vec<CommitProofFixture> = serde_json::from_str(include_str!(
            "../tests/fixtures/interop/commit-proof-fixtures.json"
        ))
        .unwrap();
        assert!(!fixtures.is_empty());

        for f in &fixtures {
            let leaf: Cid = f.leaf_value.parse().unwrap();
            let mut store = MemoryBlockStore::new();
            let mut tree = Tree::create(&mut store).await.unwrap();
            for key in &f.keys {
                tree.add(key, leaf).await.unwrap();
            }
            for key in &f.adds {
                tree.add(key, leaf).await.unwrap();
            }
            for key in &f.dels {
                tree.delete(key).await.unwrap();
            }
            let root_after = tree.root();
            assert_eq!(root_after, f.root_after.parse().unwrap(), "[{}]", f.comment);

            let mut proof = HashSet::new();
            let mut nodes = HashMap::new();
            for key in f.adds.iter().chain(&f.dels) {
                covering_proof(&mut store, &mut nodes, root_after, key, &mut proof)
                    .await
                    .unwrap();
            }
            // The fixtures list MST nodes only. The record block is this crate's addition.
            proof.remove(&leaf);

            let expected: HashSet<Cid> = f
                .blocks_in_proof
                .iter()
                .map(|c| c.parse().unwrap())
                .collect();
            assert_eq!(proof, expected, "[{}]", f.comment);
        }
    }
}
