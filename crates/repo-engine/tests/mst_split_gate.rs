//! Gate against silent record loss when the MST splits.
//!
//! atrium-repo before 0.3.0 dropped sibling entries when a higher-layer insert split a
//! multi-level subtree and one side of the deepest split was empty. Every key sorting on
//! that side of the insertion point (records, whole collections) vanished with no error,
//! while the commit chain stayed consistent. ADR-0046 has the history.
//!
//! These tests pin the two minimal orphan shapes, then stress random trees: contents against
//! a model, roots against a rebuild in another order, and whole repos through a CAR. They
//! hold for any MST engine, so run them against every atrium-repo bump.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure signal

use atrium_repo::blockstore::{AsyncBlockStoreWrite, MemoryBlockStore, DAG_CBOR, SHA2_256};
use atrium_repo::mst::Tree;
use futures::TryStreamExt;
use ipld_core::cid::Cid;
use repo_engine::{
    apply_writes, collect_reachable_cids, create_genesis_repo, encode_record_block,
    export_repo_car, import_repo_car, AsyncBlockStoreRead, CapturingBlockStore, CommitSigner,
    Repository, WriteOp,
};
use std::collections::{BTreeMap, BTreeSet};

fn dummy_value() -> Cid {
    Cid::try_from("bafyreidofvwoqvd2cnzbun6dkzgfucxh57tur73dfx2oeeggmgtakpjepi").unwrap()
}

/// Seeded xorshift64*: deterministic, no dependency, good enough dispersion here.
fn seeded_rng(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
    move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545f4914f6cdd1d)
    }
}

/// Insert `keys` one at a time, asserting after every insert that the full key
/// enumeration still matches the set inserted so far, and that the finished tree
/// reaches `expected_final_depth` — pinning that the key set really does force the
/// multi-level split these shapes exist to exercise (an edited key that hashes to a
/// different layer would otherwise let the gate pass without covering the bug).
async fn insert_and_verify(keys: &[&str], expected_final_depth: usize) {
    let mut tree = Tree::create(MemoryBlockStore::new()).await.unwrap();
    let mut expected = BTreeSet::new();

    for key in keys {
        tree.add(key, dummy_value()).await.unwrap();
        expected.insert(key.to_string());

        let got: BTreeSet<String> = tree.keys().try_collect().await.unwrap();
        let missing: Vec<_> = expected.difference(&got).collect();
        assert!(
            missing.is_empty(),
            "MST lost keys after inserting {key}: missing {missing:?}"
        );
        assert_eq!(
            got, expected,
            "MST enumeration diverged after inserting {key}"
        );
    }

    assert_eq!(
        tree.depth(None).await.unwrap(),
        Some(expected_final_depth),
        "MST depth changed; these keys no longer exercise a multi-level split"
    );
}

/// The key layers below (0/1/2, from the leading-zero-bitpair count of each key's
/// SHA-256 hash) were found by brute-forcing the numeric suffix; the letter prefix
/// fixes the lexicographic order the shapes need.
///
/// Right-orphan shape: inserting the layer-2 key `e74` (which sorts after every key
/// in the subtree it splits) makes the deepest split's right side empty, and
/// the old code then dropped `f9` and `g0` — the parent-level entries right of the
/// split. This is the exact mechanism that destroyed the
/// `id.sifa.*`/`page.mooring.*`/`sh.tangled.*`/`site.standard.*` collections from a
/// production repo on 2026-08-27.
#[tokio::test]
async fn higher_layer_insert_keeps_right_siblings() {
    insert_and_verify(
        &[
            "com.example.rec/a0",  // layer 0
            "com.example.rec/b1",  // layer 1
            "com.example.rec/c2",  // layer 0
            "com.example.rec/d1",  // layer 0
            "com.example.rec/f9",  // layer 1
            "com.example.rec/g0",  // layer 0
            "com.example.rec/e74", // layer 2 — the splitting insert
        ],
        2,
    )
    .await;
}

/// Mirror image: inserting the layer-2 key `b2` (which sorts before every key in the
/// subtree it splits) makes the deepest split's left side empty, and the old code
/// dropped `a0` and `b1` — the parent-level entries left of the split.
#[tokio::test]
async fn higher_layer_insert_keeps_left_siblings() {
    insert_and_verify(
        &[
            "com.example.rec/a0", // layer 0
            "com.example.rec/b1", // layer 1
            "com.example.rec/c2", // layer 0
            "com.example.rec/d1", // layer 0
            "com.example.rec/b2", // layer 2 — the splitting insert
        ],
        2,
    )
    .await;
}

/// Randomized add/delete sequences checked against a `BTreeSet` model after every
/// operation. About 24% of random 20-insert sequences lost data on 0.1.8, so a regression
/// fails fast; it doubles as a tripwire for any other latent restructuring bug in
/// add/delete/merge.
#[tokio::test]
async fn randomized_ops_match_model() {
    for seed in 0u64..40 {
        let mut next = seeded_rng(seed);

        let mut tree = Tree::create(MemoryBlockStore::new()).await.unwrap();
        let mut model: BTreeSet<String> = BTreeSet::new();

        for op in 0..30 {
            // Every fifth operation deletes a random present key, exercising the
            // delete/merge/prune paths between the splitting inserts.
            if op % 5 == 4 && !model.is_empty() {
                let victim = model
                    .iter()
                    .nth(next() as usize % model.len())
                    .cloned()
                    .unwrap();
                tree.delete(&victim).await.unwrap();
                model.remove(&victim);
            } else {
                let key = format!("stress.rec/k{:06x}", next() % 0x100_0000);
                if !model.insert(key.clone()) {
                    continue;
                }
                tree.add(&key, dummy_value()).await.unwrap();
            }

            let got: BTreeSet<String> = tree.keys().try_collect().await.unwrap();
            assert_eq!(
                got,
                model,
                "MST diverged from model (seed {seed}, op {op}): missing {:?}, extra {:?}",
                model.difference(&got).collect::<Vec<_>>(),
                got.difference(&model).collect::<Vec<_>>(),
            );
        }
    }
}

/// A key in one of several collections whose names share prefixes, so splits land on
/// collection boundaries as well as inside a collection.
fn stress_key(next: &mut impl FnMut() -> u64) -> String {
    const COLLECTIONS: [&str; 5] = [
        "app.bsky.feed.like",
        "app.bsky.feed.post",
        "app.bsky.feed.postgate",
        "app.bsky.graph.follow",
        "site.standard.document",
    ];
    let collection = COLLECTIONS[next() as usize % COLLECTIONS.len()];
    format!("{collection}/{:013x}", next() >> 12)
}

/// A present key picked at random; the model must not be empty.
fn pick_key<V>(model: &BTreeMap<String, V>, next: &mut impl FnMut() -> u64) -> String {
    model
        .keys()
        .nth(next() as usize % model.len())
        .cloned()
        .unwrap()
}

/// A distinct, valid value CID for each `n`.
fn numbered_value(n: u64) -> Cid {
    encode_record_block(&ipld_core::ipld!({ "n": n }))
        .unwrap()
        .0
}

async fn tree_entries<S: AsyncBlockStoreRead>(tree: &mut Tree<S>) -> BTreeMap<String, Cid> {
    tree.entries().try_collect().await.unwrap()
}

/// The root of a fresh tree holding `model`, inserted in a shuffled order with no deletes.
async fn rebuilt_root(model: &BTreeMap<String, Cid>, next: &mut impl FnMut() -> u64) -> Cid {
    let mut entries: Vec<_> = model.iter().collect();
    for i in (1..entries.len()).rev() {
        entries.swap(i, next() as usize % (i + 1));
    }
    let mut tree = Tree::create(MemoryBlockStore::new()).await.unwrap();
    for (key, value) in entries {
        tree.add(key, *value).await.unwrap();
    }
    tree.root()
}

/// Thousands of adds, updates and deletes per tree, then a full drain. An MST's root is a
/// function of its contents alone, so at each checkpoint the edited tree must hold exactly
/// the model's entries and share its root with a tree rebuilt in another order.
#[tokio::test]
async fn large_trees_match_model_and_ignore_insertion_order() {
    const OPS: u64 = 3_000;
    const CHECK_EVERY: u64 = 500;

    for seed in 0u64..4 {
        let mut next = seeded_rng(seed);
        let mut tree = Tree::create(MemoryBlockStore::new()).await.unwrap();
        let empty_root = tree.root();
        let mut model: BTreeMap<String, Cid> = BTreeMap::new();

        for op in 1..=OPS {
            match next() % 10 {
                0..=2 if !model.is_empty() => {
                    let key = pick_key(&model, &mut next);
                    tree.delete(&key).await.unwrap();
                    model.remove(&key);
                }
                3 if !model.is_empty() => {
                    let key = pick_key(&model, &mut next);
                    tree.update(&key, numbered_value(op)).await.unwrap();
                    model.insert(key, numbered_value(op));
                }
                _ => {
                    let key = stress_key(&mut next);
                    if model.contains_key(&key) {
                        continue;
                    }
                    tree.add(&key, numbered_value(op)).await.unwrap();
                    model.insert(key, numbered_value(op));
                }
            }

            if op % CHECK_EVERY == 0 {
                assert!(
                    tree_entries(&mut tree).await == model,
                    "MST diverged from model (seed {seed}, op {op})"
                );
                assert_eq!(
                    tree.root(),
                    rebuilt_root(&model, &mut next).await,
                    "MST root depends on edit history (seed {seed}, op {op})"
                );
            }
        }

        assert!(
            tree.depth(None).await.unwrap() >= Some(4),
            "tree too shallow to exercise multi-level splits (seed {seed})"
        );

        while !model.is_empty() {
            let key = pick_key(&model, &mut next);
            tree.delete(&key).await.unwrap();
            model.remove(&key);
        }
        assert_eq!(
            tree.root(),
            empty_root,
            "draining the tree must return it to the empty root (seed {seed})"
        );
    }
}

/// A repo built by random signed writes survives export and import: same root, same live
/// blocks, same entries, and the imported copy exports to a CAR of its own.
#[tokio::test]
async fn random_repos_round_trip_through_car() {
    let did = "did:plc:cargate";
    let signer = CommitSigner::from_bytes(&[7; 32]).unwrap();

    for seed in 0u64..4 {
        let mut next = seeded_rng(seed);
        let mut store = CapturingBlockStore::new();
        let genesis = create_genesis_repo(store.clone(), did, &signer)
            .await
            .unwrap();
        let mut repo = Repository::open(store.clone(), genesis).await.unwrap();
        let mut model: BTreeMap<String, Cid> = BTreeMap::new();

        for n in 0u64..400 {
            let write = if n % 5 == 4 {
                WriteOp::Delete {
                    key: pick_key(&model, &mut next),
                }
            } else {
                WriteOp::Create {
                    key: stress_key(&mut next),
                    value: serde_json::json!({ "n": n }),
                }
            };
            for outcome in apply_writes(&mut repo, &signer, &[write]).await.unwrap() {
                match outcome.cid {
                    Some(cid) => model.insert(outcome.key, cid),
                    None => model.remove(&outcome.key),
                };
            }
        }

        let root = repo.root();
        let live: BTreeSet<Cid> = collect_reachable_cids(&mut store, root)
            .await
            .unwrap()
            .into_iter()
            .collect();

        let mut car = export_repo_car(&mut store, root).await.unwrap();
        // The second pass exports from the imported blocks alone.
        for pass in 1..=2 {
            let imported = import_repo_car(&car, did).await.unwrap();
            assert_eq!(imported.root, root, "seed {seed}, pass {pass}");
            let blocks: BTreeSet<Cid> = imported.blocks.iter().map(|(cid, _)| *cid).collect();
            assert!(
                blocks == live,
                "import changed the live block set (seed {seed}, pass {pass})"
            );

            let mut dest = store_of(&imported.blocks).await;
            let mut copy = Repository::open(dest.clone(), root).await.unwrap();
            assert!(
                tree_entries(&mut copy.tree()).await == model,
                "import changed the entries (seed {seed}, pass {pass})"
            );
            car = export_repo_car(&mut dest, root).await.unwrap();
        }
    }
}

/// A store holding only `blocks`, each of which must hash to its stated CID.
async fn store_of(blocks: &[(Cid, Vec<u8>)]) -> CapturingBlockStore {
    let mut store = CapturingBlockStore::new();
    for (cid, bytes) in blocks {
        let written = store.write_block(DAG_CBOR, SHA2_256, bytes).await.unwrap();
        assert_eq!(written, *cid);
    }
    store
}
