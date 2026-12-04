// pattern: Imperative Shell

//! Shared repo-head readers: the revision reader for the sync endpoints, and the `#sync` head
//! assertion (`build_head_sync`) activation and the operator resync both stage.
//!
//! The current commit revision (`rev`) is not always stored on the `accounts` row (a
//! pre-migration account has a repo root but no stored rev); it lives in the signed commit
//! block. Reading it there means opening the repo. Several public sync endpoints
//! (`listRepos`, `getLatestCommit`, `getRepoStatus`) need this same fallback, and routes may
//! not import from one another, so the reader is homed here beside `record_write.rs`.

use crate::app::AppState;
use custos_core::firehose::SyncInput;
use custos_db::blocks::SqliteBlockStore;
use repo_engine::Repository;

/// Open `did`'s repo at `head` and return its commit revision (`rev`), or `None` if the
/// repo cannot be read.
///
/// A parse/open failure (bad CID, missing block) yields `None` rather than an error: the
/// caller decides what a missing rev means for its response (skip the repo, omit the field,
/// or map to a 404).
pub(crate) async fn read_repo_rev(state: &AppState, did: &str, head: &str) -> Option<String> {
    let root_cid = match repo_engine::Cid::try_from(head) {
        Ok(cid) => cid,
        Err(e) => {
            tracing::error!(error = %e, did = %did, "invalid repo root CID in database; omitting rev");
            return None;
        }
    };

    let block_store = SqliteBlockStore::new(state.db.clone(), did.to_string());
    let repo = match Repository::open(block_store, root_cid).await {
        Ok(repo) => repo,
        Err(e) => {
            tracing::warn!(error = %e, did = %did, "failed to open repo; omitting rev");
            return None;
        }
    };

    Some(repo.commit().rev().as_str().to_string())
}

/// Assemble the Sync v1.1 `#sync` input for an account's current repo head: a CARv1 (root = the
/// repo head) carrying just the signed commit block, plus the commit's `rev`. Returns `None` when
/// the account has no repo, no stored `rev`, an unparseable head CID, or a commit block that
/// can't be read. The caller decides what `None` means: activation emits `#account` alone, the
/// operator resync refuses. Must be called *before* the caller opens its transaction: it reads
/// the block store, which needs the pool's sole connection.
pub(crate) async fn build_head_sync(state: &AppState, did: &common::Did) -> Option<SyncInput> {
    let status = custos_db::accounts::get_repo_status(&state.db, did)
        .await
        .ok()??;
    let head = status.head?;
    let rev = status.rev?;
    let root = repo_engine::Cid::try_from(head.as_str()).ok()?;
    let mut store = SqliteBlockStore::new(state.db.clone(), did.to_string());
    // A single-root CAR containing only the commit block — everything a relay needs to anchor to
    // this head, and comfortably under the lexicon's 10 KB `#sync.blocks` cap.
    let blocks = repo_engine::build_car_from_cids(&mut store, root, vec![root])
        .await
        .ok()?;
    Some(SyncInput {
        did: did.to_string(),
        rev,
        blocks,
    })
}
