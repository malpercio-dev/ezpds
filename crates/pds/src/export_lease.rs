// pattern: Imperative Shell

//! Leases that keep block garbage collection away from a repository while it is being exported.
//!
//! `getRepo` reads the repo root, lists its blocks, then reads their bytes one at a time as the
//! client drains the response. It holds neither a transaction (the pool has one connection) nor
//! the repo write lock (a slow download would block writes), so without a lease the GC that ends
//! every commit can delete a superseded block the export still has to send.
//!
//! An export registers its lease, waits out a collection already deleting, and only then reads
//! the root. [`crate::record_write::gc_repo_blocks`] claims the repo through
//! [`ExportLeases::try_collect`] and skips when a lease is live. GC is exhaustive, so the next
//! write that finds no lease reclaims everything skipped before it.
//!
//! `getRepo` is unauthenticated, so skipping is bounded twice: [`MAX_LEASE`] stops protecting one
//! stalled download, and [`MAX_SKIP`] stops overlapping downloads from suspending GC forever.
//! Past either bound an export is unprotected, not aborted: it fails only if a block it still
//! needs is gone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// How long one export is protected from its start.
const MAX_LEASE: Duration = Duration::from_secs(15 * 60);

/// How long back-to-back leases may keep a repo's GC skipping before one pass runs regardless.
const MAX_SKIP: Duration = Duration::from_secs(60 * 60);

/// Per-DID export leases. Shared via Arc on [`crate::app::AppState`].
#[derive(Default)]
pub struct ExportLeases {
    repos: Mutex<HashMap<String, RepoLeases>>,
}

#[derive(Default)]
struct RepoLeases {
    /// Held by a collection for as long as it deletes.
    gate: Arc<tokio::sync::Mutex<()>>,
    /// Lease id → when it stops protecting.
    deadlines: HashMap<u64, Instant>,
    next_id: u64,
    /// The first GC skipped since the repo last had no live lease.
    skipping_since: Option<Instant>,
}

impl RepoLeases {
    fn drop_expired(&mut self, now: Instant) {
        self.deadlines.retain(|_, deadline| *deadline > now);
        if self.deadlines.is_empty() {
            self.skipping_since = None;
        }
    }
}

/// Protects one export until it is dropped or [`MAX_LEASE`] passes.
pub struct ExportLease {
    leases: Arc<ExportLeases>,
    did: String,
    id: u64,
}

/// Permission to delete a repo's unreachable blocks; new exports wait until it is dropped.
pub struct CollectGuard {
    _gate: tokio::sync::OwnedMutexGuard<()>,
}

impl ExportLeases {
    fn repos(&self) -> MutexGuard<'_, HashMap<String, RepoLeases>> {
        self.repos.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lease `did` for an export. Call before reading the repo root.
    pub async fn acquire(self: &Arc<Self>, did: &str) -> ExportLease {
        let (lease, gate) = {
            let mut repos = self.repos();
            let repo = repos.entry(did.to_string()).or_default();
            let now = Instant::now();
            repo.drop_expired(now);
            let id = repo.next_id;
            repo.next_id += 1;
            repo.deadlines.insert(id, now + MAX_LEASE);
            let lease = ExportLease {
                leases: Arc::clone(self),
                did: did.to_string(),
                id,
            };
            (lease, Arc::clone(&repo.gate))
        };
        // A collection that checked before the lease was registered may still be deleting. Any
        // later one sees the lease, so passing through the gate once is enough.
        drop(gate.lock().await);
        lease
    }

    /// Claim `did` for garbage collection, or `None` when an export is protecting it.
    pub async fn try_collect(&self, did: &str) -> Option<CollectGuard> {
        let gate = Arc::clone(&self.repos().entry(did.to_string()).or_default().gate);
        // The gate comes before the lease check: an export registering after the check then
        // waits for this guard.
        let gate = gate.lock_owned().await;

        let mut repos = self.repos();
        let repo = repos.entry(did.to_string()).or_default();
        let now = Instant::now();
        repo.drop_expired(now);
        if !repo.deadlines.is_empty() {
            let since = *repo.skipping_since.get_or_insert(now);
            if now.duration_since(since) < MAX_SKIP {
                return None;
            }
            tracing::warn!(did = %did, "exports have blocked block GC for too long; collecting anyway");
            repo.skipping_since = None;
        }
        Some(CollectGuard { _gate: gate })
    }
}

impl Drop for ExportLease {
    fn drop(&mut self) {
        let mut repos = self.leases.repos();
        let Some(repo) = repos.get_mut(&self.did) else {
            return;
        };
        repo.deadlines.remove(&self.id);
        repo.drop_expired(Instant::now());
        // The DID comes from an unauthenticated query, so an idle entry must not outlive its
        // leases. A gate someone else holds stays: replacing it would let a new export past a
        // running collection.
        if repo.deadlines.is_empty() && Arc::strong_count(&repo.gate) == 1 {
            repos.remove(&self.did);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    const DID: &str = "did:plc:exportlease";

    #[tokio::test]
    async fn collection_skips_until_every_lease_is_dropped() {
        let leases = Arc::new(ExportLeases::default());
        let first = leases.acquire(DID).await;
        let second = leases.acquire(DID).await;
        assert!(leases.try_collect("did:plc:other").await.is_some());

        assert!(leases.try_collect(DID).await.is_none());
        drop(first);
        assert!(leases.try_collect(DID).await.is_none());
        drop(second);
        assert!(!leases.repos().contains_key(DID), "idle entry is evicted");
        assert!(leases.try_collect(DID).await.is_some());
    }

    /// The race a bare "is anyone exporting?" check loses: GC has already passed it.
    #[tokio::test]
    async fn export_waits_for_a_running_collection() {
        let leases = Arc::new(ExportLeases::default());
        let collecting = leases.try_collect(DID).await.unwrap();

        // An export that gives up while waiting must not take the held gate with it.
        assert!(leases.acquire(DID).now_or_never().is_none());

        let mut export = Box::pin(leases.acquire(DID));
        assert!(export.as_mut().now_or_never().is_none());
        drop(collecting);
        let _lease = export.await;
        assert!(leases.try_collect(DID).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_export_stops_protecting_after_max_lease() {
        let leases = Arc::new(ExportLeases::default());
        let _stalled = leases.acquire(DID).await;
        tokio::time::advance(MAX_LEASE - Duration::from_secs(1)).await;
        assert!(leases.try_collect(DID).await.is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(leases.try_collect(DID).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_exports_cannot_skip_collection_past_max_skip() {
        let leases = Arc::new(ExportLeases::default());
        let step = MAX_LEASE / 2;
        let mut current = leases.acquire(DID).await;
        for _ in 0..(MAX_SKIP.as_secs() / step.as_secs()) {
            assert!(leases.try_collect(DID).await.is_none());
            tokio::time::advance(step).await;
            let next = leases.acquire(DID).await;
            drop(std::mem::replace(&mut current, next));
        }
        assert!(leases.try_collect(DID).await.is_some());
        assert!(
            leases.try_collect(DID).await.is_none(),
            "a forced pass starts a new skip window"
        );
    }
}
