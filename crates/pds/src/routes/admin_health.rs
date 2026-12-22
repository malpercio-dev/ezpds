// pattern: Imperative Shell
//
// Gathers: admin credentials (master token or signed device request), whole-server DB
//          aggregates, live firehose state, readable sweep last-run state
// Processes: admin auth → assemble the literal readouts (no derived verdicts)
// Returns: JSON health payload on success; ApiError on all failure paths

//! GET /v1/admin/health - Operator server-health readout.
//!
//! The JSON counterpart of `GET /metrics` for the companion app's Status screen: literal
//! row counts, firehose state, and sweep last-run facts, per relay. Deliberately reports
//! raw truth only — no ok/warn verdicts — so operational thresholds live with the operator
//! (or their dashboards), not in the API shape. The Prometheus endpoint remains the
//! scraper-facing surface; this one exists because OTel instruments are write-only
//! in-process and a phone renders JSON, not text exposition.
//!
//! Reported: version/uptime; account counts by derived lifecycle plus `flagged`
//! (accounts with any in-force watched-labeler label — the console's badge count);
//! physical blob/block counts + bytes and the unowned-blob integrity pair
//! (`blobUnownedCount`/`blobUnownedBytes` — see `StorageCounts`); free/total bytes of the data
//! volume and the WAL size (`dataVolume`, sampled per request); firehose state
//! (current seq, subscribers, retained events, backfill-window age — `null` on an empty
//! log); and each background sweep's last completed pass from `sweep_status.rs`
//! (`null` until its first pass after boot; includes `labelerWatch`). Admin-authed via
//! `require_admin` (master token **or** an active companion-app device's signed
//! request).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::Json;
use serde::Serialize;

use common::{ApiError, ApiResultExt};

use crate::app::AppState;
use custos_core::auth::guards::require_admin;
use custos_core::data_volume::{self, VolumeUsage};
use custos_core::sweep_status::{names, SweepRun};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    version: &'static str,
    uptime_seconds: u64,
    accounts: AccountCounts,
    storage: StorageCounts,
    /// The volume holding `data_dir`, sampled for this request; `null` when it could not be
    /// read (the failure is logged).
    data_volume: Option<DataVolume>,
    firehose: FirehoseState,
    sweeps: SweepStates,
    /// Notification jobs outstanding on the send worker's queue, counting the one in flight —
    /// `null` when no relay is configured, which is a different fact from an empty queue.
    ///
    /// The queue is unbounded on purpose (a trigger must never block on a push relay), so this
    /// is the number that grows without limit during a relay outage. Expect 0; a value that
    /// stays high is the outage made legible, and the evidence for deciding whether the queue
    /// should gain a drop-oldest cap.
    notify_queue_depth: Option<i64>,
}

/// Derived-lifecycle buckets (takendown > suspended > deactivated precedence, matching the
/// account-listing `status` filter). The four buckets partition `total` exactly.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountCounts {
    total: i64,
    active: i64,
    deactivated: i64,
    suspended: i64,
    takendown: i64,
    /// Accounts carrying at least one in-force label from a watched labeler
    /// (`account_labels`). Orthogonal to the lifecycle buckets — a flagged account also
    /// counts in exactly one of them — and always 0 when labeler watching is off.
    flagged: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StorageCounts {
    /// Physical blob rows (one per stored CID, shared across owners).
    blob_count: i64,
    blob_bytes: i64,
    /// Of those, the rows no `blob_owners` row claims, and their bytes — the blob-integrity
    /// readout for ownership loss.
    ///
    /// Every operator-reachable blob surface (this endpoint's own `blobBytes` aside, plus the
    /// account listing, per-account storage, `listBlobs`, `listMissingBlobs`, `getBlob`)
    /// resolves through `blob_owners`, so all of them report the same zero whether an
    /// account's ownership rows were lost or its blobs were reclaimed. These two fields are
    /// the only place the difference is visible: never reclaimed, claimed by nobody.
    ///
    /// Expect ~0. GC deletes a physical row with its last owner, so a row is unowned only
    /// between those two statements — a value that survives across sweeps is the alarm, and
    /// unlike a stale `blobGc.completedAt` it does not require the sweep to have stopped.
    ///
    /// A row count, not a byte-presence check: whether these rows' files exist and hash
    /// correctly is `blobScrub`'s question, reported under `sweeps` in this same payload.
    blob_unowned_count: i64,
    blob_unowned_bytes: i64,
    /// Physical repo-block rows (MST nodes + records).
    block_count: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataVolume {
    /// Bytes the server can still write. At zero every database write fails, logins included.
    free_bytes: u64,
    total_bytes: u64,
    /// Size of the SQLite write-ahead log, which sits on the same volume by default.
    wal_bytes: u64,
}

impl From<VolumeUsage> for DataVolume {
    fn from(usage: VolumeUsage) -> Self {
        Self {
            free_bytes: usage.free_bytes,
            total_bytes: usage.total_bytes,
            wal_bytes: usage.wal_bytes,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FirehoseState {
    /// Highest sequenced event; 0 before the first event ever.
    current_seq: u64,
    /// Currently connected `subscribeRepos` WebSocket subscribers.
    subscribers: usize,
    /// Retained `repo_seq` rows — the replayable backlog.
    retained_events: i64,
    /// Age in seconds of the oldest retained event (how far back a reconnecting
    /// subscriber's cursor replays exactly); `null` when the log is empty.
    backfill_window_seconds: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SweepStates {
    blob_gc: Option<SweepState>,
    /// The blob-mirror sweep's last completed pass (`swept` = bucket objects synced:
    /// uploads + deletes); `null` while the mirror is not configured, like an idle sweep.
    blob_mirror: Option<SweepState>,
    /// The blob-scrub sweep's last completed pass (`swept` = unhealed integrity problems
    /// flagged this pass: missing files, hash/size mismatches, orphan files).
    blob_scrub: Option<SweepState>,
    firehose_gc: Option<SweepState>,
    account_reaper: Option<SweepState>,
    agent_claim_sweep: Option<SweepState>,
    admin_nonce_sweep: Option<SweepState>,
    /// The spaces-token jti replay retention sweep's last completed pass (`swept` = expired
    /// jti rows reclaimed). Staleness here means the replay store is growing unbounded;
    /// `null` while `[spaces] enabled` is off, like an idle sweep.
    space_jti_sweep: Option<SweepState>,
    /// The permissioned-repo oplog compaction sweep's last completed pass (`swept` = ops
    /// pruned past the 7-day retention window); `null` while `[spaces] enabled` is off.
    space_oplog_sweep: Option<SweepState>,
    /// The space notification retry sweep's last completed pass (`swept` = syncer notices
    /// attempted plus long-lapsed registrations pruned; `errors` = attempts that failed on the
    /// database); `null` while `[spaces] enabled` is off.
    space_notify_retry_sweep: Option<SweepState>,
    /// The labeler watcher's last completed poll pass (`swept` = label rows changed);
    /// `null` while labeler watching is off, like an idle sweep.
    labeler_watch: Option<SweepState>,
}

/// One sweep's last completed pass; `null` at the response level until the first pass
/// completes after boot (each sweep first runs one full interval after startup).
///
/// The two failure modes are reported on separate channels, because they call for different
/// operator responses: a stale `completedAt` means passes are not completing at all, while a
/// fresh `completedAt` with a nonzero `errors` means the pass ran and skipped part of its
/// work. Both are literal facts, per this route's no-verdicts rule — the thresholds that turn
/// them into an alarm belong to the client.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SweepState {
    /// Unix seconds when the pass completed.
    completed_at: i64,
    /// Items acted on by that pass (deleted blobs, pruned seq rows, reaped accounts,
    /// expired claim attempts).
    swept: u64,
    /// Failures that pass hit. A fresh `completedAt` with a nonzero `errors` is a pass that
    /// ran but did not do its whole job — for blob GC, an account whose reconcile failed is
    /// excluded from the sweep and leaks disk until the fault is fixed. Sweeps with no
    /// per-item error path always report `0`.
    ///
    /// Counts failed operations, not the work they cost: one failed account is `1` however
    /// many of its blobs go uncollected.
    errors: u64,
}

impl From<SweepRun> for SweepState {
    fn from(run: SweepRun) -> Self {
        Self {
            completed_at: run.completed_at,
            swept: run.swept,
            errors: run.errors,
        }
    }
}

/// GET /v1/admin/health
///
/// Operator server-health readout for the companion app's per-relay Status screen.
/// Admin-authed: the master token **or** an active companion-app device's signed request
/// ([`require_admin`]).
pub async fn admin_health(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<HealthResponse>, ApiError> {
    // Auth first so an unauthenticated caller cannot read instance-scale facts.
    require_admin(method.as_str(), uri.path(), &headers, &body, &state).await?;

    let stats = custos_db::server_stats::server_stats(&state.db)
        .await
        .or_internal("failed to gather server stats")?;

    // Oldest retained event → backfill window. An unparseable timestamp would be a writer
    // bug (the writer emits one fixed format); degrade to `null` rather than failing the
    // whole readout over one field.
    let backfill_window_seconds = match custos_db::firehose_seq::oldest_sequenced_at(&state.db)
        .await
        .or_internal("failed to read oldest firehose event")?
    {
        Some(oldest) => match chrono::DateTime::parse_from_rfc3339(&oldest) {
            Ok(ts) => Some(
                (chrono::Utc::now() - ts.with_timezone(&chrono::Utc))
                    .num_seconds()
                    .max(0),
            ),
            Err(e) => {
                tracing::warn!(error = %e, oldest, "unparseable sequenced_at in health readout");
                None
            }
        },
        None => None,
    };

    let flagged = crate::db::account_labels::count_flagged_accounts(&state.db)
        .await
        .or_internal_as(
            "failed to count flagged accounts",
            "failed to gather server stats",
        )?;

    let data_volume = match data_volume::measure(&state).await {
        Ok(usage) => Some(DataVolume::from(usage)),
        Err(e) => {
            tracing::warn!(error = %e, "failed to read data volume usage in health readout");
            None
        }
    };

    let sweeps = state.sweeps.snapshot();

    Ok(Json(HealthResponse {
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: state.started_at.elapsed().as_secs(),
        accounts: AccountCounts {
            total: stats.accounts_total,
            active: stats.accounts_active,
            deactivated: stats.accounts_deactivated,
            suspended: stats.accounts_suspended,
            takendown: stats.accounts_takendown,
            flagged,
        },
        storage: StorageCounts {
            blob_count: stats.blob_count,
            blob_bytes: stats.blob_bytes,
            blob_unowned_count: stats.blob_unowned_count,
            blob_unowned_bytes: stats.blob_unowned_bytes,
            block_count: stats.block_count,
        },
        data_volume,
        firehose: FirehoseState {
            current_seq: state.firehose.current_seq(),
            subscribers: state.firehose.subscriber_count(),
            retained_events: stats.firehose_events,
            backfill_window_seconds,
        },
        sweeps: SweepStates {
            blob_gc: sweeps.get(names::BLOB_GC).map(SweepState::from),
            blob_mirror: sweeps.get(names::BLOB_MIRROR).map(SweepState::from),
            blob_scrub: sweeps.get(names::BLOB_SCRUB).map(SweepState::from),
            firehose_gc: sweeps.get(names::FIREHOSE_GC).map(SweepState::from),
            account_reaper: sweeps.get(names::ACCOUNT_REAPER).map(SweepState::from),
            agent_claim_sweep: sweeps.get(names::AGENT_CLAIM_SWEEP).map(SweepState::from),
            admin_nonce_sweep: sweeps.get(names::ADMIN_NONCE_SWEEP).map(SweepState::from),
            space_jti_sweep: sweeps.get(names::SPACE_JTI_SWEEP).map(SweepState::from),
            space_oplog_sweep: sweeps.get(names::SPACE_OPLOG_SWEEP).map(SweepState::from),
            space_notify_retry_sweep: sweeps
                .get(names::SPACE_NOTIFY_RETRY_SWEEP)
                .map(SweepState::from),
            labeler_watch: sweeps.get(names::LABELER_WATCH).map(SweepState::from),
        },
        notify_queue_depth: state.notify_sender.as_ref().map(|s| s.depth()),
    }))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use crate::app::app;
    use crate::routes::test_utils::test_state_with_admin_token;

    async fn get_health(
        router: axum::Router,
        token: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().uri("/v1/admin/health");
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let response = router
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    #[tokio::test]
    async fn health_requires_admin_auth() {
        let state = test_state_with_admin_token().await;
        let router = app(state);

        let (status, _) = get_health(router.clone(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = get_health(router, Some("wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn health_reports_empty_instance_zeros() {
        let state = test_state_with_admin_token().await;
        let router = app(state);

        let (status, json) = get_health(router, Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert!(json["uptimeSeconds"].is_u64());
        assert_eq!(json["accounts"]["total"], 0);
        assert_eq!(json["accounts"]["active"], 0);
        assert_eq!(json["accounts"]["flagged"], 0);
        assert_eq!(json["storage"]["blobCount"], 0);
        assert_eq!(json["storage"]["blobBytes"], 0);
        assert_eq!(json["storage"]["blobUnownedCount"], 0);
        assert_eq!(json["storage"]["blobUnownedBytes"], 0);
        assert_eq!(json["storage"]["blockCount"], 0);
        let volume = &json["dataVolume"];
        assert!(volume["totalBytes"].as_u64().unwrap() > 0);
        assert!(volume["freeBytes"].is_u64());
        assert_eq!(volume["walBytes"], 0, "the in-memory database has no WAL");
        assert_eq!(json["firehose"]["currentSeq"], 0);
        assert_eq!(json["firehose"]["subscribers"], 0);
        assert_eq!(json["firehose"]["retainedEvents"], 0);
        // Empty log: no backfill window, and no sweep has completed after boot.
        assert_eq!(
            json["firehose"]["backfillWindowSeconds"],
            serde_json::Value::Null
        );
        assert_eq!(json["sweeps"]["blobGc"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["blobMirror"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["blobScrub"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["firehoseGc"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["accountReaper"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["agentClaimSweep"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["adminNonceSweep"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["spaceJtiSweep"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["spaceOplogSweep"], serde_json::Value::Null);
        assert_eq!(json["sweeps"]["labelerWatch"], serde_json::Value::Null);
        // No relay configured in the test state — `null`, not `0`: an operator must be able to
        // tell an unconfigured feature from an idle one.
        assert_eq!(json["notifyQueueDepth"], serde_json::Value::Null);
    }

    /// The server-wide half of the integrity readout: a physical row nobody owns. `blobCount`
    /// alone cannot express it — it counts the orphan and the healthy blob identically.
    #[tokio::test]
    async fn health_separates_unowned_physical_blobs_from_owned_ones() {
        let state = test_state_with_admin_token().await;
        sqlx::query(
            "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
             VALUES ('did:plc:bo', 'bo@example.com', NULL, datetime('now'), datetime('now'))",
        )
        .execute(&state.db)
        .await
        .unwrap();
        for (cid, size) in [("bafkowned", 100_i64), ("bafkorphan", 250)] {
            sqlx::query(
                "INSERT INTO blobs (cid, account_did, mime_type, size_bytes, storage_path) \
                 VALUES (?, 'did:plc:bo', 'image/jpeg', ?, ?)",
            )
            .bind(cid)
            .bind(size)
            .bind(format!("blobs/ba/{cid}"))
            .execute(&state.db)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO blob_owners (account_did, cid, ref_count, temp_until) \
             VALUES ('did:plc:bo', 'bafkowned', 1, NULL)",
        )
        .execute(&state.db)
        .await
        .unwrap();

        let (status, json) = get_health(app(state), Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["storage"]["blobCount"], 2);
        assert_eq!(json["storage"]["blobBytes"], 350);
        assert_eq!(json["storage"]["blobUnownedCount"], 1);
        assert_eq!(
            json["storage"]["blobUnownedBytes"], 250,
            "unreclaimed rows that no account claims — the only field that can say so"
        );
    }

    #[tokio::test]
    async fn health_reports_flagged_accounts_and_labeler_watch_pass() {
        let state = test_state_with_admin_token().await;
        sqlx::query(
            "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
             VALUES ('did:plc:hf_one', 'hf@example.com', NULL, datetime('now'), datetime('now'))",
        )
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO account_labels (did, labeler_did, val, cts) \
             VALUES ('did:plc:hf_one', 'did:plc:labeler', 'spam', '2026-01-01T00:00:00Z')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        state.sweeps.record(
            custos_core::sweep_status::names::LABELER_WATCH,
            custos_core::sweep_status::SweepRun {
                completed_at: 1_760_000_000,
                swept: 2,
                errors: 0,
            },
        );

        let router = app(state);
        let (status, json) = get_health(router, Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["accounts"]["flagged"], 1);
        assert_eq!(json["sweeps"]["labelerWatch"]["completedAt"], 1_760_000_000);
        assert_eq!(json["sweeps"]["labelerWatch"]["swept"], 2);
    }

    #[tokio::test]
    async fn health_reflects_firehose_events_and_sweep_runs() {
        let state = test_state_with_admin_token().await;

        state
            .firehose
            .emit_identity("did:plc:health-test".to_string(), None)
            .await
            .unwrap();
        // A completed blob-GC pass shows up with its literal facts.
        state.sweeps.record(
            custos_core::sweep_status::names::BLOB_GC,
            custos_core::sweep_status::SweepRun {
                completed_at: 1_750_000_000,
                swept: 7,
                errors: 0,
            },
        );
        state.sweeps.record(
            custos_core::sweep_status::names::BLOB_MIRROR,
            custos_core::sweep_status::SweepRun {
                completed_at: 1_750_000_100,
                swept: 3,
                errors: 0,
            },
        );
        state.sweeps.record(
            custos_core::sweep_status::names::BLOB_SCRUB,
            custos_core::sweep_status::SweepRun {
                completed_at: 1_750_000_200,
                swept: 1,
                errors: 0,
            },
        );

        let router = app(state);
        let (status, json) = get_health(router, Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(json["firehose"]["currentSeq"], 1);
        assert_eq!(json["firehose"]["retainedEvents"], 1);
        // The event was just emitted, so the window is present and small.
        let window = json["firehose"]["backfillWindowSeconds"].as_i64().unwrap();
        assert!((0..60).contains(&window), "window was {window}");
        assert_eq!(json["sweeps"]["blobGc"]["completedAt"], 1_750_000_000);
        assert_eq!(json["sweeps"]["blobGc"]["swept"], 7);
        assert_eq!(json["sweeps"]["blobMirror"]["completedAt"], 1_750_000_100);
        assert_eq!(json["sweeps"]["blobMirror"]["swept"], 3);
        assert_eq!(json["sweeps"]["blobScrub"]["completedAt"], 1_750_000_200);
        assert_eq!(json["sweeps"]["blobScrub"]["swept"], 1);
        assert_eq!(json["sweeps"]["firehoseGc"], serde_json::Value::Null);
    }

    /// A pass that ran but skipped work must be distinguishable from a clean one. Blob GC
    /// excludes accounts whose reconcile failed, so its `completedAt` stays fresh while
    /// blobs go uncollected — `errors` is the only field that reports it.
    #[tokio::test]
    async fn health_reports_a_completed_sweep_that_skipped_work() {
        let state = test_state_with_admin_token().await;
        state.sweeps.record(
            custos_core::sweep_status::names::BLOB_GC,
            custos_core::sweep_status::SweepRun::now_with_errors(4, 2),
        );

        let router = app(state);
        let (status, json) = get_health(router, Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["sweeps"]["blobGc"]["swept"], 4);
        assert_eq!(
            json["sweeps"]["blobGc"]["errors"], 2,
            "a fresh completedAt with skipped accounts must still surface the errors"
        );
        assert!(
            json["sweeps"]["blobGc"]["completedAt"].as_i64().unwrap() > 0,
            "the pass did complete — staleness is not the signal here"
        );
    }

    /// The whole `sweeps` object against a fixed document: the field set is the operator-facing
    /// contract, so a sweep gaining or losing a slot (or the sovereign-session nonce sweep, which
    /// has none, appearing) fails here rather than in a client.
    #[tokio::test]
    async fn health_sweeps_document_is_stable() {
        let state = test_state_with_admin_token().await;
        let slots = [
            ("blob_gc", 1),
            ("blob_mirror", 2),
            ("blob_scrub", 3),
            ("firehose_gc", 4),
            ("account_reaper", 5),
            ("agent_claim_sweep", 6),
            ("admin_nonce_sweep", 7),
            ("sovereign_session_nonce_sweep", 8),
            ("space_jti_sweep", 9),
            ("space_oplog_sweep", 10),
            ("labeler_watch", 11),
            ("space_notify_retry_sweep", 12),
        ];
        for (name, swept) in slots {
            state.sweeps.record(
                name,
                custos_core::sweep_status::SweepRun {
                    completed_at: 1_700_000_000 + swept as i64,
                    swept,
                    errors: 0,
                },
            );
        }

        let (status, json) = get_health(app(state), Some("test-admin-token")).await;
        assert_eq!(status, StatusCode::OK);
        let entry = |at: i64, swept: u64| serde_json::json!({ "completedAt": 1_700_000_000 + at, "swept": swept, "errors": 0 });
        assert_eq!(
            json["sweeps"],
            serde_json::json!({
                "blobGc": entry(1, 1),
                "blobMirror": entry(2, 2),
                "blobScrub": entry(3, 3),
                "firehoseGc": entry(4, 4),
                "accountReaper": entry(5, 5),
                "agentClaimSweep": entry(6, 6),
                "adminNonceSweep": entry(7, 7),
                "spaceJtiSweep": entry(9, 9),
                "spaceOplogSweep": entry(10, 10),
                "labelerWatch": entry(11, 11),
                "spaceNotifyRetrySweep": entry(12, 12),
            })
        );
    }
}
