// pattern: Imperative Shell
//
// Gathers: admin credentials (master token or signed device request), account DID (path),
//          DB pool + firehose via AppState
// Processes: admin auth → lifecycle check → build the head assertion → stage `#sync` + audit row
// Returns: JSON `{ did, rev, seq }` on success; ApiError on all failure paths

//! `POST /v1/admin/accounts/:id/resync` — operator repair for firehose consumers that
//! hold a wrong view of one repo.
//!
//! Emits one Sync v1.1 `#sync` event asserting the account's current repo head, so
//! relays and AppViews re-anchor to it and drop anything they indexed that the repo
//! never had. It changes nothing in the repo or the account.
//!
//! The `#sync` row and the `admin_audit_events` row commit in one transaction. The
//! sequencer lock is taken first and held across the lifecycle read, the head read, and
//! that transaction: every commit and every status transition stages its event under
//! the same lock, so the head cannot move and the status cannot change in between.
//!
//! Refusals, each emitting nothing and writing no audit row:
//! - unknown DID → 404, checked after auth so there is no DID-presence oracle;
//! - deactivated, suspended, or taken-down account → 409: a head assertion would
//!   contradict the `#account` status consumers hold. Activation emits its own `#sync`;
//! - no repo, or a head whose commit block cannot be read → 409: there is no head to
//!   assert.
//!
//! Not idempotent: every accepted call appends one `#sync` and one audit row.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, Uri};
use axum::Json;
use serde::Serialize;

use common::{ApiError, ApiResultExt, ErrorCode};

use crate::app::AppState;
use crate::repo_rev::build_head_sync;
use custos_core::auth::guards::require_admin;
use custos_db::accounts::{account_lifecycle, AccountLifecycle};
use custos_db::admin_audit::{record_admin_audit_event, AdminAuditAction};

#[derive(Serialize)]
pub struct ResyncRepoResponse {
    did: common::Did,
    /// The revision of the head the `#sync` asserts.
    rev: String,
    /// The firehose sequence number of the emitted `#sync`.
    seq: u64,
}

pub async fn resync_account_repo(
    State(state): State<AppState>,
    Path(did): Path<common::Did>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ResyncRepoResponse>, ApiError> {
    let actor = require_admin(method.as_str(), uri.path(), &headers, &body, &state).await?;

    // Before any read, and before the transaction: see the module doc and `Firehose::lock_emit`.
    let emit_guard = state.firehose.lock_emit().await;

    match account_lifecycle(&state.db, &did).await? {
        None => return Err(ApiError::new(ErrorCode::NotFound, "account not found")),
        Some(AccountLifecycle::Active) => {}
        Some(_) => {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "account is not active; a #sync would contradict its status",
            ))
        }
    }
    let Some(sync) = build_head_sync(&state, &did).await else {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "account has no readable repo head to assert",
        ));
    };
    let rev = sync.rev.clone();

    const CONTEXT: &str = "failed to emit operator #sync";
    const MESSAGE: &str = "failed to resync repo";
    let mut tx = state.db.begin().await.or_internal_as(CONTEXT, MESSAGE)?;
    let pending = emit_guard
        .stage_sync(&mut tx, sync)
        .await
        .or_internal_as(CONTEXT, MESSAGE)?;
    record_admin_audit_event(
        &mut *tx,
        actor.as_log_str().as_ref(),
        AdminAuditAction::RepoResynced,
        Some(&did),
        "ok",
        Some(&serde_json::json!({ "rev": rev }).to_string()),
    )
    .await?;
    tx.commit().await.or_internal_as(CONTEXT, MESSAGE)?;
    let seq = pending.finish();

    tracing::info!(did = %did, rev, seq, actor = %actor.as_log_str(), "#sync emitted by operator");
    Ok(Json(ResyncRepoResponse { did, rev, seq }))
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{self, Request, StatusCode};
    use tower::ServiceExt;

    use crate::app::app;
    use crate::routes::test_utils::{
        body_json, insert_account_with_email, seed_account_with_repo, test_state_with_admin_token,
    };
    use custos_core::firehose::FirehoseEvent;

    const ADMIN: &str = "test-admin-token";
    const DID: &str = "did:plc:resyncaaaaaaaaaaaaaaaaaaa";

    fn post_resync(did: &str, token: Option<&str>) -> Request<Body> {
        let mut b = Request::builder()
            .method(http::Method::POST)
            .uri(format!("/v1/admin/accounts/{did}/resync"));
        if let Some(t) = token {
            b = b.header("Authorization", format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    }

    async fn count(db: &sqlx::SqlitePool, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(db).await.unwrap()
    }

    /// Nothing emitted, nothing audited.
    async fn assert_no_effect(state: &crate::app::AppState) {
        assert_eq!(count(&state.db, "SELECT COUNT(*) FROM repo_seq").await, 0);
        assert_eq!(
            count(&state.db, "SELECT COUNT(*) FROM admin_audit_events").await,
            0
        );
    }

    #[tokio::test]
    async fn emits_one_sync_for_the_head_and_audits_it() {
        let state = test_state_with_admin_token().await;
        seed_account_with_repo(&state.db, DID).await;
        let (head, rev): (String, String) =
            sqlx::query_as("SELECT repo_root_cid, repo_rev FROM accounts WHERE did = ?")
                .bind(DID)
                .fetch_one(&state.db)
                .await
                .unwrap();
        let mut rx = state.firehose.subscribe();

        let response = app(state.clone())
            .oneshot(post_resync(DID, Some(ADMIN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["did"], DID);
        assert_eq!(json["rev"], rev);
        let seq = json["seq"].as_u64().unwrap();

        let rows: Vec<(i64, String, String)> =
            sqlx::query_as("SELECT seq, did, event_type FROM repo_seq")
                .fetch_all(&state.db)
                .await
                .unwrap();
        assert_eq!(
            rows,
            vec![(seq as i64, DID.to_string(), "sync".to_string())]
        );

        let FirehoseEvent::Sync(sync) = rx.try_recv().unwrap() else {
            panic!("expected a #sync event");
        };
        assert_eq!((sync.seq, sync.did.as_str(), &sync.rev), (seq, DID, &rev));
        let car = atrium_repo::blockstore::CarStore::open(std::io::Cursor::new(&sync.blocks))
            .await
            .expect("#sync blocks must be a valid CAR");
        assert_eq!(car.roots().next().unwrap().to_string(), head);
        assert!(rx.try_recv().is_err(), "exactly one event");

        type AuditRow = (String, String, Option<String>, String, Option<String>);
        let audit: Vec<AuditRow> = sqlx::query_as(
            "SELECT actor, action, subject, outcome, detail FROM admin_audit_events",
        )
        .fetch_all(&state.db)
        .await
        .unwrap();
        assert_eq!(
            audit,
            vec![(
                "master-token".to_string(),
                "repo_resynced".to_string(),
                Some(DID.to_string()),
                "ok".to_string(),
                Some(format!(r#"{{"rev":"{rev}"}}"#)),
            )]
        );
    }

    #[tokio::test]
    async fn rejects_a_caller_without_admin_auth() {
        let state = test_state_with_admin_token().await;
        seed_account_with_repo(&state.db, DID).await;
        for token in [None, Some("wrong-token")] {
            let response = app(state.clone())
                .oneshot(post_resync(DID, token))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        assert_no_effect(&state).await;
    }

    #[tokio::test]
    async fn unknown_account_is_404() {
        let state = test_state_with_admin_token().await;
        let response = app(state.clone())
            .oneshot(post_resync(DID, Some(ADMIN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_no_effect(&state).await;
    }

    #[tokio::test]
    async fn account_without_a_repo_is_refused() {
        let state = test_state_with_admin_token().await;
        insert_account_with_email(&state.db, DID, "norepo@example.com").await;
        let response = app(state.clone())
            .oneshot(post_resync(DID, Some(ADMIN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_no_effect(&state).await;
    }

    #[tokio::test]
    async fn inactive_account_is_refused() {
        for column in ["deactivated_at", "suspended_at", "taken_down_at"] {
            let state = test_state_with_admin_token().await;
            seed_account_with_repo(&state.db, DID).await;
            sqlx::query(&format!(
                "UPDATE accounts SET {column} = datetime('now') WHERE did = ?"
            ))
            .bind(DID)
            .execute(&state.db)
            .await
            .unwrap();
            let response = app(state.clone())
                .oneshot(post_resync(DID, Some(ADMIN)))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{column}");
            assert_no_effect(&state).await;
        }
    }
}
