// pattern: Imperative Shell
//
// Gathers: admin credentials (master token or signed device request), the subject (an account or
//          one of its blobs) and requested `takedown` status from the request body
// Processes: admin auth → account: flip `taken_down_at` and emit an `#account` firehose event
//            reflecting the full resulting lifecycle on a real transition; blob: record or clear
//            the takedown, no event
// Returns: 200 OK with the resulting subject/takedown status; ApiError on failure

//! `POST /xrpc/com.atproto.admin.updateSubjectStatus` — apply or clear a takedown on an
//! account or on one of its blobs.
//!
//! `subject` is a `com.atproto.admin.defs#repoRef` or `#repoBlobRef`, `takedown` a
//! `#statusAttr`; record subjects and the `deactivated` field are unsupported. Admin-authed
//! via `require_admin_json`. A real account transition emits an `#account` firehose event
//! reflecting the account's full derived lifecycle — clearing a takedown is not necessarily
//! `active: true` when the account is also suspended or deactivated; an idempotent repeat is a
//! 200 no-op that emits nothing. The subject type is shared with `get_subject_status` via `admin_subject_defs`.
//!
//! A blob takedown covers one account's copy: `sync.getBlob` and the space `getBlob` then
//! answer as if the blob did not exist, while another account that owns the same bytes keeps
//! serving them. It emits no event, because the repo itself does not change.

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, Uri},
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};

use common::{ApiError, ApiResultExt, Did, ErrorCode};

use crate::app::AppState;
use crate::routes::admin_subject_defs::{AdminSubject, StatusAttrView};
use custos_core::auth::guards::{require_admin_json, AdminActor};
use custos_db::accounts::{set_account_takedown, TakedownStateChange};
use custos_db::admin_audit::{record_admin_audit_event, AdminAuditAction};
use custos_db::blobs::{set_blob_takedown, BlobTakedownChange};

/// `com.atproto.admin.defs#statusAttr`. `ref` (an optional free-text reason) is accepted by the
/// lexicon but ezpds has no column to persist it in, so it is parsed-and-discarded rather than
/// rejected — omitting it entirely would make a spec-conformant client's request a 422.
#[derive(Deserialize)]
struct StatusAttrInput {
    applied: bool,
}

#[derive(Deserialize)]
struct UpdateSubjectStatusBody {
    subject: AdminSubject,
    /// The only status dimension this endpoint writes. `deactivated` (the lexicon's other
    /// `StatusAttr` field) is intentionally unsupported here — self-service deactivation already
    /// has its own endpoint (`deactivateAccount`), and an admin-driven deactivation is not part
    /// of this issue's scope.
    takedown: Option<StatusAttrInput>,
}

#[derive(Serialize)]
pub struct UpdateSubjectStatusResponse {
    subject: AdminSubject,
    takedown: StatusAttrView,
}

/// POST /xrpc/com.atproto.admin.updateSubjectStatus
///
/// Apply or clear an account or blob takedown. Admin-authed: the master token **or** an active
/// companion-app device's signed request ([`require_admin_json`]). A taken-down account is
/// rejected by the repo-write gate and the public sync/login paths (`AccountLifecycle`), and a
/// real transition emits an `#account` firehose event so relays stop (or resume) serving the
/// repo — the event's `active`/`status` reflect the account's full derived lifecycle, since
/// clearing a takedown does not necessarily mean `active: true` if the account is also
/// suspended or deactivated. Idempotent: re-applying (or re-clearing) an already-applied (or
/// already-clear) takedown is a 200 no-op that emits nothing.
pub async fn update_subject_status(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<UpdateSubjectStatusResponse>, Response> {
    let actor = require_admin_json(method.as_str(), uri.path(), &headers, &body, &state).await?;

    // Lexicon input validation runs after auth (matching the reference PDS's order) and as a
    // plain call rather than the `LexiconInput` extractor, because the admin-device signature
    // above must verify over the raw body bytes.
    let validated = custos_core::lexicon::validate_procedure_body(
        "com.atproto.admin.updateSubjectStatus",
        &headers,
        &body,
    )
    .map_err(IntoResponse::into_response)?;
    let payload: UpdateSubjectStatusBody = serde_json::from_value(validated).map_err(|e| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            format!("invalid request body: {e}"),
        )
        .into_response()
    })?;

    let Some(takedown) = payload.takedown else {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "takedown is required (deactivated and record subjects are not supported)",
        )
        .into_response());
    };
    let applied = takedown.applied;
    let did = match &payload.subject {
        AdminSubject::Repo { did } => did.clone(),
        AdminSubject::Blob { did, cid, .. } => {
            update_blob_takedown(&state, &actor, did, cid, applied)
                .await
                .map_err(IntoResponse::into_response)?;
            return Ok(Json(UpdateSubjectStatusResponse {
                subject: payload.subject,
                takedown: StatusAttrView { applied },
            }));
        }
    };

    // Open a transaction so the status transition and its firehose `#account` event (if any)
    // commit atomically — see `deactivate_account.rs`. The sequencer lock is acquired *before*
    // the transaction, per `Firehose::lock_emit`'s lock/connection-ordering contract.
    let emit_guard = state.firehose.lock_emit().await;
    let mut tx = state.db.begin().await.map_err(|e| {
        {
            tracing::error!(error = %e, did = %did, "failed to open updateSubjectStatus transaction");
            ApiError::new(ErrorCode::InternalError, "failed to update account status")
        }
        .into_response()
    })?;

    match set_account_takedown(&mut tx, &did, applied)
        .await
        .map_err(IntoResponse::into_response)?
    {
        TakedownStateChange::NotFound => {
            tx.rollback().await.ok();
            return Err(
                ApiError::new(ErrorCode::NotFound, "subject account not found").into_response(),
            );
        }
        TakedownStateChange::Unchanged(lifecycle) => {
            tx.commit().await.map_err(|e| {
                {
                    tracing::error!(error = %e, did = %did, "failed to commit updateSubjectStatus (no-op) transaction");
                    ApiError::new(ErrorCode::InternalError, "failed to update account status")
                }.into_response()
            })?;
            tracing::debug!(
                did = %did,
                applied,
                status = ?lifecycle.as_status_str(),
                actor = %actor.as_log_str(),
                "updateSubjectStatus: takedown already at requested value; no event emitted"
            );
        }
        TakedownStateChange::Changed(lifecycle) => {
            let active = lifecycle.is_active();
            let status = lifecycle.as_status_str().map(str::to_string);
            let pending = emit_guard
                .stage_account(&mut tx, did.to_string(), active, status)
                .await
                .map_err(|e| {
                    {
                        tracing::error!(error = %e, did = %did, "failed to stage #account takedown event");
                        ApiError::new(ErrorCode::InternalError, "failed to update account status")
                    }
                    .into_response()
                })?;
            // Audit the transition atomically with it. Only real transitions are recorded —
            // the Unchanged arm above is a no-op the operator didn't change anything with.
            let audit_action = if applied {
                AdminAuditAction::AccountTakedown
            } else {
                AdminAuditAction::AccountRestore
            };
            let audit_detail = serde_json::json!({
                "resultingStatus": lifecycle.as_status_str().unwrap_or("active"),
            })
            .to_string();
            record_admin_audit_event(
                &mut *tx,
                actor.as_log_str().as_ref(),
                audit_action,
                Some(did.as_str()),
                "ok",
                Some(&audit_detail),
            )
            .await
            .map_err(IntoResponse::into_response)?;
            tx.commit().await.map_err(|e| {
                {
                    tracing::error!(error = %e, did = %did, "failed to commit updateSubjectStatus transaction");
                    ApiError::new(ErrorCode::InternalError, "failed to update account status")
                }
                .into_response()
            })?;
            pending.finish();
            tracing::info!(
                did = %did,
                applied,
                actor = %actor.as_log_str(),
                "account takedown status updated"
            );
        }
    }

    Ok(Json(UpdateSubjectStatusResponse {
        subject: payload.subject,
        takedown: StatusAttrView { applied },
    }))
}

/// Apply or clear one blob's takedown and audit a real transition in the same transaction.
async fn update_blob_takedown(
    state: &AppState,
    actor: &AdminActor,
    did: &Did,
    cid: &str,
    applied: bool,
) -> Result<(), ApiError> {
    const FAILED: &str = "failed to update blob status";
    let mut tx = state
        .db
        .begin()
        .await
        .or_internal_as("failed to open blob takedown transaction", FAILED)?;
    let change = set_blob_takedown(&mut tx, did, cid, applied)
        .await
        .or_internal_as("failed to write blob takedown", FAILED)?;
    match change {
        BlobTakedownChange::NotFound => {
            return Err(ApiError::new(ErrorCode::NotFound, "subject blob not found"));
        }
        BlobTakedownChange::Unchanged => return Ok(()),
        BlobTakedownChange::Changed => {}
    }
    let action = if applied {
        AdminAuditAction::BlobTakedown
    } else {
        AdminAuditAction::BlobRestore
    };
    let detail = serde_json::json!({ "cid": cid }).to_string();
    record_admin_audit_event(
        &mut *tx,
        actor.as_log_str().as_ref(),
        action,
        Some(did.as_str()),
        "ok",
        Some(&detail),
    )
    .await?;
    tx.commit()
        .await
        .or_internal_as("failed to commit blob takedown transaction", FAILED)?;
    tracing::info!(did = %did, cid, applied, actor = %actor.as_log_str(), "blob takedown status updated");
    Ok(())
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::app::app;
    use crate::routes::test_utils::{
        body_json, insert_account_with_email as insert_account, test_state_with_admin_token,
    };
    use custos_core::firehose::FirehoseEvent;

    fn request(body: &str, bearer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/xrpc/com.atproto.admin.updateSubjectStatus")
            .header("Content-Type", "application/json");
        if let Some(token) = bearer {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        builder.body(Body::from(body.to_string())).unwrap()
    }

    #[tokio::test]
    async fn applies_takedown_and_emits_firehose_event() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd1", "usstd1@example.com").await;
        let db = state.db.clone();
        let mut rx = state.firehose.subscribe();

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:usstd1"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["takedown"]["applied"], true);
        assert_eq!(json["subject"]["did"], "did:plc:usstd1");

        let taken_down_at: Option<String> =
            sqlx::query_scalar("SELECT taken_down_at FROM accounts WHERE did = ?")
                .bind("did:plc:usstd1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(taken_down_at.is_some());

        let FirehoseEvent::Account(event) = rx.try_recv().unwrap() else {
            panic!("expected an #account firehose event");
        };
        assert_eq!(event.did, "did:plc:usstd1");
        assert!(!event.active);
        assert_eq!(event.status.as_deref(), Some("takendown"));
    }

    #[tokio::test]
    async fn clears_takedown_and_emits_active_event() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd2", "usstd2@example.com").await;
        sqlx::query("UPDATE accounts SET taken_down_at = datetime('now') WHERE did = ?")
            .bind("did:plc:usstd2")
            .execute(&state.db)
            .await
            .unwrap();
        let mut rx = state.firehose.subscribe();

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:usstd2"},
            "takedown": {"applied": false},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["takedown"]["applied"], false);

        let FirehoseEvent::Account(event) = rx.try_recv().unwrap() else {
            panic!("expected an #account firehose event");
        };
        assert!(event.active);
        assert_eq!(event.status, None);
    }

    #[tokio::test]
    async fn reapplying_takedown_is_a_noop_without_a_second_event() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd3", "usstd3@example.com").await;
        let mut rx = state.firehose.subscribe();

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:usstd3"},
            "takedown": {"applied": true},
        })
        .to_string();
        let first = app(state.clone())
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert!(matches!(rx.try_recv(), Ok(FirehoseEvent::Account(_))));

        let second = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::OK);
        assert!(
            rx.try_recv().is_err(),
            "re-applying an already-applied takedown must not emit a second event"
        );
    }

    #[tokio::test]
    async fn missing_takedown_field_returns_400() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd4", "usstd4@example.com").await;

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:usstd4"},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn invalid_did_returns_400() {
        let state = test_state_with_admin_token().await;

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "not-a-did"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn wrong_subject_type_returns_400() {
        // subject.$type is a required discriminant — a strongRef-shaped (or merely
        // mistyped) subject must be rejected, not silently treated as a repoRef because it
        // happens to also carry a `did` field.
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd7", "usstd7@example.com").await;

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.repo.strongRef", "did": "did:plc:usstd7"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn subject_with_unknown_field_returns_400() {
        // deny_unknown_fields on AdminSubject: an extra field (e.g. a strongRef's `uri`/`cid`
        // smuggled alongside `did`) is rejected rather than silently ignored.
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd9", "usstd9@example.com").await;

        let body = serde_json::json!({
            "subject": {
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:usstd9",
                "uri": "at://did:plc:usstd9/app.bsky.feed.post/abc",
            },
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn missing_subject_type_returns_400() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd8", "usstd8@example.com").await;

        let body = serde_json::json!({
            "subject": {"did": "did:plc:usstd8"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn unknown_did_returns_404() {
        let state = test_state_with_admin_token().await;

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:usstdghost"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state)
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn without_admin_auth_returns_401() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:usstd5", "usstd5@example.com").await;

        let body = serde_json::json!({
            "subject": {"did": "did:plc:usstd5"},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state).oneshot(request(&body, None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// End-to-end over the real router: take one blob down, watch `sync.getBlob` and
    /// `getSubjectStatus` follow, then restore it.
    #[tokio::test]
    async fn blob_takedown_and_restore_round_trip() {
        const DID: &str = "did:plc:usstdblob";
        let mut state = test_state_with_admin_token().await;
        let dir = tempfile::tempdir().unwrap();
        let mut config = (*state.config).clone();
        config.data_dir = dir.path().to_path_buf();
        state.core.config = std::sync::Arc::new(config);
        insert_account(&state.db, DID, "usstdblob@example.com").await;
        let cid =
            custos_blobs::test_support::add_blob(&state, DID, b"bad", "2030-01-01 00:00:00").await;
        let mut rx = state.firehose.subscribe();

        let get = |uri: String| {
            let request = Request::builder()
                .uri(uri)
                .header("Authorization", "Bearer test-admin-token")
                .body(Body::empty())
                .unwrap();
            app(state.clone()).oneshot(request)
        };

        for (applied, blob_status) in [(true, StatusCode::NOT_FOUND), (false, StatusCode::OK)] {
            let body = serde_json::json!({
                "subject": {
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": DID,
                    "cid": cid,
                    "recordUri": format!("at://{DID}/app.bsky.feed.post/3jui7kd54zh2y"),
                },
                "takedown": {"applied": applied},
            });
            // The repeat is a no-op: 200, and no second audit row (counted below).
            for _ in 0..2 {
                let response = app(state.clone())
                    .oneshot(request(&body.to_string(), Some("test-admin-token")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(body_json(response).await, body, "the subject is echoed");
            }

            let blob = get(format!(
                "/xrpc/com.atproto.sync.getBlob?did={DID}&cid={cid}"
            ));
            assert_eq!(blob.await.unwrap().status(), blob_status);

            let status = get(format!(
                "/xrpc/com.atproto.admin.getSubjectStatus?did={DID}&blob={cid}"
            ));
            let status = body_json(status.await.unwrap()).await;
            assert_eq!(
                status,
                serde_json::json!({
                    "subject": {
                        "$type": "com.atproto.admin.defs#repoBlobRef",
                        "did": DID,
                        "cid": cid,
                    },
                    "takedown": {"applied": applied},
                })
            );
        }

        let unknown = custos_core::blob_store::compute_cid(b"never uploaded");
        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoBlobRef", "did": DID, "cid": unknown},
            "takedown": {"applied": true},
        });
        let response = app(state.clone())
            .oneshot(request(&body.to_string(), Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        assert!(rx.try_recv().is_err(), "a blob takedown emits no event");
        let audit: Vec<(String, String, String)> =
            sqlx::query_as("SELECT action, subject, detail FROM admin_audit_events ORDER BY rowid")
                .fetch_all(&state.db)
                .await
                .unwrap();
        let detail = serde_json::json!({ "cid": cid }).to_string();
        assert_eq!(
            audit,
            [
                ("blob_takedown".into(), DID.into(), detail.clone()),
                ("blob_restore".into(), DID.into(), detail),
            ]
        );
    }

    #[tokio::test]
    async fn takendown_account_is_rejected_from_repo_writes() {
        // End-to-end: after a takedown, the account's own repo-write gate now rejects it —
        // proving updateSubjectStatus wires into the same enforcement deactivateAccount uses.
        use crate::routes::test_utils::{
            access_jwt, delete_record_request, seed_account_with_repo, state_with_master_key,
        };

        let state = state_with_master_key().await;
        let did = "did:plc:usstd6".to_string();
        seed_account_with_repo(&state.db, &did).await;

        let mut config = (*state.config).clone();
        config.admin_token = Some(common::Sensitive("test-admin-token".to_string()));
        let state = crate::app::AppState {
            core: custos_core::CoreState {
                config: std::sync::Arc::new(config),
                ..state.core
            },
            ..state
        };

        let body = serde_json::json!({
            "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": did},
            "takedown": {"applied": true},
        })
        .to_string();
        let response = app(state.clone())
            .oneshot(request(&body, Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let token = access_jwt(&state.jwt_secret, &did);
        let write = delete_record_request(
            &did,
            "app.bsky.feed.post",
            "doesnotexist",
            serde_json::json!({}),
            Some(&token),
        );
        let write_response = app(state).oneshot(write).await.unwrap();
        assert_eq!(write_response.status(), StatusCode::FORBIDDEN);
    }
}
