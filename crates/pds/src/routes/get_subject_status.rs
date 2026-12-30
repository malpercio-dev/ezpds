// pattern: Imperative Shell
//
// Gathers: admin credentials (master token or signed device request), the subject DID and,
//          for a blob, its CID
// Processes: admin auth → read the account's current lifecycle or the blob's takedown
// Returns: 200 OK with the subject/takedown status; ApiError on failure

//! `GET /xrpc/com.atproto.admin.getSubjectStatus` — report whether an account, or
//! one of its blobs, is taken down.
//!
//! `did` alone names the account; `did` + `blob` (a CID) names a blob. Record subjects are not
//! supported. Admin-authed via `require_admin`. An invalid DID → 400; an unknown account or
//! blob → 404. A taken-down blob is still reported after its bytes are garbage-collected. The
//! subject type is shared with `update_subject_status` via `admin_subject_defs`.

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, Method, Uri},
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};

use common::{ApiError, ApiResultExt, Did, ErrorCode};

use crate::app::AppState;
use crate::routes::admin_subject_defs::{AdminSubject, StatusAttrView};
use custos_core::auth::guards::require_admin;
use custos_db::accounts::{get_repo_status, AccountLifecycle};
use custos_db::blobs::blob_takedown_status;

#[derive(Deserialize)]
pub struct GetSubjectStatusParams {
    did: String,
    /// CID of one of the account's blobs. Absent for the account itself.
    blob: Option<String>,
}

#[derive(Serialize)]
pub struct GetSubjectStatusResponse {
    subject: AdminSubject,
    takedown: StatusAttrView,
}

/// GET /xrpc/com.atproto.admin.getSubjectStatus?did=<did>[&blob=<cid>]
///
/// Report an account's or blob's current takedown status. Admin-authed: the master token **or**
/// an active companion-app device's signed request ([`require_admin`]).
pub async fn get_subject_status(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<GetSubjectStatusParams>,
    body: Bytes,
) -> Result<Json<GetSubjectStatusResponse>, Response> {
    require_admin(method.as_str(), uri.path(), &headers, &body, &state)
        .await
        .map_err(IntoResponse::into_response)?;

    let did = Did::parse(params.did).map_err(|_| {
        ApiError::new(ErrorCode::InvalidRequest, "did is not a valid DID").into_response()
    })?;

    if let Some(cid) = params.blob {
        let applied = blob_takedown_status(&state.db, &did, &cid)
            .await
            .or_internal_as(
                "failed to query blob takedown",
                "failed to get subject status",
            )
            .and_then(|status| {
                status.ok_or_else(|| ApiError::new(ErrorCode::NotFound, "subject blob not found"))
            })
            .map_err(IntoResponse::into_response)?;
        return Ok(Json(GetSubjectStatusResponse {
            subject: AdminSubject::Blob {
                did,
                cid,
                record_uri: None,
            },
            takedown: StatusAttrView { applied },
        }));
    }

    let row = get_repo_status(&state.db, &did)
        .await
        .map_err(|e| {
            {
                tracing::error!(error = %e, did = %did, "failed to query subject status");
                ApiError::new(ErrorCode::InternalError, "failed to get subject status")
            }
            .into_response()
        })?
        .ok_or_else(|| {
            ApiError::new(ErrorCode::NotFound, "subject account not found").into_response()
        })?;

    Ok(Json(GetSubjectStatusResponse {
        subject: AdminSubject::Repo { did },
        takedown: StatusAttrView {
            applied: matches!(row.lifecycle, AccountLifecycle::TakenDown),
        },
    }))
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

    fn request(did: &str, bearer: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method("GET").uri(format!(
            "/xrpc/com.atproto.admin.getSubjectStatus?did={did}"
        ));
        if let Some(token) = bearer {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn reports_not_applied_for_active_account() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:gsstd1", "gsstd1@example.com").await;

        let response = app(state)
            .oneshot(request("did:plc:gsstd1", Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["subject"]["did"], "did:plc:gsstd1");
        assert_eq!(json["takedown"]["applied"], false);
    }

    #[tokio::test]
    async fn reports_applied_for_takendown_account() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:gsstd2", "gsstd2@example.com").await;
        sqlx::query("UPDATE accounts SET taken_down_at = datetime('now') WHERE did = ?")
            .bind("did:plc:gsstd2")
            .execute(&state.db)
            .await
            .unwrap();

        let response = app(state)
            .oneshot(request("did:plc:gsstd2", Some("test-admin-token")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["takedown"]["applied"], true);
    }

    // Unknown-DID → 404 is covered by contract_tests::unknown_did_returns_404's
    // UNKNOWN_DID_ROUTES table.

    #[tokio::test]
    async fn without_admin_auth_returns_401() {
        let state = test_state_with_admin_token().await;
        insert_account(&state.db, "did:plc:gsstd3", "gsstd3@example.com").await;

        let response = app(state)
            .oneshot(request("did:plc:gsstd3", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
