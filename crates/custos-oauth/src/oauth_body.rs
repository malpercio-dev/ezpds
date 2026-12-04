// pattern: Imperative Shell
//
// Gathers: the request's Content-Type and body
// Processes: decodes the body as JSON or as a form, by Content-Type
// Returns: the decoded parameters, or an RFC 6749 §5.2 `invalid_request` JSON error

//! The request-body extractor for the PAR, token, and revocation endpoints.
//!
//! The RFCs define these bodies as `application/x-www-form-urlencoded`. The reference atproto
//! authorization server also accepts `application/json`, and some clients (atcute's browser
//! client) send only that. A body that is neither is refused in the OAuth JSON error shape,
//! because clients parse every response from these endpoints as JSON.

use axum::{
    extract::{FromRequest, Request},
    http::header::CONTENT_TYPE,
    Form, Json,
};
use serde::de::DeserializeOwned;

use crate::oauth_errors::OAuthTokenError;

pub(super) struct FormOrJson<T>(pub T);

impl<T, S> FromRequest<S> for FormOrJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = OAuthTokenError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let is_json = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
        // Fixed description: the extractor's own message can quote the body.
        let reject = || {
            OAuthTokenError::new(
                "invalid_request",
                "request body must be well-formed application/x-www-form-urlencoded or application/json",
            )
        };
        if is_json {
            Json::<T>::from_request(req, state)
                .await
                .map(|Json(v)| Self(v))
                .map_err(|_| reject())
        } else {
            Form::<T>::from_request(req, state)
                .await
                .map(|Form(v)| Self(v))
                .map_err(|_| reject())
        }
    }
}
