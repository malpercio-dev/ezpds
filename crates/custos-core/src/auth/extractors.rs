// pattern: Imperative Shell

//! The single authoritative access-token authentication path.
//!
//! `authenticate_access(headers, method, uri, state)` authenticates an access-token request end
//! to end: extract the token under either the `Bearer` or `DPoP` scheme (RFC 9449 §7.1), verify
//! it, refuse a refresh-scoped token, enforce the scheme ↔ `cnf.jkt` binding rules in both
//! directions, and — when a DPoP proof is present — validate that proof against the request
//! `method`/`uri` (its `htm`/`htu`). The `AuthenticatedUser` axum extractor is a thin wrapper
//! over it.
//!
//! Refusing the refresh scope here is what makes it safe for a route to take an
//! `AuthenticatedUser` and check nothing further: the per-route `AuthScope` checks separate a
//! full-access session from an app password, and a route that needs no such separation used to
//! admit a refresh token by saying nothing at all.
//!
//! Two callers bypass the extractor and call `authenticate_access` directly, so their binding
//! enforcement can never drift from the extractor's: the repo-write handlers
//! (`createRecord`/`putRecord`/`deleteRecord`/`applyWrites`), which resolve and open the target
//! repo around the auth check and so can't use the extractor, and
//! `guards::authenticate_account_owner`'s access-token arm. On every one of these paths a
//! DPoP-bound token (`cnf.jkt` present) presented as plain `Bearer` with no proof is rejected,
//! closing the binding-downgrade surface.
//!
//! The compiler holds this contract: `auth::jwt::verify_access_token` is `pub(super)`, so no
//! code outside `auth` can verify an access token except through this seam, and its two
//! per-algorithm verifiers are private to `jwt`.

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{request::Parts, HeaderMap, Method, Uri},
};
use common::ApiError;

use crate::CoreState;

use common::ErrorCode;

use super::bearer::{extract_access_token, AuthScheme};
use super::dpop::validate_dpop;
use super::jwt::{parse_scope, verify_access_token, AuthScope};

/// Axum extractor that validates a Bearer (or DPoP-bound) JWT and yields the
/// authenticated caller's DID and scope.
///
/// **Guarantee:** `scope` is never [`AuthScope::Refresh`]. [`authenticate_access`], the only
/// constructor, rejects a refresh token outright (a refresh token is spendable only at
/// `refreshSession`/`deleteSession`, which verify it through `jwt::verify_refresh_token`). So a
/// handler holding an `AuthenticatedUser` needs no `is_access()` re-check; it only chooses between
/// full [`AuthScope::Access`] and the app-password scopes.
///
/// Extract this in any handler that requires authentication:
/// ```rust,ignore
/// async fn my_handler(user: AuthenticatedUser) -> impl IntoResponse { ... }
/// ```
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub did: common::Did,
    pub scope: AuthScope,
    /// Raw `scope` claim. OAuth tokens carry the granular grant here; legacy
    /// session/app-password tokens carry their `com.atproto.*` scope string.
    pub scope_claim: String,
    /// Agent registration id, present only when this token was derived from an auth.md agent
    /// `identity_assertion`. `Some(_)` marks the caller as an agent; ordinary session/OAuth tokens
    /// carry `None`.
    pub registration_id: Option<String>,
    /// The app-password personal-details grant (ADR-0033), from the token's `personal_details`
    /// claim. Only ever `true` on an app-password token whose credential was minted with the
    /// grant; gates ask [`Self::can_manage_personal_details`], never this field directly.
    pub personal_details: bool,
}

impl AuthenticatedUser {
    /// Whether this caller may read and write the full-access-only preference types
    /// (`routes/preference_scope.rs`): full access always may; an app-password caller only
    /// with the mint-time personal-details grant (ADR-0033).
    pub fn can_manage_personal_details(&self) -> bool {
        self.scope == crate::auth::jwt::AuthScope::Access || self.personal_details
    }

    /// Whether this caller is an auth.md agent (its token carries a `registration_id`).
    pub fn is_agent(&self) -> bool {
        self.registration_id.is_some()
    }

    /// Reject an agent-derived caller from a route reserved for the account holder's own full
    /// session. Agent tokens map to [`AuthScope::Access`] for coarse admission, so a route that
    /// gates on `AuthScope::Access` alone (with no granular `require_*` mapping — e.g. app-password
    /// management) would otherwise admit an agent; this closes that gap. Ordinary session/OAuth
    /// callers are unaffected.
    pub fn require_not_agent(&self) -> Result<(), ApiError> {
        if self.is_agent() {
            return Err(ApiError::new(
                ErrorCode::InsufficientScope,
                "this operation is not available to agent-derived credentials",
            ));
        }
        Ok(())
    }
}

/// Authenticate an access-token request end to end and yield the same [`AuthenticatedUser`]
/// the extractor produces.
///
/// This is the single authoritative access-auth path: extract the token under either the
/// `Bearer` or `DPoP` scheme (RFC 9449 §7.1), verify it, enforce the scheme ↔ `cnf.jkt`
/// binding rules in both directions, and — when a DPoP proof is present — validate that proof
/// against the request `method` and `uri` (its `htm`/`htu`).
///
/// The [`AuthenticatedUser`] extractor is a thin wrapper over this function. The repo-write
/// handlers (`createRecord`/`putRecord`/`deleteRecord`/`applyWrites`) authenticate by calling it
/// directly rather than via the extractor — they must resolve the target repo's DID and open it
/// around the auth check — so their scheme/binding enforcement can never drift from the
/// extractor's. In particular, a DPoP-bound token (`cnf.jkt` present) presented as plain `Bearer`
/// with no proof is rejected here, closing the binding-downgrade surface on repo writes.
pub fn authenticate_access(
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    state: &CoreState,
) -> Result<AuthenticatedUser, ApiError> {
    // 1. Extract the access token from the Authorization header. Both schemes are accepted here
    //    (RFC 9449 §7.1): a DPoP-bound OAuth token arrives as `Authorization: DPoP <token>`, a
    //    plain session/agent token as `Authorization: Bearer <token>`. Scheme ↔ binding
    //    consistency is enforced below, after the token's claims are decoded.
    let (scheme, token_str) = extract_access_token(headers)?;

    // 2. Detect the DPoP header before decoding the access token.
    //    RFC 9449 §11.1: reject if multiple DPoP headers are present — a
    //    header-prepending proxy could inject a forged proof as the first value.
    if headers.get_all("DPoP").iter().count() > 1 {
        return Err(ApiError::new(
            ErrorCode::InvalidToken,
            "multiple DPoP headers are not permitted",
        ));
    }
    let dpop_value = headers
        .get("DPoP")
        .and_then(|v| {
            v.to_str()
                .inspect_err(|_| {
                    tracing::warn!("DPoP header contains non-UTF-8 bytes; treating as absent");
                })
                .ok()
        })
        .map(str::to_owned);
    let has_dpop = dpop_value.is_some();

    // 3. Decode and verify the access token (HS256 or ES256).
    let claims = verify_access_token(token_str, state)?;

    // 4. Enforce DPoP binding and scheme ↔ binding consistency (RFC 9449 §7.1).
    //    The authorization scheme *declares* the token's binding regime, so a
    //    mismatch in either direction is rejected rather than downgraded:
    //    * `cnf` present but no `jkt` → explicit rejection: a future cnf variant
    //      (e.g. `x5t#S256` for cert binding) could be silently downgraded to plain
    //      Bearer if we only check `jkt.is_some()`.
    //    * `cnf.jkt` present but no DPoP header → downgrade attack; reject.
    //    * `cnf.jkt` present but presented as `Bearer` → a bound token used
    //      without declaring its binding (matches the reference PDS rejection).
    //    * `DPoP` scheme but an unbound token → the client claims
    //      proof-of-possession the token doesn't carry; reject.
    if let Some(cnf) = &claims.cnf {
        if cnf.jkt.is_none() {
            return Err(ApiError::new(
                ErrorCode::InvalidToken,
                "access token cnf present without jkt binding",
            ));
        }
        if !has_dpop {
            return Err(ApiError::new(
                ErrorCode::InvalidToken,
                "DPoP-bound token requires a DPoP proof header",
            ));
        }
        if scheme != AuthScheme::Dpop {
            return Err(ApiError::new(
                ErrorCode::InvalidToken,
                "DPoP-bound token must use the DPoP authorization scheme",
            ));
        }
    } else if scheme == AuthScheme::Dpop {
        return Err(ApiError::new(
            ErrorCode::InvalidToken,
            "DPoP authorization scheme requires a DPoP-bound access token",
        ));
    }

    // 5. Resolve the scope, and refuse a refresh-scoped token outright. A refresh token is a
    //    credential for exactly one endpoint — `refreshSession`, plus `deleteSession`, which
    //    exists to spend one — and both verify it through `jwt::verify_refresh_token`, never
    //    here. Admitting one as an access token would leave every route that does not itself
    //    re-check the scope open to a credential that is meant only to mint new ones.
    let scope = parse_scope(&claims.scope)?;
    if scope == AuthScope::Refresh {
        return Err(ApiError::new(
            ErrorCode::InvalidToken,
            "access token required",
        ));
    }

    // 6. DPoP proof validation — only when the DPoP header is present.
    if let Some(dpop_token) = dpop_value.as_deref() {
        validate_dpop(
            dpop_token,
            method,
            uri,
            state.config.issuer(),
            claims.cnf.as_ref().and_then(|c| c.jkt.as_deref()),
            token_str,
            &state.dpop_nonces,
        )?;
    }

    let did = common::Did::parse(claims.sub)
        .map_err(|_| ApiError::new(ErrorCode::InvalidToken, "access token subject is not a DID"))?;

    Ok(AuthenticatedUser {
        did,
        scope,
        scope_claim: claims.scope,
        registration_id: claims.registration_id,
        personal_details: claims.personal_details,
    })
}

impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
    CoreState: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        authenticate_access(
            &parts.headers,
            &parts.method,
            &parts.uri,
            &CoreState::from_ref(state),
        )
    }
}

/// Test-only: authenticate `token` as a plain `Bearer` GET through [`authenticate_access`], so
/// tests outside `auth` check an issued token against the real seam instead of a raw verifier.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)] // test tokens are ASCII JWTs, so the header value always parses
pub fn authenticate_bearer(token: &str, state: &CoreState) -> Result<AuthenticatedUser, ApiError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("valid header value"),
    );
    authenticate_access(&headers, &Method::GET, &Uri::from_static("/"), state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(registration_id: Option<&str>) -> AuthenticatedUser {
        AuthenticatedUser {
            did: common::Did::parse("did:plc:test000000000000000").unwrap(),
            scope: AuthScope::Access,
            scope_claim: "atproto repo:*?action=create&action=update".to_string(),
            registration_id: registration_id.map(str::to_string),
            personal_details: false,
        }
    }

    #[test]
    fn require_not_agent_rejects_agent_and_allows_others() {
        // An agent-derived caller (registration_id present) is refused with InsufficientScope (403).
        let err = user(Some("reg_1")).require_not_agent().unwrap_err();
        assert_eq!(err.status_code(), 403);
        // An ordinary session/OAuth caller passes.
        assert!(user(None).require_not_agent().is_ok());
    }

    #[test]
    fn is_agent_reflects_registration_id_presence() {
        assert!(user(Some("reg_1")).is_agent());
        assert!(!user(None).is_agent());
    }
}
