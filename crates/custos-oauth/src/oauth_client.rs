// pattern: Imperative Shell

//! Resolving a `client_id` to its metadata document, shared by `/oauth/par`, the plain connector
//! request `/oauth/authorize` admits, and the token endpoint (routes may not import one another).
//!
//! A URL client_id's document is cached in `oauth_clients`, but the client owns it and changes
//! it: a public client turning confidential (`token_endpoint_auth_method` none to
//! private_key_jwt) or rotating its inline `jwks`. A copy older than
//! [`CLIENT_METADATA_TTL_SECS`] is re-fetched on its next use. If that fetch fails the cached copy
//! still answers, so an outage at the client's host does not end sessions that were working.
//! Seeded rows carry no fetch time and are never re-fetched.

use custos_core::CoreState;
use custos_db::oauth::{get_oauth_client, upsert_oauth_client, OAuthClientRow};

/// How long a fetched client metadata document is used before the next use re-fetches it.
/// The reference provider caches client metadata for the same order of time.
pub(crate) const CLIENT_METADATA_TTL_SECS: i64 = 600;

fn is_stale(row: &OAuthClientRow) -> bool {
    row.fetched_age_secs
        .is_some_and(|age| age >= CLIENT_METADATA_TTL_SECS)
}

/// Fetch a URL client_id's metadata document through the SSRF-hardened client.
async fn fetch_client_metadata(state: &CoreState, client_id: &str) -> Result<String, String> {
    // The fetched URL is caller-supplied (the client_id itself), so it must go through
    // the SSRF-hardened client, not the plain one used for trusted admin-configured
    // upstreams; `resolve_client_metadata` takes a `HardenedClient`, so no other compiles.
    custos_core::auth::oauth_client_resolution::resolve_client_metadata(
        &state.hardened_http_client,
        client_id,
    )
    .await
    .map_err(|e| e.to_string())
}

/// Why a `client_id` could not be resolved to a metadata document.
pub(super) enum ClientResolveError {
    /// The database failed; already logged.
    Db,
    /// Not a registered client and not a URL to resolve.
    NotRegistered,
    /// The URL client_id's document could not be fetched or is not valid. Carries the reason.
    Resolution(String),
}

/// A client's metadata document, and whether it still needs caching.
pub(super) struct ResolvedClient {
    pub metadata_json: String,
    freshly_fetched: bool,
}

impl ResolvedClient {
    /// Cache a freshly fetched document so the authorize and token endpoints' lookups find it.
    /// Call only once the whole request has validated, so a rejected request plants no row.
    pub(super) async fn cache(
        &self,
        state: &CoreState,
        client_id: &str,
    ) -> Result<(), sqlx::Error> {
        if self.freshly_fetched {
            upsert_oauth_client(&state.db, client_id, &self.metadata_json).await?;
        }
        Ok(())
    }
}

/// Look up the client: registered/cached rows first; on a miss, a URL-shaped client_id is
/// resolved by fetching its metadata document (ATProto OAuth — client_id IS the metadata URL).
/// A cached copy past its TTL is re-fetched; the caller caches the new copy with
/// [`ResolvedClient::cache`] once the request validates.
pub(super) async fn resolve_client(
    state: &CoreState,
    client_id: &str,
) -> Result<ResolvedClient, ClientResolveError> {
    match get_oauth_client(&state.db, client_id).await {
        Ok(Some(row)) if is_stale(&row) => match fetch_client_metadata(state, client_id).await {
            Ok(metadata_json) => Ok(ResolvedClient {
                metadata_json,
                freshly_fetched: true,
            }),
            Err(e) => {
                tracing::warn!(client_id = %client_id, error = %e, "re-fetching stale client metadata failed; using the cached copy");
                Ok(ResolvedClient {
                    metadata_json: row.client_metadata,
                    freshly_fetched: false,
                })
            }
        },
        Ok(Some(row)) => Ok(ResolvedClient {
            metadata_json: row.client_metadata,
            freshly_fetched: false,
        }),
        Ok(None) if client_id.starts_with("https://") || client_id.starts_with("http://") => {
            fetch_client_metadata(state, client_id)
                .await
                .map(|metadata_json| ResolvedClient {
                    metadata_json,
                    freshly_fetched: true,
                })
                .map_err(|e| {
                    tracing::info!(client_id = %client_id, error = %e, "URL client_id resolution failed");
                    ClientResolveError::Resolution(e)
                })
        }
        Ok(None) => Err(ClientResolveError::NotRegistered),
        Err(e) => {
            tracing::error!(error = %e, "db error looking up OAuth client");
            Err(ClientResolveError::Db)
        }
    }
}

/// The metadata document of a client that already holds a grant, for the token endpoint.
///
/// Returns the cached copy, re-fetched and re-cached first when past its TTL (the cached copy
/// answers if that fetch fails). `None` for a client with no row. Never fetches an unknown
/// client: only an authorization request creates a row.
pub(crate) async fn current_client_metadata(
    state: &CoreState,
    client_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let Some(row) = get_oauth_client(&state.db, client_id).await? else {
        return Ok(None);
    };
    if !is_stale(&row) {
        return Ok(Some(row.client_metadata));
    }
    match fetch_client_metadata(state, client_id).await {
        Ok(fresh) => {
            upsert_oauth_client(&state.db, client_id, &fresh).await?;
            Ok(Some(fresh))
        }
        Err(e) => {
            tracing::warn!(client_id = %client_id, error = %e, "re-fetching stale client metadata failed; using the cached copy");
            Ok(Some(row.client_metadata))
        }
    }
}
