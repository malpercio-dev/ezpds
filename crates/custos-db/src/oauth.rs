// pattern: Imperative Shell

//! Storage adapter for OAuth server-side state: the client registry
//! (register/upsert/get), authorization codes, the persistent ES256 signing key,
//! DPoP-bound refresh tokens, and PAR requests — plus the expiry-cleanup sweeps for
//! codes, tokens, and PAR rows.

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

/// A registered OAuth client row from the `oauth_clients` table.
///
/// `client_metadata` is stored as a raw JSON string (RFC 7591 client metadata).
/// Callers are responsible for serializing/deserializing the JSON.
pub struct OAuthClientRow {
    // client_id is redundant with the lookup key at every handler call site (kept so a
    // row is self-describing; read by tests), same posture as created_at below.
    #[allow(dead_code)]
    pub client_id: String,
    pub client_metadata: String,
    // created_at is unread by handlers (kept for audit value: admin listing, DCR).
    #[allow(dead_code)]
    pub created_at: String,
    /// Seconds since the metadata document was last fetched from the client's URL. `None`
    /// for a pinned row (seeded or a test fixture), which is never re-fetched.
    pub fetched_age_secs: Option<i64>,
}

/// Subset of RFC 7591 client metadata fields used by the authorization and PAR endpoints.
///
/// Deserialized from `OAuthClientRow::client_metadata` (a raw JSON string) by the
/// authorization and PAR handlers.
#[derive(Deserialize, Default)]
pub struct ClientMetadata {
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
    /// `none` (public) or `private_key_jwt` (confidential). Absent = `none`.
    pub token_endpoint_auth_method: Option<String>,
    /// Inline JWK set for `private_key_jwt` assertion verification. Kept as raw JSON here;
    /// the token endpoint's client-auth module parses it.
    pub jwks: Option<serde_json::Value>,
    /// JWK-set URL alternative to `jwks` (client-controlled — the consumer policy-checks
    /// and fetches it with the SSRF-hardened client).
    pub jwks_uri: Option<String>,
}

/// Register a new OAuth client.
///
/// `client_id` is an HTTPS URL (the client's metadata document URL per AT Protocol OAuth spec).
/// `client_metadata` is a JSON string conforming to RFC 7591 client metadata.
///
/// Returns `sqlx::Error` on failure. Callers should use `crate::is_unique_violation`
/// to detect duplicate `client_id` conflicts.
///
/// No handler registers clients dynamically (RFC 7591) — production rows come from
/// `upsert_oauth_client` on a URL-`client_id` cache miss. This direct insert seeds fixture
/// clients for `pds`'s route tests, through the `test-support` feature.
#[cfg(any(test, feature = "test-support"))]
pub async fn register_oauth_client(
    pool: &SqlitePool,
    client_id: &str,
    client_metadata: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_metadata, created_at) \
         VALUES (?, ?, datetime('now'))",
    )
    .bind(client_id)
    .bind(client_metadata)
    .execute(pool)
    .await?;
    Ok(())
}

/// Insert or refresh a resolved OAuth client's metadata (the URL-client_id cache).
///
/// Unlike [`register_oauth_client`], a conflict on `client_id` replaces the stored
/// metadata instead of failing: the row is a cache of a document the client controls,
/// and two concurrent PARs resolving the same client must not race into a 500. Stamps
/// `fetched_at`, which starts the copy's TTL.
pub async fn upsert_oauth_client(
    pool: &SqlitePool,
    client_id: &str,
    client_metadata: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_metadata, created_at, fetched_at) \
         VALUES (?, ?, datetime('now'), datetime('now')) \
         ON CONFLICT(client_id) DO UPDATE SET client_metadata = excluded.client_metadata, \
         fetched_at = datetime('now')",
    )
    .bind(client_id)
    .bind(client_metadata)
    .execute(pool)
    .await?;
    Ok(())
}

/// Look up a registered OAuth client by `client_id`. Returns `None` if not found.
pub async fn get_oauth_client(
    pool: &SqlitePool,
    client_id: &str,
) -> Result<Option<OAuthClientRow>, sqlx::Error> {
    let row: Option<(String, String, String, Option<i64>)> = sqlx::query_as(
        "SELECT client_id, client_metadata, created_at, \
         CAST(strftime('%s', 'now') AS INTEGER) - CAST(strftime('%s', fetched_at) AS INTEGER) \
         FROM oauth_clients WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(client_id, client_metadata, created_at, fetched_age_secs)| OAuthClientRow {
            client_id,
            client_metadata,
            created_at,
            fetched_age_secs,
        },
    ))
}

/// Store a newly generated authorization code.
///
/// `code` must be the SHA-256 hex hash of the raw token bytes — callers pass `token.hash`,
/// not `token.plaintext`. The token endpoint hashes the presented code before lookup,
/// consistent with the session and refresh-token patterns in this codebase.
///
/// The code expires 60 seconds after creation (single-use, short-lived per RFC 6749 §4.1.2).
/// `dpop_jkt` is the DPoP key thumbprint the client proved at PAR time, or `None` when the
/// flow carries no binding (a PAR without a DPoP header, or the password-consent POST,
/// which deliberately drops it). When present, the token endpoint requires the redeeming
/// proof to use that same key. `resource` is the RFC 8707 resource indicator the client named
/// at PAR, which the exchange reads to classify the grant (V077). `client_scope` is the scope
/// string as the client sent it (V086), which the token response answers in.
#[allow(clippy::too_many_arguments)]
pub async fn store_authorization_code<'e, E>(
    executor: E,
    code: &str,
    client_id: &str,
    did: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    redirect_uri: &str,
    scope: &str,
    dpop_jkt: Option<&str>,
    resource: Option<&str>,
    client_scope: Option<&str>,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO oauth_authorization_codes \
         (code, client_id, did, code_challenge, code_challenge_method, redirect_uri, scope, \
          dpop_jkt, resource, client_scope, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', '+60 seconds'), datetime('now'))",
    )
    .bind(code)
    .bind(client_id)
    .bind(did)
    .bind(code_challenge)
    .bind(code_challenge_method)
    .bind(redirect_uri)
    .bind(scope)
    .bind(dpop_jkt)
    .bind(resource)
    .bind(client_scope)
    .execute(executor)
    .await?;
    Ok(())
}

/// A row from the `oauth_signing_key` table.
#[allow(dead_code)]
pub struct OAuthSigningKeyRow {
    pub id: String,
    pub public_key_jwk: String,
    pub private_key_encrypted: String,
}

/// Load the server's OAuth signing key row. Returns `None` if no key has been generated yet.
pub async fn get_oauth_signing_key(
    pool: &SqlitePool,
) -> Result<Option<OAuthSigningKeyRow>, sqlx::Error> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, public_key_jwk, private_key_encrypted FROM oauth_signing_key LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(id, public_key_jwk, private_key_encrypted)| OAuthSigningKeyRow {
            id,
            public_key_jwk,
            private_key_encrypted,
        },
    ))
}

/// Persist a newly generated OAuth signing key.
///
/// `id` is a UUID string. `public_key_jwk` is a JWK JSON string for the P-256 public key.
/// `private_key_encrypted` is the AES-256-GCM-encrypted private key (base64, 80 chars).
pub async fn store_oauth_signing_key(
    pool: &SqlitePool,
    id: &str,
    public_key_jwk: &str,
    private_key_encrypted: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO oauth_signing_key (id, public_key_jwk, private_key_encrypted, created_at) \
         VALUES (?, ?, ?, datetime('now'))",
    )
    .bind(id)
    .bind(public_key_jwk)
    .bind(private_key_encrypted)
    .execute(pool)
    .await?;
    Ok(())
}

/// A row read from `oauth_authorization_codes` during code exchange.
pub struct AuthCodeRow {
    pub client_id: String,
    pub did: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub redirect_uri: String,
    /// The granular atproto OAuth scope set granted at consent time.
    pub scope: String,
    /// The DPoP key thumbprint the client proved at PAR time, when it proved one. The
    /// token endpoint requires the redeeming proof to use this key (RFC 9449 §10).
    pub dpop_jkt: Option<String>,
    /// The RFC 8707 resource indicator named at PAR, if any.
    pub resource: Option<String>,
    /// The scope string as the client sent it (V086); `None` on a code minted without one.
    pub client_scope: Option<String>,
}

/// Retrieve an authorization code without consuming it.
///
/// Returns `None` if the code does not exist or has already expired (`expires_at <= now`).
/// Callers must treat `None` as `invalid_grant`.
///
/// The code column stores the SHA-256 hex hash of the raw code bytes. Callers must
/// hash the presented code before calling this function (use `common::token::sha256_hex`).
///
/// Use this to retrieve the code for validation, then call `delete_authorization_code`
/// after all checks pass. The SELECT+DELETE are serialized due to `max_connections(1)`
/// on the pool, preventing TOCTOU races.
/// The raw column tuple `get_authorization_code` selects, in SELECT order:
/// client_id, did, code_challenge, code_challenge_method, redirect_uri, scope, dpop_jkt, resource,
/// client_scope.
type AuthCodeColumns = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub async fn get_authorization_code(
    pool: &SqlitePool,
    code_hash: &str,
) -> Result<Option<AuthCodeRow>, sqlx::Error> {
    let row: Option<AuthCodeColumns> = sqlx::query_as(
        "SELECT client_id, did, code_challenge, code_challenge_method, redirect_uri, scope, \
             dpop_jkt, resource, client_scope \
             FROM oauth_authorization_codes \
             WHERE code = ? AND expires_at > datetime('now')",
    )
    .bind(code_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(
            client_id,
            did,
            code_challenge,
            code_challenge_method,
            redirect_uri,
            scope,
            dpop_jkt,
            resource,
            client_scope,
        )| {
            AuthCodeRow {
                client_id,
                did,
                code_challenge,
                code_challenge_method,
                redirect_uri,
                scope,
                dpop_jkt,
                resource,
                client_scope,
            }
        },
    ))
}

/// Delete an authorization code after validation is complete.
///
/// The code column stores the SHA-256 hex hash of the raw code bytes.
///
/// The SELECT+DELETE sequence is safe from TOCTOU races because the PDS's
/// connection pool uses `max_connections(1)`, making all DB operations serialized.
pub async fn delete_authorization_code(
    pool: &SqlitePool,
    code_hash: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_authorization_codes WHERE code = ?")
        .bind(code_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// How long a refresh-token session family lives from the initial authorization-code
/// exchange. Absolute, not rolling: rotation carries the initial expiry forward, matching
/// the reference PDS's public-client session policy (2 weeks; confidential clients can be
/// extended when `private_key_jwt` client auth lands).
const REFRESH_SESSION_TTL: &str = "+14 days";

/// How long a superseded refresh token remains serviceable as a *concurrent duplicate*
/// (multi-tab, background+foreground refresh races). Presented after this window, a
/// superseded token is a theft signal and the whole session family is revoked.
const REFRESH_REUSE_GRACE: &str = "-60 seconds";

/// Store the first refresh token of a new session family (authorization-code exchange).
///
/// `token_hash` is used as the row's `id` (PRIMARY KEY) and, being the first of its
/// family, as the family's `session_id`. `scope` is the granular atproto OAuth scope set
/// granted to this session, persisted so rotation carries the granted permissions forward.
/// `jkt` is the DPoP key thumbprint binding this token to the client's keypair; `None` only for
/// an unbound connector family, which then must carry `resource` (V078).
/// `registration_id` is the grant's agent record (V077), carried to every rotation, as is
/// `client_scope`, the scope string as the client sent it (V086).
/// The session expires [`REFRESH_SESSION_TTL`] after insertion.
#[allow(clippy::too_many_arguments)]
pub async fn store_initial_oauth_refresh_token<'e, E>(
    executor: E,
    token_hash: &str,
    client_id: &str,
    did: &str,
    scope: &str,
    jkt: Option<&str>,
    registration_id: &str,
    resource: Option<&str>,
    client_scope: Option<&str>,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO oauth_tokens \
         (id, session_id, client_id, did, scope, jkt, registration_id, resource, client_scope, \
          expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?), datetime('now'))",
    )
    .bind(token_hash)
    .bind(token_hash)
    .bind(client_id)
    .bind(did)
    .bind(scope)
    .bind(jkt)
    .bind(registration_id)
    .bind(resource)
    .bind(client_scope)
    .bind(REFRESH_SESSION_TTL)
    .execute(executor)
    .await?;
    Ok(())
}

/// Store a rotated refresh token in an existing session family.
///
/// `expires_at` is the presented token's expiry, carried forward verbatim — the session's
/// lifetime is absolute from the initial grant, so rotation never extends it.
#[allow(clippy::too_many_arguments)]
pub async fn store_rotated_oauth_refresh_token<'e, E>(
    executor: E,
    token_hash: &str,
    client_id: &str,
    did: &str,
    scope: &str,
    jkt: Option<&str>,
    session_id: &str,
    expires_at: &str,
    registration_id: &str,
    resource: Option<&str>,
    client_scope: Option<&str>,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query(
        "INSERT INTO oauth_tokens \
         (id, session_id, client_id, did, scope, jkt, registration_id, resource, client_scope, \
          expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))",
    )
    .bind(token_hash)
    .bind(session_id)
    .bind(client_id)
    .bind(did)
    .bind(scope)
    .bind(jkt)
    .bind(registration_id)
    .bind(resource)
    .bind(client_scope)
    .bind(expires_at)
    .execute(executor)
    .await?;
    Ok(())
}

/// A row read from `oauth_tokens` during refresh token rotation.
pub struct RefreshTokenRow {
    pub client_id: String,
    pub did: String,
    /// The granular atproto OAuth scope set carried forward across rotations.
    pub scope: String,
    /// DPoP key thumbprint bound to this refresh token. `None` for an unbound connector family
    /// (which carries `resource`) and for tokens issued before DPoP binding was enforced.
    pub jkt: Option<String>,
    /// The connector resource the family was issued for (V078); `None` for this server.
    pub resource: Option<String>,
    /// The session family this token belongs to. Rows written before V061 (or inserted
    /// without one) are their own single-member family (`COALESCE(session_id, id)`).
    pub session_id: String,
    /// The session's absolute expiry, carried forward verbatim on rotation.
    pub expires_at: String,
    /// `None` while this is the family's current token. `Some(within_grace)` once it has
    /// been rotated away: `true` inside [`REFRESH_REUSE_GRACE`] (a concurrent duplicate
    /// refresh — still serviceable), `false` beyond it (reuse — revoke the family).
    pub superseded_within_grace: Option<bool>,
    /// The grant's agent record (V077) and its type. `None` for a family issued before V077.
    pub registration: Option<(String, crate::agent_auth::RegistrationType)>,
    /// The scope string as the client sent it (V086), carried forward across rotations.
    pub client_scope: Option<String>,
}

/// Retrieve a refresh token without consuming it.
///
/// Returns `None` if the token does not exist or has already expired
/// (`expires_at <= now`). Callers must treat `None` as `invalid_grant`.
///
/// The `id` column stores the SHA-256 hex hash of the raw token bytes.
/// Callers must hash the presented token before calling this function
/// The raw column tuple `get_oauth_refresh_token` selects, in SELECT order:
/// client_id, did, scope, jkt, session_id (coalesced), expires_at, superseded-within-grace,
/// registration_id, registration_type, resource, client_scope.
type RefreshTokenColumns = (
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    Option<bool>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Retrieve a refresh token without consuming it.
///
/// The `id` column stores the SHA-256 hex hash of the raw token bytes, so callers hash the
/// presented token first — the same approach `store_initial_oauth_refresh_token` uses.
///
/// Use this to retrieve the token for validation, then rotate via
/// [`supersede_oauth_refresh_token`] + [`store_rotated_oauth_refresh_token`]. The
/// SELECT+UPDATE are serialized due to `max_connections(1)` on the pool, preventing
/// TOCTOU races.
///
/// A token whose grant record (V077) is revoked or gone reads as absent: revoking the record in
/// My agents ends the grant at its next refresh, whatever revocation path flipped the status.
pub async fn get_oauth_refresh_token(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<Option<RefreshTokenRow>, sqlx::Error> {
    let row: Option<RefreshTokenColumns> = sqlx::query_as(
        "SELECT t.client_id, t.did, t.scope, t.jkt, COALESCE(t.session_id, t.id), t.expires_at, \
             CASE WHEN t.superseded_at IS NULL THEN NULL \
                  ELSE t.superseded_at > datetime('now', ?) END, \
             t.registration_id, a.registration_type, t.resource, t.client_scope \
             FROM oauth_tokens t \
             LEFT JOIN agent_identities a ON a.id = t.registration_id \
             WHERE t.id = ? AND t.expires_at > datetime('now') \
               AND (t.registration_id IS NULL OR a.status = 'claimed')",
    )
    .bind(REFRESH_REUSE_GRACE)
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(
            client_id,
            did,
            scope,
            jkt,
            session_id,
            expires_at,
            superseded_within_grace,
            registration_id,
            registration_type,
            resource,
            client_scope,
        )| RefreshTokenRow {
            client_id,
            did,
            scope,
            jkt,
            resource,
            session_id,
            expires_at,
            superseded_within_grace,
            registration: registration_id
                .zip(registration_type.map(crate::agent_auth::RegistrationType::from_string)),
            client_scope,
        },
    ))
}

/// Mark a refresh token rotated away, beginning its [`REFRESH_REUSE_GRACE`] window.
///
/// Returns `false` when the token was already superseded (a concurrent refresh got there
/// first) — the caller treats that exactly like finding the token already inside its grace
/// window.
pub async fn supersede_oauth_refresh_token(
    pool: &SqlitePool,
    token_hash: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE oauth_tokens SET superseded_at = datetime('now') \
         WHERE id = ? AND superseded_at IS NULL",
    )
    .bind(token_hash)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Revoke an entire refresh-token session family (every rotation of one grant).
///
/// Used on detected refresh-token reuse (theft signal) and on RFC 7009 revocation —
/// revoking any one refresh token ends the session it belongs to.
pub async fn delete_oauth_refresh_session(
    pool: &SqlitePool,
    session_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_tokens WHERE COALESCE(session_id, id) = ?")
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// JSON schema for `oauth_par_requests.request_parameters`.
///
/// `client_id` is stored in the dedicated column; all other authorization request
/// params live here as a JSON blob. Both the PAR endpoint (write) and the authorization
/// endpoint (read) import this type from `db::oauth` to avoid a cross-route dependency.
#[derive(Debug, Serialize, Deserialize)]
pub struct StoredPARParams {
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
    pub response_type: String,
    /// How the authorization response is delivered (`query` | `fragment`). Defaults on
    /// deserialize so a PAR row stored before this field existed reads as `query`,
    /// which is exactly how it was answered.
    #[serde(default = "default_response_mode")]
    pub response_mode: String,
    pub scope: String,
    pub login_hint: Option<String>,
    /// The DPoP key thumbprint the client proved (or declared) at PAR time, carried into
    /// the authorization code so only that key can redeem it. Defaults on deserialize so a
    /// PAR row stored before this field existed reads as unbound — exactly how it behaved.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// The RFC 8707 resource indicator the client named (V077); `None` when it named none.
    #[serde(default)]
    pub resource: Option<String>,
    /// The scope string as the client sent it (V086), where `scope` is its canonical form.
    #[serde(default)]
    pub client_scope: Option<String>,
}

fn default_response_mode() -> String {
    "query".to_string()
}

/// A row from the `oauth_par_requests` table.
pub struct PARRequestRow {
    pub client_id: String,
    /// Raw JSON string of the authorization request parameters (excluding client_id).
    /// Deserialize into `StoredPARParams` before use.
    pub request_parameters: String,
}

/// Store a Pushed Authorization Request (PAR) entry.
///
/// `request_uri` is the full `urn:ietf:params:oauth:request_uri:<token>` value and
/// serves as the primary key. `request_parameters` is the JSON serialization of
/// `StoredPARParams` (client_id is stored in the dedicated column).
/// Expires 60 seconds after creation (per RFC 9126 §2.2).
pub async fn store_par_request(
    pool: &SqlitePool,
    request_uri: &str,
    client_id: &str,
    request_parameters: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO oauth_par_requests \
         (request_uri, client_id, request_parameters, expires_at, created_at) \
         VALUES (?, ?, ?, datetime('now', '+60 seconds'), datetime('now'))",
    )
    .bind(request_uri)
    .bind(client_id)
    .bind(request_parameters)
    .execute(pool)
    .await?;
    Ok(())
}

/// Atomically consume a PAR request (RFC 9126 §4 single-use enforcement).
///
/// Uses `DELETE … RETURNING` so the row is removed and returned in one statement.
/// Returns `None` if the `request_uri` does not exist or has expired.
///
/// The single-statement approach satisfies RFC 9126 §4 even if the connection pool
/// limit is ever raised above 1; `max_connections(1)` alone cannot guarantee
/// single-use across two concurrent callers.
pub async fn consume_par_request(
    pool: &SqlitePool,
    request_uri: &str,
) -> Result<Option<PARRequestRow>, sqlx::Error> {
    let row: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM oauth_par_requests \
         WHERE request_uri = ? AND expires_at > datetime('now') \
         RETURNING client_id, request_parameters",
    )
    .bind(request_uri)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|(client_id, request_parameters)| PARRequestRow {
        client_id,
        request_parameters,
    }))
}

/// Delete all expired PAR requests from the database.
///
/// Call on each POST /oauth/par request to prevent unbounded DB growth from
/// abandoned authorization flows.
pub async fn cleanup_expired_par_requests(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_par_requests WHERE expires_at <= datetime('now')")
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete all expired authorization codes from the database.
///
/// Call on every token request to prevent unbounded DB growth from abandoned
/// authorization flows.
pub async fn cleanup_expired_auth_codes(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_authorization_codes WHERE expires_at <= datetime('now')")
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete all expired refresh tokens from the database.
///
/// Call on every token request to prevent unbounded DB growth from expired sessions.
pub async fn cleanup_expired_refresh_tokens(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oauth_tokens WHERE expires_at <= datetime('now')")
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{is_unique_violation, test_pool};

    #[tokio::test]
    async fn consume_par_request_returns_row_and_deletes_it() {
        let pool = test_pool().await;
        register_oauth_client(
            &pool,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();

        store_par_request(
            &pool,
            "urn:ietf:params:oauth:request_uri:test-token-abc123",
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uri":"https://app.example.com/callback","code_challenge":"abc","code_challenge_method":"S256","state":"xyz","response_type":"code","scope":"atproto","login_hint":null}"#,
        )
        .await
        .unwrap();

        let row = consume_par_request(&pool, "urn:ietf:params:oauth:request_uri:test-token-abc123")
            .await
            .unwrap()
            .expect("PAR request should be found on first consume");

        assert_eq!(
            row.client_id,
            "https://app.example.com/client-metadata.json"
        );
        assert!(row.request_parameters.contains("redirect_uri"));

        // Second consume must return None — single-use enforcement (RFC 9126 §4).
        let second =
            consume_par_request(&pool, "urn:ietf:params:oauth:request_uri:test-token-abc123")
                .await
                .unwrap();
        assert!(
            second.is_none(),
            "consumed PAR request must not be found again"
        );
    }

    #[tokio::test]
    async fn consume_par_request_returns_none_for_unknown_uri() {
        let pool = test_pool().await;
        let result = consume_par_request(&pool, "urn:ietf:params:oauth:request_uri:nonexistent")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn consume_par_request_returns_none_for_expired_entry() {
        let pool = test_pool().await;
        register_oauth_client(
            &pool,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO oauth_par_requests \
             (request_uri, client_id, request_parameters, expires_at, created_at) \
             VALUES (?, ?, ?, datetime('now', '-1 seconds'), datetime('now'))",
        )
        .bind("urn:ietf:params:oauth:request_uri:expired-token")
        .bind("https://app.example.com/client-metadata.json")
        .bind(r#"{"redirect_uri":"https://app.example.com/callback","code_challenge":"abc","code_challenge_method":"S256","state":"xyz","response_type":"code","scope":"atproto","login_hint":null}"#)
        .execute(&pool)
        .await
        .unwrap();

        let result = consume_par_request(&pool, "urn:ietf:params:oauth:request_uri:expired-token")
            .await
            .unwrap();
        assert!(result.is_none(), "expired PAR request must return None");
    }

    #[tokio::test]
    async fn cleanup_expired_par_requests_removes_only_expired_rows() {
        let pool = test_pool().await;
        register_oauth_client(
            &pool,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();

        // Insert one expired and one valid PAR request.
        sqlx::query(
            "INSERT INTO oauth_par_requests \
             (request_uri, client_id, request_parameters, expires_at, created_at) \
             VALUES (?, ?, ?, datetime('now', '-1 seconds'), datetime('now'))",
        )
        .bind("urn:ietf:params:oauth:request_uri:expired-cleanup-test")
        .bind("https://app.example.com/client-metadata.json")
        .bind(r#"{}"#)
        .execute(&pool)
        .await
        .unwrap();

        store_par_request(
            &pool,
            "urn:ietf:params:oauth:request_uri:valid-cleanup-test",
            "https://app.example.com/client-metadata.json",
            r#"{}"#,
        )
        .await
        .unwrap();

        cleanup_expired_par_requests(&pool).await.unwrap();

        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM oauth_par_requests")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count.0, 1, "only the valid PAR request should remain");
    }

    #[tokio::test]
    async fn register_and_retrieve_oauth_client() {
        let pool = test_pool().await;
        let client_id = "https://app.example.com/client-metadata.json";
        let metadata = r#"{"redirect_uris":["https://app.example.com/callback"]}"#;

        register_oauth_client(&pool, client_id, metadata)
            .await
            .unwrap();

        let row = get_oauth_client(&pool, client_id)
            .await
            .unwrap()
            .expect("client should exist after registration");

        assert_eq!(row.client_id, client_id);
        assert_eq!(row.client_metadata, metadata);
        assert!(!row.created_at.is_empty());
    }

    #[tokio::test]
    async fn registered_client_is_pinned_and_upserted_client_carries_fetch_age() {
        let pool = test_pool().await;
        let pinned = "https://pinned.example.com/client-metadata.json";
        let fetched = "https://fetched.example.com/client-metadata.json";
        register_oauth_client(&pool, pinned, "{}").await.unwrap();
        upsert_oauth_client(&pool, fetched, "{}").await.unwrap();

        let pinned_row = get_oauth_client(&pool, pinned).await.unwrap().unwrap();
        assert_eq!(
            pinned_row.fetched_age_secs, None,
            "a seeded row is never re-fetched"
        );

        sqlx::query(
            "UPDATE oauth_clients SET fetched_at = datetime('now', '-1 hour') WHERE client_id = ?",
        )
        .bind(fetched)
        .execute(&pool)
        .await
        .unwrap();
        let age = get_oauth_client(&pool, fetched)
            .await
            .unwrap()
            .unwrap()
            .fetched_age_secs;
        assert!(
            matches!(age, Some(a) if (3599..=3601).contains(&a)),
            "the backdated row must report about an hour"
        );

        upsert_oauth_client(&pool, fetched, r#"{"v":2}"#)
            .await
            .unwrap();
        let row = get_oauth_client(&pool, fetched).await.unwrap().unwrap();
        assert_eq!(row.client_metadata, r#"{"v":2}"#);
        assert!(
            matches!(row.fetched_age_secs, Some(a) if a <= 1),
            "re-upsert restarts the TTL"
        );
    }

    #[tokio::test]
    async fn get_oauth_client_returns_none_for_unknown_client() {
        let pool = test_pool().await;
        let result = get_oauth_client(&pool, "https://unknown.example.com/client")
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn register_duplicate_client_id_is_unique_violation() {
        let pool = test_pool().await;
        let client_id = "https://app.example.com/client-metadata.json";
        let metadata = r#"{"redirect_uris":["https://app.example.com/callback"]}"#;

        register_oauth_client(&pool, client_id, metadata)
            .await
            .unwrap();

        let err = register_oauth_client(&pool, client_id, metadata)
            .await
            .unwrap_err();

        assert!(
            is_unique_violation(&err),
            "duplicate client_id should be a unique violation"
        );
    }

    #[tokio::test]
    async fn store_and_retrieve_authorization_code_exists_in_db() {
        let pool = test_pool().await;

        // Register client and account (FK constraints).
        register_oauth_client(
            &pool,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
             VALUES (?, ?, NULL, datetime('now'), datetime('now'))",
        )
        .bind("did:plc:testaccount000000000000")
        .bind("test@example.com")
        .execute(&pool)
        .await
        .unwrap();

        store_authorization_code(
            &pool,
            "test-code-abc123",
            "https://app.example.com/client-metadata.json",
            "did:plc:testaccount000000000000",
            "e3b0c44298fc1c149afbf4c8996fb924",
            "S256",
            "https://app.example.com/callback",
            "atproto",
            None,
            None,
            None,
        )
        .await
        .unwrap();

        let row: Option<(String,)> =
            sqlx::query_as("SELECT code FROM oauth_authorization_codes WHERE code = ?")
                .bind("test-code-abc123")
                .fetch_optional(&pool)
                .await
                .unwrap();

        assert!(row.is_some(), "authorization code should be stored");
    }

    #[tokio::test]
    async fn store_and_retrieve_oauth_signing_key() {
        let pool = test_pool().await;
        store_oauth_signing_key(
            &pool,
            "test-key-uuid-01",
            r#"{"kty":"EC","crv":"P-256","x":"abc","y":"def","kid":"test-key-uuid-01"}"#,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .await
        .unwrap();

        let row = get_oauth_signing_key(&pool)
            .await
            .unwrap()
            .expect("key should exist after storage");

        assert_eq!(row.id, "test-key-uuid-01");
        assert_eq!(
            row.public_key_jwk,
            r#"{"kty":"EC","crv":"P-256","x":"abc","y":"def","kid":"test-key-uuid-01"}"#
        );
        assert_eq!(
            row.private_key_encrypted,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
    }

    #[tokio::test]
    async fn get_oauth_signing_key_returns_none_when_empty() {
        let pool = test_pool().await;
        let result = get_oauth_signing_key(&pool).await.unwrap();
        assert!(result.is_none());
    }

    /// Insert an account row needed to satisfy oauth_tokens FK.
    async fn insert_test_account(pool: &SqlitePool) {
        crate::accounts::insert_bare_account(pool, "did:plc:testaccount000000000000").await;
    }

    #[tokio::test]
    async fn store_initial_oauth_refresh_token_persists_row() {
        let pool = test_pool().await;
        register_oauth_client(
            &pool,
            "https://app.example.com/client-metadata.json",
            r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
        )
        .await
        .unwrap();
        insert_test_account(&pool).await;

        store_initial_oauth_refresh_token(
            &pool,
            "refresh-token-hash-01",
            "https://app.example.com/client-metadata.json",
            "did:plc:testaccount000000000000",
            "atproto transition:generic",
            Some("jkt-thumbprint"),
            "reg_test",
            None,
            None,
        )
        .await
        .unwrap();

        let row: Option<(String, String, Option<String>)> =
            sqlx::query_as("SELECT id, scope, jkt FROM oauth_tokens WHERE id = ?")
                .bind("refresh-token-hash-01")
                .fetch_optional(&pool)
                .await
                .unwrap();

        let (id, scope, jkt) = row.expect("refresh token row must exist");
        assert_eq!(id, "refresh-token-hash-01");
        assert_eq!(
            scope, "atproto transition:generic",
            "the granted granular scope must be persisted"
        );
        assert_eq!(jkt.as_deref(), Some("jkt-thumbprint"));
    }
}
