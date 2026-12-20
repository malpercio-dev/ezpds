// pattern: Imperative Shell

//! Shared test fixtures for every crate that builds on `custos-core`: the test state
//! constructor (a migrated in-memory pool, fixed `jwt_secret`, rate limiting off) and the account,
//! token, DPoP-proof, request-builder, and body-decoding helpers. Compiled only under `cfg(test)`
//! or the `test-support` feature, which other crates enable from `[dev-dependencies]` alone.

use p256::elliptic_curve::Generate as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use argon2::{
    password_hash::{rand_core::OsRng, SaltString},
    Argon2, PasswordHasher,
};

use std::collections::HashMap;
use std::sync::Mutex;

use common::Config;
use reqwest::Client;

use crate::CoreState;

/// A fresh in-memory, fully migrated state with a fixed `jwt_secret`, Spaces on, rate limiting
/// off, and loopback proxy targets allowed.
pub async fn test_state() -> CoreState {
    test_state_with_plc_url("https://plc.directory".to_string()).await
}

/// [`test_state`] pointed at `plc_directory_url` (a wiremock server, usually).
pub async fn test_state_with_plc_url(plc_directory_url: String) -> CoreState {
    use crate::auth::new_permission_set_cache;
    use common::{
        AppViewConfig, BlobsConfig, ChatConfig, CrawlersConfig, FirehoseConfig, IrohConfig,
        OAuthConfig, RateLimitConfig, TelemetryConfig,
    };
    use custos_db::{open_pool, run_migrations};
    use p256::pkcs8::EncodePrivateKey;
    use std::path::PathBuf;
    use std::time::Duration;

    let db = open_pool("sqlite::memory:").await.expect("test pool");
    run_migrations(&db).await.expect("test migrations");

    let http_client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("test http client");

    // Loopback allowed so tests can proxy to a local wiremock server standing in for a
    // caller-controlled target, mirroring `allow_loopback_proxy_targets` below.
    let hardened_http_client =
        crate::identity::proxy::build_hardened_client(true).expect("test hardened http client");

    // Generate a fresh ephemeral P-256 keypair for tests (no DB persistence needed).
    let test_signing_key = {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let sk = p256::ecdsa::SigningKey::generate();
        let pkcs8 = sk
            .to_pkcs8_der()
            .expect("PKCS#8 encoding must succeed for test key");
        let vk = sk.verifying_key();
        let point = vk.to_sec1_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().expect("P-256 x"));
        let y = URL_SAFE_NO_PAD.encode(point.y().expect("P-256 y"));
        let public_key_jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
        });
        crate::auth::OAuthSigningKey {
            key_id: "test-oauth-key-01".to_string(),
            encoding_key: jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_bytes()),
            public_key_jwk,
        }
    };
    // Matches the fixed `jwt_secret` below, mirroring production's derivation.
    let dpop_nonces = Arc::new(crate::auth::DpopNonceRotator::from_jwt_secret(
        &[0x42u8; 32],
    ));

    // Enabled in tests so instrument assertions can read the rendered output; each test
    // state gets its own registry (no global exporter state to collide on).
    let metrics = Arc::new(crate::metrics::Metrics::new("test-pds").expect("test metrics"));
    // A live firehose and crawler notifier over the test pool and metrics (no crawler URLs).
    let firehose = {
        let mut f = crate::firehose::Firehose::new(db.clone())
            .await
            .expect("test firehose");
        f.attach_metrics(metrics.clone());
        Arc::new(f)
    };
    let crawlers = {
        let mut c = crate::crawler::CrawlerNotifier::new(
            http_client.clone(),
            "test.example.com".into(),
            &[],
        );
        c.attach_metrics(metrics.clone());
        Arc::new(c)
    };

    CoreState {
        config: Arc::new(Config {
            bind_address: "127.0.0.1".to_string(),
            port: 8080,
            data_dir: PathBuf::from("/tmp"),
            database_url: "sqlite::memory:".to_string(),
            public_url: "https://test.example.com".to_string(),
            service_name: "custos".to_string(),
            server_did: None,
            available_user_domains: vec!["example.com".to_string()],
            reserved_handles: common::default_reserved_handles(),
            invite_code_required: true,
            links: common::ServerLinksConfig::default(),
            contact: common::ContactConfig::default(),
            blobs: BlobsConfig::default(),
            blob_mirror: common::BlobMirrorConfig::default(),
            blob_scrub: common::BlobScrubConfig::default(),
            firehose: FirehoseConfig::default(),
            accounts: common::AccountsConfig::default(),
            recovery: common::RecoveryConfig::default(),
            waitlist: common::WaitlistConfig::default(),
            // Spaces on in the shared test config — most space tests exercise the route
            // surface — while the production default stays off (pre-launch alpha). The
            // gating tests opt back out by swapping the config on the returned state.
            spaces: common::SpacesConfig { enabled: true },
            admin_devices: common::AdminDevicesConfig::default(),
            oauth: OAuthConfig::default(),
            agent_auth: common::AgentAuthConfig::default(),
            iroh: IrohConfig::default(),
            // Notifications off by default in tests, like the real default: the send path
            // must stay inert unless a test explicitly configures a relay.
            notifications: common::NotificationsConfig::default(),
            appview: AppViewConfig::default(),
            chat: ChatConfig::default(),
            // Tests must never make outbound crawl notifications.
            crawlers: CrawlersConfig { urls: vec![] },
            // No labelers watched by default; the labeler-watch tests opt in by swapping
            // the config on the returned state.
            labeler: common::LabelerConfig::default(),
            // Rate limiting off by default in tests so unit tests are never throttled; the
            // rate-limit tests opt back in by swapping `rate_limiter` on the returned state.
            rate_limit: RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            },
            telemetry: TelemetryConfig::default(),
            email: common::EmailConfig::default(),
            admin_token: None,
            signing_key_master_key: None,
            plc_directory_url,
        }),
        db,
        http_client: http_client.clone(),
        hardened_http_client: hardened_http_client.clone(),
        dns_provider: None,
        txt_resolver: None,
        well_known_resolver: None,
        // Real HTTP fetcher, but no test exercises it unless the test swaps in a mock fetcher
        // (the JWKS-trust tests in `routes/agent_identity.rs` do exactly that).
        jwks_cache: Arc::new(crate::auth::jwks::JwksCache::new(
            Arc::new(crate::auth::jwks::HttpJwksFetcher::new(http_client.clone())),
            Duration::from_secs(3600),
            // Cooldown disabled so a test's every lookup reaches its injected mock fetcher.
            Duration::ZERO,
        )),
        // Loopback-permitting hardened client (see above), matching production's wiring of a
        // confidential client's attacker-reachable `jwks_uri`. Cooldown disabled for the same
        // reason as `jwks_cache`.
        oauth_client_jwks_cache: Arc::new(crate::auth::jwks::JwksCache::new(
            Arc::new(crate::auth::jwks::HttpJwksFetcher::new(
                hardened_http_client.clone().into_inner(),
            )),
            Duration::from_secs(3600),
            Duration::ZERO,
        )),
        // Fixed key for tests — predictable JWTs in unit tests.
        jwt_secret: [0x42u8; 32],
        oauth_signing_keypair: test_signing_key,
        dpop_nonces,
        permission_set_cache: new_permission_set_cache(),
        did_document_cache: crate::identity::resolution::new_did_document_cache(),
        failed_login_attempts: Arc::new(Mutex::new(HashMap::new())),
        rate_limiter: Arc::new(crate::rate_limit::RateLimiterState::new(&RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        })),
        allow_loopback_proxy_targets: true,
        metrics,
        sweeps: Arc::new(crate::sweep_status::SweepStatus::default()),
        started_at: std::time::Instant::now(),
        poll_tracker: crate::auth::new_claim_poll_tracker(),
        notifier: None,
        space_type_cache: crate::scope_display::new_space_type_cache(),
        firehose,
        crawlers,
    }
}

// ── DNS provider test doubles ──────────────────────────────────────────────

/// DNS provider that succeeds on every `create_record` and `delete_record` call.
pub struct AlwaysOkDns;

/// DNS provider that fails on every `create_record` and `delete_record` call.
pub struct AlwaysErrDns;

impl crate::identity::dns::DnsProvider for AlwaysOkDns {
    fn create_record<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::identity::dns::DnsError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_record<'a>(
        &'a self,
        _name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::identity::dns::DnsError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

impl crate::identity::dns::DnsProvider for AlwaysErrDns {
    fn create_record<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::identity::dns::DnsError>> + Send + 'a>> {
        Box::pin(async {
            Err(crate::identity::dns::DnsError(
                "simulated provider error".to_string(),
            ))
        })
    }

    fn delete_record<'a>(
        &'a self,
        _name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::identity::dns::DnsError>> + Send + 'a>> {
        Box::pin(async {
            Err(crate::identity::dns::DnsError(
                "simulated provider error".to_string(),
            ))
        })
    }
}

/// `TxtResolver` that returns a fixed set of TXT records for every lookup, regardless of the
/// queried name — for tests that need `did=...`-style handle-verification TXT records without a
/// real DNS round trip.
pub struct FixedTxtResolver {
    pub records: Vec<String>,
}

impl crate::identity::dns::TxtResolver for FixedTxtResolver {
    fn txt_lookup<'a>(
        &'a self,
        _name: &'a str,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<String>, crate::identity::dns::DnsError>> + Send + 'a>,
    > {
        let records = self.records.clone();
        Box::pin(async move { Ok(records) })
    }
}

/// `test_state()` with an `AlwaysOkDns` provider wired in.
pub async fn state_with_ok_dns() -> CoreState {
    let base = test_state().await;
    CoreState {
        dns_provider: Some(Arc::new(AlwaysOkDns)),
        ..base
    }
}

/// `test_state()` with an `AlwaysErrDns` provider wired in.
pub async fn state_with_err_dns() -> CoreState {
    let base = test_state().await;
    CoreState {
        dns_provider: Some(Arc::new(AlwaysErrDns)),
        ..base
    }
}

/// `test_state()` with `mutate` applied to a clone of the config. Collapses the repeated
/// `let base = test_state().await; let mut config = (*base.config).clone(); config.x = …;
/// CoreState { config: Arc::new(config), ..base }` dance into `state_with(|c| c.x = …).await`.
pub async fn state_with(mutate: impl FnOnce(&mut common::Config)) -> CoreState {
    let base = test_state().await;
    let mut config = (*base.config).clone();
    mutate(&mut config);
    CoreState {
        config: Arc::new(config),
        ..base
    }
}

// ── Admin state helper ────────────────────────────────────────────────────────

/// Minimal test state with admin_token set to `"test-admin-token"`.
///
/// Wraps `test_state()` and overrides the single config field that most
/// admin-endpoint tests need. Defined once here rather than duplicated in
/// every route test module.
pub async fn test_state_with_admin_token() -> CoreState {
    let base = test_state().await;
    let mut config = (*base.config).clone();
    config.admin_token = Some(common::Sensitive("test-admin-token".to_string()));
    CoreState {
        config: Arc::new(config),
        ..base
    }
}

/// A fixed 32-byte signing-key master key for tests exercising commit signing.
pub fn test_master_key() -> [u8; 32] {
    [7u8; 32]
}

/// `test_state()` with the signing-key master key configured (see [`test_master_key`]).
pub async fn state_with_master_key() -> CoreState {
    let base = test_state().await;
    let mut config = (*base.config).clone();
    config.signing_key_master_key = Some(common::Sensitive(zeroize::Zeroizing::new(
        test_master_key(),
    )));
    CoreState {
        config: Arc::new(config),
        ..base
    }
}

/// Insert a promoted account, generate + store its per-account repo signing key
/// (encrypted with [`test_master_key`]), create the genesis repo signed with that key,
/// and set `repo_root_cid`. Pair with [`state_with_master_key`] so `putRecord` can
/// reload the same key to sign subsequent commits. Returns the account's repo keypair so
/// callers that need to assert against it directly (e.g. building a matching DID document
/// on a second, independent server) don't have to regenerate or re-derive it.
pub async fn seed_account_with_repo(db: &sqlx::SqlitePool, did: &str) -> crypto::P256Keypair {
    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, 'hash', datetime('now'), datetime('now'))",
    )
    .bind(did)
    .bind(format!("{did}@example.com"))
    .execute(db)
    .await
    .unwrap();

    let master = test_master_key();
    let kp = crypto::generate_p256_keypair().unwrap();
    let private_key_encrypted =
        crypto::encrypt_private_key(&kp.private_key_bytes, &master).unwrap();
    custos_db::repo_keys::insert_did_signing_key(
        db,
        did,
        &custos_db::repo_keys::RepoSigningKey {
            key_id: kp.key_id.to_string(),
            public_key: kp.public_key.clone(),
            private_key_encrypted,
        },
    )
    .await
    .unwrap();

    let signer = repo_engine::CommitSigner::from_bytes(&kp.private_key_bytes).unwrap();
    let block_store = custos_db::blocks::SqliteBlockStore::new(db.clone(), did.to_string());
    let root = repo_engine::create_genesis_repo(block_store, did, &signer)
        .await
        .unwrap();
    // Persist repo_root_cid + repo_rev together, mirroring the production write paths so
    // tests exercise the stored-rev path rather than the legacy commit-block fallback.
    let reopen = custos_db::blocks::SqliteBlockStore::new(db.clone(), did.to_string());
    let rev = repo_engine::Repository::open(reopen, root)
        .await
        .unwrap()
        .commit()
        .rev()
        .as_str()
        .to_string();
    sqlx::query("UPDATE accounts SET repo_root_cid = ?, repo_rev = ? WHERE did = ?")
        .bind(root.to_string())
        .bind(&rev)
        .bind(did)
        .execute(db)
        .await
        .unwrap();
    // Tag the genesis blocks with the repo rev, mirroring the production genesis insert, so tests
    // that exercise getRepo?since see correctly-revisioned blocks. Tag the exact reachable set.
    let mut store = custos_db::blocks::SqliteBlockStore::new(db.clone(), did.to_string());
    let cids: Vec<String> = repo_engine::collect_reachable_cids(&mut store, root)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.to_string())
        .collect();
    custos_db::blocks::tag_blocks_rev(db, did, &cids, &rev)
        .await
        .unwrap();
    kp
}

/// Insert an account + handle and promote a per-account signing key (private key encrypted
/// with [`test_master_key`], so [`state_with_master_key`] can reload it to sign PLC operations).
/// No repo is created — the account is just enough for the `identity.*` PLC-signing endpoints.
/// Returns the signing key's `did:key` id.
pub async fn seed_account_with_signing_key(
    db: &sqlx::SqlitePool,
    did: &str,
    handle: &str,
) -> String {
    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, NULL, datetime('now'), datetime('now'))",
    )
    .bind(did)
    .bind(format!("{did}@example.com"))
    .execute(db)
    .await
    .unwrap();

    sqlx::query("INSERT INTO handles (handle, did, created_at) VALUES (?, ?, datetime('now'))")
        .bind(handle)
        .bind(did)
        .execute(db)
        .await
        .unwrap();

    let kp = crypto::generate_p256_keypair().unwrap();
    let private_key_encrypted =
        crypto::encrypt_private_key(&kp.private_key_bytes, &test_master_key()).unwrap();
    custos_db::repo_keys::insert_did_signing_key(
        db,
        did,
        &custos_db::repo_keys::RepoSigningKey {
            key_id: kp.key_id.to_string(),
            public_key: kp.public_key.clone(),
            private_key_encrypted,
        },
    )
    .await
    .unwrap();

    kp.key_id.to_string()
}

/// Insert a fully provisioned account row with an argon2id-hashed password and a handle.
///
/// Used across route tests that exercise password authentication
/// (`createSession`, `POST /v1/accounts/sessions`). Using real Argon2 with production
/// parameters means parameter drift would surface as a test failure.
pub async fn insert_account_with_password(
    db: &sqlx::SqlitePool,
    did: &str,
    handle: &str,
    email: &str,
    password: &str,
) {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();

    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, ?, datetime('now'), datetime('now'))",
    )
    .bind(did)
    .bind(email)
    .bind(&hash)
    .execute(db)
    .await
    .unwrap();

    sqlx::query("INSERT INTO handles (handle, did, created_at) VALUES (?, ?, datetime('now'))")
        .bind(handle)
        .bind(did)
        .execute(db)
        .await
        .unwrap();
}

/// Insert an account with NULL password_hash and a handle. Used for mobile/handle-only accounts
/// in tests that don't exercise password authentication.
pub async fn seed_handle(db: &sqlx::SqlitePool, handle: &str, did: &str) {
    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, NULL, datetime('now'), datetime('now'))",
    )
    .bind(did)
    .bind(format!("{did}@test.example.com"))
    .execute(db)
    .await
    .expect("insert account");

    sqlx::query("INSERT INTO handles (handle, did, created_at) VALUES (?, ?, datetime('now'))")
        .bind(handle)
        .bind(did)
        .execute(db)
        .await
        .expect("insert handle");
}

/// Insert a DID document row directly into `did_documents`. Lives in `db::dids` (not here) so
/// non-route test code can depend on it too; re-exported for existing route test call sites.
pub use custos_db::dids::seed_did_document;

/// did:web documents tests serve in place of the network, keyed by DID.
static SERVED_DID_WEB_DOCUMENTS: std::sync::LazyLock<Mutex<HashMap<String, serde_json::Value>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Answer every live did:web fetch of `did` with `doc` for the rest of the test process.
///
/// A did:web document is served over HTTPS from a real domain, which no test can stand in for,
/// so without this a test that reaches the live fetch (a force refresh, activation's KEM check)
/// depends on that domain being reachable and unchanged. The map is process-wide: use a DID no
/// other test serves, and serve the same document from every test that shares one.
pub fn serve_did_web_document(did: &str, doc: serde_json::Value) {
    SERVED_DID_WEB_DOCUMENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(did.to_string(), doc);
}

pub(crate) fn served_did_web_document(did: &str) -> Option<serde_json::Value> {
    SERVED_DID_WEB_DOCUMENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(did)
        .cloned()
}

/// Register a fixed test client, seed an account for it, and insert an `oauth_tokens` refresh
/// row bound to `jkt` (`None` for the pre-V012 legacy shape with no DPoP binding) carrying
/// `scope`, expiring at `expires_sql` — a SQLite datetime expression such as
/// `"datetime('now', '+24 hours')"` or `"datetime('now', '-1 seconds')"` for an already-expired
/// row (a SQL fragment, not a bindable value, so it's interpolated rather than bound). Returns
/// the base64url plaintext of the seeded refresh token. Client id, DID, and handle are fixed
/// literals shared by every `oauth_token`/`oauth_revoke` test that needs a refresh-token fixture;
/// callers that need a distinct account should seed one directly instead.
pub async fn seed_refresh_row(
    state: &CoreState,
    jkt: Option<&str>,
    scope: &str,
    expires_sql: &str,
) -> String {
    const CLIENT_ID: &str = "https://app.example.com/client-metadata.json";
    const DID: &str = "did:plc:testaccount000000000000";

    custos_db::oauth::register_oauth_client(
        &state.db,
        CLIENT_ID,
        r#"{"redirect_uris":["https://app.example.com/callback"]}"#,
    )
    .await
    .unwrap();
    seed_handle(&state.db, "refresh.test.example.com", DID).await;

    let token = crate::auth::token::generate_token();
    sqlx::query(&format!(
        "INSERT INTO oauth_tokens (id, client_id, did, scope, jkt, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, {expires_sql}, datetime('now'))"
    ))
    .bind(&token.hash)
    .bind(CLIENT_ID)
    .bind(DID)
    .bind(scope)
    .bind(jkt)
    .execute(&state.db)
    .await
    .unwrap();
    token.plaintext
}

/// Seed a device row with a fresh device token. Returns `(device_id, plaintext_token)`.
///
/// Creates a claim code + pending account + device row in one shot. Each call
/// generates unique IDs so the helper is safe to call multiple times on the same pool.
pub async fn seed_device(db: &sqlx::SqlitePool) -> (String, String) {
    use crate::auth::token::generate_token;
    use uuid::Uuid;

    let claim_code = format!("TEST-{}", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO claim_codes (code, expires_at, created_at) \
         VALUES (?, datetime('now', '+1 hour'), datetime('now'))",
    )
    .bind(&claim_code)
    .execute(db)
    .await
    .unwrap();

    let account_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO pending_accounts \
         (id, email, handle, tier, claim_code, created_at) \
         VALUES (?, ?, ?, 'free', ?, datetime('now'))",
    )
    .bind(&account_id)
    .bind(format!("dev{}@example.com", &account_id[..8]))
    .bind(format!("dev{}.example.com", &account_id[..8]))
    .bind(&claim_code)
    .execute(db)
    .await
    .unwrap();

    let device_id = Uuid::new_v4().to_string();
    let token = generate_token();
    sqlx::query(
        "INSERT INTO devices \
         (id, account_id, platform, public_key, device_token_hash, created_at, last_seen_at) \
         VALUES (?, ?, 'ios', 'test_pubkey', ?, datetime('now'), datetime('now'))",
    )
    .bind(&device_id)
    .bind(&account_id)
    .bind(&token.hash)
    .execute(db)
    .await
    .unwrap();

    (device_id, token.plaintext)
}

/// Mint a short-lived HS256 access JWT (`com.atproto.access` scope) for `sub`,
/// signed with `secret`. Used by the repo record-write/read route tests.
pub fn access_jwt(secret: &[u8; 32], sub: &str) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": "com.atproto.access",
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// Mint a short-lived HS256 access JWT bound to a DPoP key thumbprint (`cnf.jkt` present) — the
/// shape of a DPoP-bound OAuth access token. Presented as plain `Bearer` with no proof, such a
/// token must be rejected on every access-authed route (RFC 9449 binding-downgrade protection);
/// presented as `DPoP` with a matching proof it is accepted. Used by the repo-write route tests.
pub fn cnf_bound_access_jwt(secret: &[u8; 32], sub: &str, jkt: &str) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": "com.atproto.access",
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
            "cnf": { "jkt": jkt },
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// The public half of a P-256 signing key as a minimal EC JWK (the form embedded in a DPoP proof
/// header, and in a `private_key_jwt` client assertion's registered `jwks`). Free function (not a
/// `DpopProofKey` method) so callers holding a raw `SigningKey` outside that wrapper — the
/// client-assertion tests, which need to tag the JWK with a `kid` — can build one too.
pub fn ec_jwk(signing_key: &p256::ecdsa::SigningKey) -> serde_json::Value {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let point = signing_key.verifying_key().to_sec1_point(false);
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    })
}

/// A P-256 DPoP proof-of-possession key for tests, plus proof construction. Mirrors the DPoP
/// machinery a real OAuth client holds: the key's RFC 7638 thumbprint goes in the access token's
/// `cnf.jkt` (via [`cnf_bound_access_jwt`]), and [`DpopProofKey::proof`] builds the per-request
/// proof binding that token to a method + URI.
pub struct DpopProofKey {
    signing_key: p256::ecdsa::SigningKey,
}

impl DpopProofKey {
    /// Generate a fresh random P-256 key.
    pub fn generate() -> Self {
        Self {
            signing_key: p256::ecdsa::SigningKey::generate(),
        }
    }

    /// The public key as a minimal EC JWK (the form embedded in a DPoP proof header).
    pub fn jwk(&self) -> serde_json::Value {
        ec_jwk(&self.signing_key)
    }

    /// The RFC 7638 thumbprint of this key — the value that goes in the token's `cnf.jkt`.
    pub fn thumbprint(&self) -> String {
        crate::auth::dpop::jwk_thumbprint(&self.jwk()).unwrap()
    }

    /// Build a fresh, valid DPoP proof JWT binding `access_token` (via its `ath`) to the given
    /// HTTP method and URL, with `iat = now`. `htu` must be the full request URL
    /// (`{public_url}{path}`), matching how the extractor reconstructs the expected value.
    pub fn proof(&self, htm: &str, htu: &str, access_token: &str) -> String {
        self.proof_full(htm, htu, Some(access_token), None, None)
    }

    /// A proof with no `ath` but an explicit `nonce` and/or `iat` override — the knobs the OAuth
    /// token/revoke endpoint tests need to exercise DPoP-Nonce binding and stale-`iat` rejection.
    /// `iat` defaults to now when `None`.
    pub fn proof_with(
        &self,
        htm: &str,
        htu: &str,
        nonce: Option<&str>,
        iat: Option<i64>,
    ) -> String {
        self.proof_full(htm, htu, None, nonce, iat)
    }

    /// Like [`DpopProofKey::proof`], but with an explicit `iat` override — a resource-endpoint
    /// proof bound to `access_token` for tests that also need to exercise staleness rejection.
    pub fn proof_at(&self, htm: &str, htu: &str, access_token: &str, iat: i64) -> String {
        self.proof_full(htm, htu, Some(access_token), None, Some(iat))
    }

    /// Like [`DpopProofKey::proof`], carrying a server `nonce` — a resource-endpoint proof from
    /// a client that replays the `DPoP-Nonce` it was last handed.
    pub fn proof_with_nonce(
        &self,
        htm: &str,
        htu: &str,
        access_token: &str,
        nonce: &str,
    ) -> String {
        self.proof_full(htm, htu, Some(access_token), Some(nonce), None)
    }

    /// The raw signing key, for callers that need to hand-build a proof this API doesn't shape
    /// (e.g. a malformed `typ` or `jti`) while still sharing the same keypair.
    pub fn signing_key(&self) -> &p256::ecdsa::SigningKey {
        &self.signing_key
    }

    fn proof_full(
        &self,
        htm: &str,
        htu: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        iat: Option<i64>,
    ) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use p256::ecdsa::{signature::Signer, Signature};
        use sha2::{Digest, Sha256};

        let now = iat.unwrap_or_else(crate::time::unix_now_secs);
        let header = serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk() });
        let mut payload = serde_json::json!({
            "htm": htm,
            "htu": htu,
            "iat": now,
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        if let Some(n) = nonce {
            payload["nonce"] = serde_json::Value::String(n.to_string());
        }
        if let Some(token) = access_token {
            payload["ath"] =
                serde_json::Value::String(URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())));
        }
        let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap().as_bytes());
        let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_string(&payload).unwrap().as_bytes());
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{hdr_b64}.{pay_b64}.{sig_b64}")
    }
}

/// Issue a fresh DPoP nonce from `state` and mint a proof for it, bound to the OAuth token
/// endpoint's fixed test URL — the "issue nonce → mint token-endpoint proof" pair every
/// token-grant test performs before calling `POST /oauth/token`.
pub fn token_proof(state: &CoreState, key: &DpopProofKey) -> String {
    let nonce = state.dpop_nonces.issue();
    key.proof_with(
        "POST",
        "https://test.example.com/oauth/token",
        Some(&nonce),
        None,
    )
}

/// Mint a short-lived HS256 access JWT with an arbitrary granular `scope` claim — the shape of
/// an OAuth token. Used by tests that exercise a `require_*` scope gate, which distinguishes the
/// legacy `com.atproto.access` claim (blanket permission) from a granular grant string.
pub fn scoped_access_jwt(secret: &[u8; 32], sub: &str, scope: &str) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": scope,
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// Mint a short-lived HS256 access JWT carrying a `registration_id` claim — the shape of an
/// agent-derived token from the jwt-bearer / claim-polling grants. Used by tests that exercise
/// agent attribution (audit rows) and the agent-refusal gates. Callers must seed a matching
/// `agent_identities` row first: the audit table's FK rejects an unknown registration id.
pub fn agent_jwt(secret: &[u8; 32], sub: &str, scope: &str, registration_id: &str) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": scope,
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
            "registration_id": registration_id,
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// Mint a short-lived HS256 access JWT with an app-password scope (`com.atproto.appPass` or,
/// when `privileged`, `com.atproto.appPassPrivileged`) for `sub`. Used by tests that exercise
/// the app-password scope gates.
pub fn app_pass_jwt(secret: &[u8; 32], sub: &str, privileged: bool) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    let scope = if privileged {
        "com.atproto.appPassPrivileged"
    } else {
        "com.atproto.appPass"
    };
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": scope,
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// Insert an app password for `did` with an argon2id hash of `password` (production parameters).
/// Used by tests that exercise app-password login/list/revoke without minting via the endpoint.
pub async fn seed_app_password(
    db: &sqlx::SqlitePool,
    did: &str,
    name: &str,
    password: &str,
    privileged: bool,
) {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();

    sqlx::query(
        "INSERT INTO app_passwords (did, name, password_hash, privileged, created_at) \
         VALUES (?, ?, ?, ?, datetime('now'))",
    )
    .bind(did)
    .bind(name)
    .bind(&hash)
    .bind(i64::from(privileged))
    .execute(db)
    .await
    .unwrap();
}

/// Like [`seed_app_password`], but the credential also carries the ADR-0033
/// personal-details grant.
#[allow(dead_code)]
pub async fn seed_personal_details_app_password(
    db: &sqlx::SqlitePool,
    did: &str,
    name: &str,
    password: &str,
) {
    seed_app_password(db, did, name, password, false).await;
    sqlx::query("UPDATE app_passwords SET personal_details = 1 WHERE did = ? AND name = ?")
        .bind(did)
        .bind(name)
        .execute(db)
        .await
        .unwrap();
}

/// Issue an app-password-scoped HS256 access JWT carrying the ADR-0033 personal-details claim.
#[allow(dead_code)]
pub fn personal_details_app_pass_jwt(secret: &[u8; 32], sub: &str) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

    let now = crate::time::unix_now_secs() as u64;
    encode(
        &Header::new(Algorithm::HS256),
        &serde_json::json!({
            "scope": "com.atproto.appPass",
            "sub": sub,
            "iat": now,
            "exp": now + 7200_u64,
            "personal_details": true,
        }),
        &EncodingKey::from_secret(secret),
    )
    .unwrap()
}

/// Deserialise a response body as `serde_json::Value`, consuming the response.
pub async fn body_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Build a `com.atproto.repo.putRecord` POST request with `repo`/`collection`/`rkey` merged into
/// the JSON `body` (which carries `record` and optionally `swapRecord`/`swapCommit`), per the lexicon.
pub fn put_record_request(
    did: &str,
    collection: &str,
    rkey: &str,
    mut body: serde_json::Value,
    token: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    body["repo"] = serde_json::json!(did);
    body["collection"] = serde_json::json!(collection);
    body["rkey"] = serde_json::json!(rkey);
    // Seed writes skip `validate`-flag record validation unless a caller opts in: these helpers
    // exist to plant *a* record for read/GC/sync/migration tests, not to exercise
    // `assertValidRecord` (that lives in the lexicon unit tests, the write-route tests, and
    // `tests/http_suite.rs`). Without this a bare `{"text": …}` post — missing the required
    // `createdAt` — would now 400, and every such fixture would have to carry a full valid record.
    if body.get("validate").is_none() {
        body["validate"] = serde_json::json!(false);
    }
    let mut b = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri("/xrpc/com.atproto.repo.putRecord")
        .header("Content-Type", "application/json");
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    b.body(axum::body::Body::from(
        serde_json::to_string(&body).unwrap(),
    ))
    .unwrap()
}

/// Build a `com.atproto.repo.deleteRecord` POST request with `repo`/`collection`/`rkey` merged into
/// the JSON `body` (which optionally carries `swapRecord`/`swapCommit`), per the lexicon.
pub fn delete_record_request(
    did: &str,
    collection: &str,
    rkey: &str,
    mut body: serde_json::Value,
    token: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    body["repo"] = serde_json::json!(did);
    body["collection"] = serde_json::json!(collection);
    body["rkey"] = serde_json::json!(rkey);
    let mut b = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri("/xrpc/com.atproto.repo.deleteRecord")
        .header("Content-Type", "application/json");
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    b.body(axum::body::Body::from(
        serde_json::to_string(&body).unwrap(),
    ))
    .unwrap()
}

/// Sign `message` with a P-256 keypair's private bytes, returning the base64url-encoded
/// r‖s (low-S normalised) signature. Shared by tests that exercise device signed-request auth.
pub fn sign_p256(keypair: &crypto::P256Keypair, message: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let sk = SigningKey::from_bytes((&*keypair.private_key_bytes).into()).expect("valid scalar");
    let sig: Signature = sk.sign(message);
    URL_SAFE_NO_PAD.encode(sig.normalize_s().to_bytes())
}

/// Reserve an unbound repo signing key encrypted under [`test_master_key`], the way
/// `com.atproto.server.reserveSigningKey` does. A child mint's genesis op must name a key that is
/// already reserved here, so every child-minting test starts with one.
pub async fn reserve_repo_key(db: &sqlx::SqlitePool) -> crypto::P256Keypair {
    let key = crypto::generate_p256_keypair().unwrap();
    let encrypted =
        crypto::encrypt_private_key(&key.private_key_bytes, &test_master_key()).unwrap();
    custos_db::repo_keys::insert_reserved_repo_key(
        db,
        None,
        &custos_db::repo_keys::RepoSigningKey {
            key_id: key.key_id.to_string(),
            public_key: key.public_key.clone(),
            private_key_encrypted: encrypted,
        },
    )
    .await
    .unwrap();
    key
}

/// A wallet-signed did:plc genesis op for a child account: a throwaway rotation key in
/// `rotationKeys[0]` (the slot the server requires to have signed the op), `signing_key` as the
/// `atproto` verification method, and `kem_key` as `atproto_kem`.
pub fn child_genesis_op(
    handle: &str,
    pds: &str,
    signing_key: &str,
    kem_key: &str,
) -> serde_json::Value {
    let rotation = crypto::generate_p256_keypair().unwrap();
    let signing_key = crypto::DidKeyUri(signing_key.to_string());
    let op = crypto::build_did_plc_genesis_op_multi_rotation(
        &[rotation.key_id.clone(), signing_key.clone()],
        &signing_key,
        Some(&crypto::DidKeyUri(kem_key.to_string())),
        &rotation.private_key_bytes,
        handle,
        pds,
    )
    .unwrap();
    serde_json::from_str(&op.signed_op_json).unwrap()
}

// ── Additional shared fixtures (append-only — see AGENTS.md route ownership) ───────────────
//
// Consolidated out of per-route test-module copies. New shared fixtures belong in this block,
// appended at the end; the code above is owned by a parallel cleanup and must not be reordered.

/// Insert a minimal active account row. Lives in `db::accounts` (not here) so non-route test
/// code can depend on it too; re-exported for existing route test call sites.
pub use custos_db::accounts::insert_bare_account;

/// Insert an active account row with a caller-supplied email and `password_hash` NULL — the
/// fixture for tests that exercise an email-adjacent flow (confirmation, subject status, agent
/// auth) without minting a real password hash or handle row.
pub async fn insert_account_with_email(db: &sqlx::SqlitePool, did: &str, email: &str) {
    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, NULL, datetime('now'), datetime('now'))",
    )
    .bind(did)
    .bind(email)
    .execute(db)
    .await
    .unwrap();
}

/// Mount a `GET /{did}/log/audit` PLC audit-log response on a mock plc.directory server: a
/// single current entry naming `rotation_keys`, with empty `verificationMethods`/`services` and
/// a fixed `owner.example.com` `alsoKnownAs` — the shape an ownership-binding test needs to
/// resolve rotation-key authority without caring about the rest of the DID document.
pub async fn mount_owner_audit_log(
    server: &wiremock::MockServer,
    did: &str,
    rotation_keys: &[&str],
) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let log = serde_json::json!([{
        "did": did,
        "cid": "bafy-current-head",
        "createdAt": "2026-07-13T00:00:00Z",
        "nullified": false,
        "operation": {
            "type": "plc_operation",
            "prev": null,
            "rotationKeys": rotation_keys,
            "verificationMethods": {},
            "alsoKnownAs": ["at://owner.example.com"],
            "services": {}
        }
    }]);
    Mock::given(method("GET"))
        .and(path(format!("/{did}/log/audit")))
        .respond_with(ResponseTemplate::new(200).set_body_json(log))
        .mount(server)
        .await;
}

/// `state` with a [`FixedTxtResolver`] wired in, answering every TXT lookup with `records`.
pub fn state_with_txt_records(state: CoreState, records: Vec<String>) -> CoreState {
    CoreState {
        txt_resolver: Some(Arc::new(FixedTxtResolver { records })),
        ..state
    }
}

/// Build a bare GET request to `uri`, with an optional `Bearer` auth header.
pub fn get_request_with_bearer(
    uri: &str,
    token: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::GET)
        .uri(uri);
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    builder.body(axum::body::Body::empty()).unwrap()
}

/// [`state_with_master_key`] plus a promoted account with a genesis repo (via
/// [`seed_account_with_repo`]), for the many repo read/write route tests that just need "an
/// account with a repo" and don't care which DID names it.
pub async fn setup_account_with_repo() -> (CoreState, String) {
    let state = state_with_master_key().await;
    let did = "did:plc:repotestaccount0000".to_string();
    seed_account_with_repo(&state.db, &did).await;
    (state, did)
}

/// [`state_with_master_key`] with `public_url` overridden and invite codes not required — the
/// migration-mode `createAccount` fixture both did:plc and did:web outbound-migration tests use.
pub async fn state_with_master_key_and_url(public_url: &str) -> CoreState {
    let base = state_with_master_key().await;
    let mut config = (*base.config).clone();
    config.public_url = public_url.to_string();
    config.invite_code_required = false;
    CoreState {
        config: Arc::new(config),
        ..base
    }
}

/// `test_state()` with the given agent-auth config swapped in (every flow is off by default) —
/// the fixture the auth.md agent-flow route tests use to turn on just the flow under test.
pub async fn state_with_agent_auth(agent_auth: common::AgentAuthConfig) -> CoreState {
    let base = test_state().await;
    let mut config = (*base.config).clone();
    config.agent_auth = agent_auth;
    CoreState {
        config: Arc::new(config),
        ..base
    }
}

/// A fresh ES256 (P-256) keypair as (PKCS#8 private PEM, SPKI public PEM) — the shape a trusted
/// agent-auth issuer's static key configuration takes.
pub fn es256_keys() -> (String, String) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use p256::pkcs8::{spki::EncodePublicKey, EncodePrivateKey};

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        let b64 = STANDARD.encode(der);
        let mut body = String::new();
        for chunk in b64.as_bytes().chunks(64) {
            body.push_str(std::str::from_utf8(chunk).unwrap());
            body.push('\n');
        }
        format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n")
    }

    let sk = p256::SecretKey::generate();
    let priv_pem = der_to_pem("PRIVATE KEY", sk.to_pkcs8_der().unwrap().as_bytes());
    let pub_pem = der_to_pem(
        "PUBLIC KEY",
        sk.public_key().to_public_key_der().unwrap().as_bytes(),
    );
    (priv_pem, pub_pem)
}

/// A static-key `TrustedIssuer` entry for `issuer`, carrying `public_key_pem` as its ES256
/// verification key (no `jwks_url`) — the agent-auth trust-config fixture for tests that don't
/// exercise the dynamic-JWKS path.
pub fn trusted_issuer(issuer: &str, public_key_pem: String) -> common::TrustedIssuer {
    common::TrustedIssuer {
        issuer: issuer.to_string(),
        audience: None,
        public_key_pem: Some(public_key_pem),
        jwks_url: None,
        algorithm: "ES256".to_string(),
    }
}

/// PUT a fixed text record at `rkey` in `app.bsky.feed.post` via the real `putRecord` handler,
/// returning just the response status — the sync route tests' "plant a record" fixture, which
/// don't care about its content, only that it exists.
pub async fn put_fixed_record(
    app: &axum::Router,
    token: &str,
    did: &str,
    rkey: &str,
) -> axum::http::StatusCode {
    use tower::ServiceExt;

    let request = put_record_request(
        did,
        "app.bsky.feed.post",
        rkey,
        serde_json::json!({
            "record": { "text": "hello", "createdAt": "2026-06-26T00:00:00Z" }
        }),
        Some(token),
    );
    app.clone().oneshot(request).await.unwrap().status()
}

/// Build a request with an optional `Bearer` header — the two-independent-servers migration
/// tests' request builder (source/destination or old-PDS/Custos, driven through the real router).
pub fn bearer_request(
    method: &str,
    uri: String,
    token: Option<&str>,
    body: axum::body::Body,
) -> axum::http::Request<axum::body::Body> {
    let mut b = axum::http::Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    b.body(body).unwrap()
}

/// Buffer a response body to its raw bytes, with no size cap — for tests that need the exact
/// wire content (a CAR export) rather than a JSON-parsed body.
pub async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

/// Build a `POST uri` request with an optional JSON `body` and an optional `Bearer` auth
/// header — the request builder shared by the account/session/identity XRPC procedures that
/// take a JSON body (or none) plus an optional bearer token. `Content-Type: application/json`
/// is always set: harmless when `body` is `None` (`NoInputBody` rejects only a non-empty body,
/// never checks the header) and required when it's `Some` (`LexiconInput` 400s a JSON body sent
/// without it).
pub fn post_req(
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri(uri)
        .header("Content-Type", "application/json");
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let raw = body.map(|v| v.to_string()).unwrap_or_default();
    builder.body(axum::body::Body::from(raw)).unwrap()
}

/// Insert a bare active account with a randomly generated `did:plc:<uuid-derived>` and an email
/// derived from it, returning the did — the transfer-flow tests' fixture for "some account that
/// exists", where the exact did/email values don't matter, only that they're unique per call.
pub async fn seed_account_random_did(db: &sqlx::SqlitePool) -> String {
    let did = format!(
        "did:plc:{}",
        &uuid::Uuid::new_v4().to_string().replace('-', "")[..24]
    );
    sqlx::query(
        "INSERT INTO accounts (did, email, password_hash, created_at, updated_at) \
         VALUES (?, ?, NULL, datetime('now'), datetime('now'))",
    )
    .bind(&did)
    .bind(format!("{}@example.com", &did[8..16]))
    .execute(db)
    .await
    .expect("insert account");
    did
}

/// Insert an active account (`owner@example.com`, NULL password) plus a fixed `owner.example.com`
/// handle for it — the sovereign-session route tests' "an owning account with a resolvable
/// handle" fixture.
pub async fn seed_owner_account_with_handle(db: &sqlx::SqlitePool, did: &str) {
    insert_account_with_email(db, did, "owner@example.com").await;
    sqlx::query("INSERT INTO handles (handle, did, created_at) VALUES ('owner.example.com', ?, datetime('now'))")
        .bind(did)
        .execute(db)
        .await
        .unwrap();
}

/// POST `body` as JSON to `uri` against `router`, with an optional `Bearer` token, and return `(status, parsed_json_body)` (`Value::Null` if the body doesn't parse) —
/// the auth.md agent-flow route tests' one-shot request/response helper. Each crate wraps it
/// with its own router.
pub async fn post_json_with_bearer(
    router: axum::Router,
    uri: &str,
    body: serde_json::Value,
    token: Option<&str>,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;

    let mut builder = axum::http::Request::builder()
        .method(axum::http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        builder = builder.header("Authorization", format!("Bearer {t}"));
    }
    let response = router
        .oneshot(
            builder
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// A feature crate's routers wrapped the way `pds::app` wraps its two groups: `public` on
/// [`crate::public_surface`] with lexicon output validation inside it (as `pds` does in test
/// builds), `internal` on [`crate::internal_surface`] (`Router::new()` for a crate with none). The rest of the `pds` app is absent, so a
/// path neither router claims is a plain 404, not the `/xrpc/{method}` catch-all's
/// `MethodNotImplemented`.
pub fn test_app<S>(public: axum::Router<S>, internal: axum::Router<S>, state: S) -> axum::Router
where
    S: Clone + Send + Sync + 'static,
    CoreState: axum::extract::FromRef<S>,
{
    let core = <CoreState as axum::extract::FromRef<S>>::from_ref(&state);
    let public = public.layer(axum::middleware::from_fn(
        crate::lexicon::validate_xrpc_output,
    ));
    crate::public_surface(public, &core)
        .merge(crate::internal_surface(internal, &core))
        .with_state(state)
}

/// A [`Notifier`](crate::notify::Notifier) that records every send and reports `devices`
/// payloads enqueued for each account send, so a test can drive a trigger's "a push went out"
/// and "nothing could be sent" branches without a relay.
pub struct RecordingNotifier {
    devices: usize,
    account_sends: Mutex<Vec<(String, crate::notify::NotificationPayload)>>,
    admin_sends: Mutex<Vec<crate::notify::NotificationPayload>>,
}

impl RecordingNotifier {
    pub fn new(devices: usize) -> Arc<Self> {
        Arc::new(Self {
            devices,
            account_sends: Mutex::new(Vec::new()),
            admin_sends: Mutex::new(Vec::new()),
        })
    }

    /// Every account send, in order: the target DID and the payload.
    pub fn account_sends(&self) -> Vec<(String, crate::notify::NotificationPayload)> {
        self.account_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Every operator-alert send, in order.
    pub fn admin_sends(&self) -> Vec<crate::notify::NotificationPayload> {
        self.admin_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl crate::notify::Notifier for RecordingNotifier {
    fn notify_account<'a>(
        &'a self,
        did: &'a str,
        payload: crate::notify::NotificationPayload,
    ) -> Pin<Box<dyn Future<Output = usize> + Send + 'a>> {
        self.account_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((did.to_string(), payload));
        Box::pin(std::future::ready(self.devices))
    }

    fn notify_admins(
        &self,
        payload: crate::notify::NotificationPayload,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.admin_sends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(payload);
        Box::pin(std::future::ready(()))
    }
}

/// A fresh P-256 key wrapped under [`test_master_key`], shaped for the key tables.
pub fn wrapped_test_key() -> (crypto::P256Keypair, custos_db::kem_keys::KemKey) {
    let kp = crypto::generate_p256_keypair().unwrap();
    let key = custos_db::kem_keys::KemKey {
        key_id: kp.key_id.to_string(),
        public_key: kp.public_key.clone(),
        private_key_encrypted: crypto::encrypt_private_key(
            &kp.private_key_bytes,
            &test_master_key(),
        )
        .unwrap(),
    };
    (kp, key)
}

/// Give an existing account an active KEM key and return it.
pub async fn seed_kem_key(db: &sqlx::SqlitePool, did: &str) -> custos_db::kem_keys::KemKey {
    let (_, key) = wrapped_test_key();
    custos_db::kem_keys::insert_active_kem_key(db, did, &key)
        .await
        .unwrap();
    key
}

/// File an anonymous `reserveKemKey` reservation, as an agent-child minter does.
pub async fn reserve_kem_key(db: &sqlx::SqlitePool) -> crypto::P256Keypair {
    let (kp, key) = wrapped_test_key();
    custos_db::kem_keys::insert_reserved_kem_key(db, None, &key)
        .await
        .unwrap();
    kp
}

/// Give `did` an active KEM key and publish it as `#atproto_kem` in the account's cached DID
/// document (merged into an existing document, or a minimal one if none is cached), so space
/// writes pass the KEM gate.
pub async fn publish_kem_key(db: &sqlx::SqlitePool, did: &str) -> custos_db::kem_keys::KemKey {
    let key = seed_kem_key(db, did).await;
    let mut doc = custos_db::dids::get_did_document(db, did)
        .await
        .unwrap()
        .unwrap_or_else(|| serde_json::json!({ "id": did }));
    with_kem_method(&mut doc, did, &key.key_id);
    custos_db::dids::upsert_did_document(db, did, &doc)
        .await
        .unwrap();
    key
}

/// Add `kem_key_id` to `doc` as its `#atproto_kem` verification method.
pub fn with_kem_method(doc: &mut serde_json::Value, did: &str, kem_key_id: &str) {
    let method = serde_json::json!({
        "id": format!("{did}#atproto_kem"),
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": kem_key_id.strip_prefix("did:key:").unwrap_or(kem_key_id),
    });
    match doc
        .get_mut("verificationMethod")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(methods) => methods.push(method),
        None => doc["verificationMethod"] = serde_json::json!([method]),
    }
}
