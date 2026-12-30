//! The forward-only schema migration manifest.
//!
//! `MIGRATIONS` is the ordered list of every schema version, each pairing a
//! version number with its `include_str!`-embedded SQL file under `migrations/`.
//! Kept in its own module so a schema change touches only this file plus the new
//! `migrations/VNNN__*.sql` file, leaving the pool setup and migration runner in
//! `lib.rs` untouched. The runner (`run_migrations`) applies every entry whose
//! version is absent from `schema_migrations`, in order, inside one transaction.
//!
//! Invariants (see this crate's `AGENTS.md`): versions are sequential positive integers
//! starting at 1, and an applied migration's SQL is never modified — only new
//! higher-numbered entries are appended.

/// One schema migration: its version number and the SQL that applies it.
pub(super) struct Migration {
    pub(super) version: u32,
    pub(super) sql: &'static str,
}

/// Every schema migration in application order.
///
/// `include_str!` paths are relative to this file's directory (`src/`), so they
/// point at `src/migrations/VNNN__*.sql`.
pub(super) static MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: include_str!("migrations/V001__init.sql"),
    },
    Migration {
        version: 2,
        sql: include_str!("migrations/V002__auth_identity.sql"),
    },
    Migration {
        version: 3,
        sql: include_str!("migrations/V003__relay_signing_keys.sql"),
    },
    Migration {
        version: 4,
        sql: include_str!("migrations/V004__claim_codes_invite.sql"),
    },
    Migration {
        version: 5,
        sql: include_str!("migrations/V005__pending_accounts.sql"),
    },
    Migration {
        version: 6,
        sql: include_str!("migrations/V006__devices_v2.sql"),
    },
    Migration {
        version: 7,
        sql: include_str!("migrations/V007__pending_sessions.sql"),
    },
    Migration {
        version: 8,
        sql: include_str!("migrations/V008__did_promotion.sql"),
    },
    Migration {
        version: 9,
        sql: include_str!("migrations/V009__sessions_v2.sql"),
    },
    Migration {
        version: 10,
        sql: include_str!("migrations/V010__recovery_shares.sql"),
    },
    Migration {
        version: 11,
        sql: include_str!("migrations/V011__pending_shares.sql"),
    },
    Migration {
        version: 12,
        sql: include_str!("migrations/V012__oauth_token_endpoint.sql"),
    },
    Migration {
        version: 13,
        sql: include_str!("migrations/V013__identity_wallet_oauth_client.sql"),
    },
    Migration {
        version: 14,
        sql: include_str!("migrations/V014__password_reset_tokens.sql"),
    },
    Migration {
        version: 15,
        sql: include_str!("migrations/V015__jwt_signing_secret.sql"),
    },
    Migration {
        version: 16,
        sql: include_str!("migrations/V016__blobs.sql"),
    },
    Migration {
        version: 17,
        sql: include_str!("migrations/V017__repo_blocks.sql"),
    },
    Migration {
        version: 18,
        sql: include_str!("migrations/V018__accounts_repo_root.sql"),
    },
    Migration {
        version: 19,
        sql: include_str!("migrations/V019__per_account_repo_signing_key.sql"),
    },
    Migration {
        version: 20,
        sql: include_str!("migrations/V020__accounts_repo_rev.sql"),
    },
    Migration {
        version: 21,
        sql: include_str!("migrations/V021__blocks_rev.sql"),
    },
    Migration {
        version: 22,
        sql: include_str!("migrations/V022__iroh_identity.sql"),
    },
    Migration {
        version: 23,
        sql: include_str!("migrations/V023__account_preferences.sql"),
    },
    Migration {
        version: 24,
        sql: include_str!("migrations/V024__account_delete_after.sql"),
    },
    Migration {
        version: 25,
        sql: include_str!("migrations/V025__admin_devices.sql"),
    },
    Migration {
        version: 26,
        sql: include_str!("migrations/V026__account_lifecycle_status.sql"),
    },
    Migration {
        version: 27,
        sql: include_str!("migrations/V027__transfers.sql"),
    },
    Migration {
        version: 28,
        sql: include_str!("migrations/V028__repo_seq.sql"),
    },
    Migration {
        version: 29,
        sql: include_str!("migrations/V029__transfer_accept_devices.sql"),
    },
    Migration {
        version: 30,
        sql: include_str!("migrations/V030__transfer_complete_audit.sql"),
    },
    Migration {
        version: 31,
        sql: include_str!("migrations/V031__app_passwords.sql"),
    },
    Migration {
        version: 32,
        sql: include_str!("migrations/V032__reserved_signing_keys.sql"),
    },
    Migration {
        version: 33,
        sql: include_str!("migrations/V033__plc_operation_tokens.sql"),
    },
    Migration {
        version: 34,
        sql: include_str!("migrations/V034__account_deletion_tokens.sql"),
    },
    Migration {
        version: 35,
        sql: include_str!("migrations/V035__block_owners.sql"),
    },
    Migration {
        version: 36,
        sql: include_str!("migrations/V036__email_tokens.sql"),
    },
    Migration {
        version: 37,
        sql: include_str!("migrations/V037__agent_auth.sql"),
    },
    Migration {
        version: 38,
        sql: include_str!("migrations/V038__agent_identities_nullable_did.sql"),
    },
    Migration {
        version: 39,
        sql: include_str!("migrations/V039__blob_owners.sql"),
    },
    Migration {
        version: 40,
        sql: include_str!("migrations/V040__agent_audit_events.sql"),
    },
    Migration {
        version: 41,
        sql: include_str!("migrations/V041__claim_codes_revoked.sql"),
    },
    Migration {
        version: 42,
        sql: include_str!("migrations/V042__canonical_wallet_oauth_client.sql"),
    },
    Migration {
        version: 43,
        sql: include_str!("migrations/V043__sovereign_session_nonces.sql"),
    },
    Migration {
        version: 44,
        sql: include_str!("migrations/V044__did_web_hosting.sql"),
    },
    Migration {
        version: 45,
        sql: include_str!("migrations/V045__normalize_account_emails.sql"),
    },
    Migration {
        version: 46,
        sql: include_str!("migrations/V046__operator_account_audit.sql"),
    },
    Migration {
        version: 47,
        sql: include_str!("migrations/V047__agent_children.sql"),
    },
    Migration {
        version: 48,
        sql: include_str!("migrations/V048__signing_key_status.sql"),
    },
    Migration {
        version: 49,
        sql: include_str!("migrations/V049__agent_child_deletions.sql"),
    },
    Migration {
        version: 50,
        sql: include_str!("migrations/V050__recovery_escrow.sql"),
    },
    Migration {
        version: 51,
        sql: include_str!("migrations/V051__account_labels.sql"),
    },
    Migration {
        version: 52,
        sql: include_str!("migrations/V052__admin_audit_events.sql"),
    },
    Migration {
        version: 53,
        sql: include_str!("migrations/V053__recovery_otps.sql"),
    },
    Migration {
        version: 54,
        sql: include_str!("migrations/V054__pending_plc_registered.sql"),
    },
    Migration {
        version: 55,
        sql: include_str!("migrations/V055__drop_pending_shares.sql"),
    },
    Migration {
        version: 56,
        sql: include_str!("migrations/V056__pending_oauth_authorizations.sql"),
    },
    Migration {
        version: 57,
        sql: include_str!("migrations/V057__waitlist_signups.sql"),
    },
    Migration {
        version: 58,
        sql: include_str!("migrations/V058__notifications.sql"),
    },
    Migration {
        version: 59,
        sql: include_str!("migrations/V059__pending_oauth_response_mode.sql"),
    },
    Migration {
        version: 60,
        sql: include_str!("migrations/V060__pending_oauth_push.sql"),
    },
    Migration {
        version: 61,
        sql: include_str!("migrations/V061__oauth_refresh_sessions.sql"),
    },
    Migration {
        version: 62,
        sql: include_str!("migrations/V062__oauth_dpop_jkt_binding.sql"),
    },
    Migration {
        version: 63,
        sql: include_str!("migrations/V063__app_password_personal_details.sql"),
    },
    Migration {
        version: 64,
        sql: include_str!("migrations/V064__notification_ping.sql"),
    },
    Migration {
        version: 65,
        sql: include_str!("migrations/V065__spaces.sql"),
    },
    Migration {
        version: 66,
        sql: include_str!("migrations/V066__space_record_rev.sql"),
    },
    Migration {
        version: 67,
        sql: include_str!("migrations/V067__space_writers.sql"),
    },
    Migration {
        version: 68,
        sql: include_str!("migrations/V068__account_record_count.sql"),
    },
    Migration {
        version: 69,
        sql: include_str!("migrations/V069__space_app_allow_list.sql"),
    },
    Migration {
        version: 70,
        sql: include_str!("migrations/V070__space_takedown.sql"),
    },
    Migration {
        version: 71,
        sql: include_str!("migrations/V071__agent_handle_hint.sql"),
    },
    Migration {
        version: 72,
        sql: include_str!("migrations/V072__labels_seeded.sql"),
    },
    Migration {
        version: 73,
        sql: include_str!("migrations/V073__space_read_write_split.sql"),
    },
    Migration {
        version: 74,
        sql: include_str!("migrations/V074__space_notify_topology.sql"),
    },
    Migration {
        version: 75,
        sql: include_str!("migrations/V075__space_revoked_credentials.sql"),
    },
    Migration {
        version: 76,
        sql: include_str!("migrations/V076__agent_credentials_hashed_at_rest.sql"),
    },
    Migration {
        version: 77,
        sql: include_str!("migrations/V077__oauth_grant_agent_records.sql"),
    },
    Migration {
        version: 78,
        sql: include_str!("migrations/V078__oauth_token_resource.sql"),
    },
    Migration {
        version: 79,
        sql: include_str!("migrations/V079__space_policy.sql"),
    },
    Migration {
        version: 80,
        sql: include_str!("migrations/V080__kem_keys.sql"),
    },
    Migration {
        version: 81,
        sql: include_str!("migrations/V081__space_notify_registrations_by_endpoint.sql"),
    },
    Migration {
        version: 82,
        sql: include_str!("migrations/V082__space_syncer_notice_retries.sql"),
    },
    Migration {
        version: 83,
        sql: include_str!("migrations/V083__space_writer_removed_at.sql"),
    },
    Migration {
        version: 84,
        sql: include_str!("migrations/V084__space_repo_update_retries.sql"),
    },
    Migration {
        version: 85,
        sql: include_str!("migrations/V085__space_uri_at_space.sql"),
    },
    Migration {
        version: 86,
        sql: include_str!("migrations/V086__oauth_client_scope.sql"),
    },
    Migration {
        version: 87,
        sql: include_str!("migrations/V087__oauth_client_fetched_at.sql"),
    },
    Migration {
        version: 88,
        sql: include_str!("migrations/V088__oauth_consent_cards.sql"),
    },
    Migration {
        version: 89,
        sql: include_str!("migrations/V089__blob_takedowns.sql"),
    },
];
