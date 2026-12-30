# Architecture Decision Records

An **Architecture Decision Record (ADR)** captures a single significant
architectural decision: the context that forced it, the decision itself, and the
consequences we accepted. ADRs are the *historical record* — read them to
understand why the architecture is the way it is.

## Rules

- **ADRs are immutable once `Accepted`.** Don't rewrite history. If a decision
  changes, write a *new* ADR and mark the old one `Superseded by ADR-NNNN`.
- **One decision per record.** If you're tempted to use "and", it's probably two
  ADRs.
- **Numbered sequentially**, zero-padded: `0001-...`, `0002-...`. The number is
  permanent; the slug describes the decision.
- **Status** is one of: `Proposed`, `Accepted`, `Deferred`, `Deprecated`,
  `Superseded by ADR-NNNN`. (`Deferred` = decided in principle but intentionally
  not scheduled; it waits on a named trigger.)
- Record decisions that are *already embodied in the code* too — a decision
  doesn't have to be new to be worth recording. Backfilling the load-bearing
  ones gives future readers the "why".

## Writing a new ADR

1. Copy [`adr-template.md`](adr-template.md) to
   `NNNN-short-slug.md` (next number).
2. Fill it in. Keep it tight — an ADR is a page, not a spec. Link to
   design plans / specs for detail.
3. Add it to the log below.
4. If it changes a documented fact, update the relevant doc under
   [`../`](../) in the same change.

## Log

| ADR | Status | Decision |
| --- | --- | --- |
| [0000](0000-record-architecture-decisions.md) | Accepted | Record architecture decisions as ADRs |
| [0001](0001-client-held-rotation-key-custody.md) | Accepted | The user's wallet holds the supreme rotation key; the PDS key ranks below it (ordering later refined to `[device, recovery, PDS]` by [0027](0027-rotation-key-ordering.md)) |
| [0002](0002-wallet-authorized-account-migration.md) | Proposed | Account migration is wallet-authorized by default, with a PDS-signed interop fallback |
| [0003](0003-did-plc-as-did-method.md) | Superseded by ADR-0022 | Use `did:plc` as the account identity method |
| [0004](0004-pds-signed-repo-commits.md) | Accepted | The PDS holds the repo signing key and signs commits |
| [0005](0005-functional-core-imperative-shell.md) | Accepted | Functional Core / Imperative Shell workspace architecture |
| [0006](0006-oauth-callback-via-aswebauthenticationsession.md) | Accepted | OAuth callback via ASWebAuthenticationSession (vendored plugin), not deep links |
| [0007](0007-mobile-only-pds-is-full-pds.md) | Accepted | Mobile-only phase — the PDS is a full PDS (four-phase device model) |
| [0008](0008-pds-as-oci-image-not-nix-built.md) | Accepted | Ship the PDS as an OCI image built by the Dockerfile; keep the flake minimal |
| [0009](0009-deploy-via-railway-github-integration.md) | Accepted | Deploy via Railway's native GitHub integration; CI gates, it doesn't deploy |
| [0010](0010-toolchains-managed-outside-nix.md) | Accepted | Manage the compiler toolchains outside Nix (rustup + dynamic Apple toolchain) |
| [0011](0011-sqlite-via-sqlx.md) | Accepted | SQLite (via sqlx) as the datastore |
| [0012](0012-canonical-dag-cbor-for-plc-ops.md) | Accepted | Canonical DAG-CBOR encoding for did:plc operations |
| [0013](0013-native-swiftui-shell-over-rust-core.md) | Deferred | A native shell (SwiftUI / Kotlin) over the bound Rust core, triggered by Android demand, a blocking WKWebView defect, or an assurance call for native fidelity; background execution is not a trigger (revised 2026-10-20, core split out to [0039](0039-obsign-core-bound-rust-core.md)) |
| [0014](0014-atrium-repo-for-repo-engine.md) | Accepted | Adopt `atrium-repo` for the repo engine's MST and block store (on upstream 0.3.0 since [0046](0046-upstream-atrium-repo-over-fork.md)) |
| [0015](0015-ci-on-github-actions.md) | Accepted | Host CI on GitHub Actions (leaving the tangled spindle) |
| [0016](0016-dynamic-lexicon-permission-set-resolution.md) | Accepted | Dynamic Lexicon-based permission-set resolution, not a static scope table |
| [0017](0017-multi-relay-admin-pairings.md) | Accepted | One global admin device key across N relays; pairings in a single versioned keychain document with a Rust-owned active pointer |
| [0018](0018-admin-signed-request-envelope.md) | Accepted | Admin auth via per-device P-256 signed-request envelopes; master token stays as break-glass |
| [0019](0019-authmd-agent-authentication.md) | Accepted | Adopt the auth.md convention (self-registration, human claim ceremony, jwt-bearer exchange) as the agent-auth surface |
| [0020](0020-set-revocation-trusted-issuers.md) | Accepted | Provider-driven agent revocation via Security Event Tokens, gated on the existing `trusted_issuers` list |
| [0021](0021-identity-ops-require-full-session.md) | Accepted | Identity/PLC ops require a full session (or granular `identity:*`), not `transition:generic`; the wallet claim flow uses a password `createSession` |
| [0022](0022-did-web-for-user-owned-domains.md) | Accepted | `did:plc` remains the default; `did:web` may be minted or hosted only after proving control of a user-owned domain |
| [0023](0023-sovereign-child-agent-identities.md) | Accepted | Agents may be sovereign child identities; hosted defaults to a child while self-hosted defaults to acts-as-you |
| [0024](0024-hosted-agent-credential-forwarding.md) | Accepted | The hosted agent tier forwards each caller's credential and holds no durable user or agent secrets |
| [0025](0025-wallet-driven-repo-key-rotation.md) | Accepted | Repo signing-key rotation is wallet-signed and PDS-submitted, with a staged key promoted under the repo write lock |
| [0026](0026-human-signup-invite-gated.md) | Accepted | Human signup is invite-gated by construction; claim codes are the invite primitive and the Brass Console Codes screen manages them |
| [0027](0027-rotation-key-ordering.md) | Accepted | Genesis rotation keys are ordered `[device, recovery, PDS]` — enclave supremacy over the share-collection threat |
| [0028](0028-otel-native-backend-observability.md) | Accepted | OpenTelemetry-native observability for the backend (traces + metrics + logs into one self-hosted OTLP backend, not Sentry/Bugsink); mobile stays on user-initiated log export |
| [0029](0029-self-hosted-web-analytics-marketing-only.md) | Accepted | Self-hosted, cookieless web analytics (Umami-class) on the public marketing site only — never the apps, PDS backend, or auth/PII surfaces |
| [0030](0030-stable-keychain-group-and-frozen-icloud-container.md) | Accepted | A stable Keychain access group and a frozen iCloud container, both decoupled from the bundle id (a rename must never orphan identity material) |
| [0031](0031-user-facing-error-seam.md) | Accepted | The typed IPC error is the user-facing seam: frontend owns the sentence keyed by `code`, `message` fields are diagnostic unless declared server-quoted, and server attribution must be true |
| [0032](0032-rotating-reusable-dpop-nonces.md) | Accepted | Token-endpoint DPoP nonces are rotating-window HMAC values (reusable ~1–3 min, derived from the persistent JWT secret), matching the reference provider instead of single-use consumed nonces |
| [0033](0033-app-password-personal-details-grant.md) | Accepted | App passwords can carry an opt-in mint-time personal-details grant admitting their sessions to the full-access-only preferences (birth date) — a deliberate reference-PDS divergence so passwordless sovereign accounts can pass the official app's age checks |
| [0034](0034-vendored-atrium-repo-mst-patch.md) | Superseded by [0046](0046-upstream-atrium-repo-over-fork.md) | Vendor `atrium-repo` 0.1.8 with a fix for its `split_subtree` data-loss bug ([atrium#343](https://github.com/atrium-rs/atrium/issues/343)), guarded by a gate test; patches [0014](0014-atrium-repo-for-repo-engine.md) |
| [0035](0035-per-space-operator-takedown.md) | Accepted | Per-space operator takedown as a reversible `spaces.takendown_at` refusal answering `SpaceNotFound`, reaching foreign-authority spaces account takedown cannot |
| [0036](0036-sliding-agent-assertion-renewal.md) | Accepted | Confirmed agent bindings get a 30-day assertion TTL and a sliding renewal on every jwt-bearer exchange; revocation, not expiry, is the kill switch — amends [0019](0019-authmd-agent-authentication.md) |
| [0037](0037-hd-derived-child-custody.md) | Accepted | Child rotation keys are HD-derived from a delegation seed rooted in the recovery seed, making [0023](0023-sovereign-child-agent-identities.md)'s custody claim structural; seed-rotation fan-out deferred, grandchildren out of scope |
| [0038](0038-hand-written-xrpc-methods-over-lexicon-codegen.md) | Accepted | `custos-client`'s typed XRPC methods stay hand-written; `atrium-api` lexicon codegen was investigated and rejected (missing Custos extensions, newtype ripple, narrower error classification, no DPoP, no lexicon for `agents.rs`) |
| [0039](0039-obsign-core-bound-rust-core.md) | Accepted | The wallet's Rust is a platform-free `obsign-core` behind six platform traits (`KeyStore`, `Signer`, `EventSink`, `BackupStore`, `Scheduler`, `Clock`), bound into shells with UniFFI and designed for iOS and Android; no `cfg(target_os)` or Apple crate in the core; split out of [0013](0013-native-swiftui-shell-over-rust-core.md) |
| [0040](0040-shared-wallet-failure-vocabulary.md) | Accepted | Wallet command errors embed one `SharedFailure` vocabulary for session, identity-store, discovery, and plc.directory failures, classified once; `SERVER_ERROR` always carries a real status — amends [0031](0031-user-facing-error-seam.md) |
| [0041](0041-owner-gated-agent-scope-widening.md) | Accepted | An owner widens a live agent's scope grant in place with one biometric tap over the whole scope profile; the grant only grows (`grant ∪ (shown ∩ profile)`), the profile is a hard ceiling that suspends scopes, and claimed agents and children share one consent rule — related to [0019](0019-authmd-agent-authentication.md) and [0036](0036-sliding-agent-assertion-renewal.md), amends neither |
| [0042](0042-unbound-connector-tokens.md) | Accepted | A request naming one of `[oauth] connector_resources` may skip PAR and DPoP and gets an unbound Bearer token on narrower terms: no `identity:`/`account:`/`transition:` scopes, a five-minute lifetime, `aud` = the connector resource; every other request keeps both mandatory — builds on [0024](0024-hosted-agent-credential-forwarding.md) |
| [0043](0043-dedicated-per-account-kem-key.md) | Accepted | Every account gets a dedicated P-256 Spaces KEM key in its own `kem_keys` table, published as `#atproto_kem` at genesis and through a wallet-signed op (or `did.json`) for existing accounts; space writes answer `KemKeyNotPublished` until it is published — builds on [0001](0001-client-held-rotation-key-custody.md) and [0025](0025-wallet-driven-repo-key-rotation.md) |
| [0044](0044-group-custody-and-portability.md) | Proposed | Group accounts carry `[steward keys…, Custos key]` rotation keys, the founding steward's key HD-derived under its own salt (builds on [0037](0037-hd-derived-child-custody.md)), so a group leaves any host with a steward-signed PLC op; Custos-to-Custos moves also carry host-private state |
| [0045](0045-group-action-attribution.md) | Proposed | Group actions are attributed by an RFC 8693 `act` claim on group tokens and service-auth JWTs plus a members-readable audit log, never by fields on group-authored records |
| [0046](0046-upstream-atrium-repo-over-fork.md) | Accepted | Track upstream `atrium-repo` (0.3.0 has the split fix), delete the vendored fork, and drop the planned move to atproto-repo — supersedes [0034](0034-vendored-atrium-repo-mst-patch.md) |
