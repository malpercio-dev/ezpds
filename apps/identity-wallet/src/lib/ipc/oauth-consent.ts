import type { SharedFailure } from './errors';
import { invoke } from '@tauri-apps/api/core';

// ── Wallet-confirmed OAuth consent (Phase A) ─────────────────────────────────
//
// Per-identity: both commands take the selected `did` and resolve that identity's hosting PDS.
// `confirmOAuthConsent` signs a device-key envelope over the pending request; callers gate it
// behind `authenticateBiometric()`, so a cancelled prompt signs and sends nothing.

/** A pending OAuth authorization the wallet previews before the biometric gate. */
export type ConsentPreview = {
  requestId: string;
  clientId: string;
  // These come from Rust `Option<T>` without `skip_serializing_if`, so the JSON carries an explicit
  // `null` (not an absent key) when empty — hence `string | null`, not `?: string`.
  clientName: string | null;
  redirectUri: string;
  /** The origin the consent page was requested from (for display). */
  origin: string | null;
  /** The requesting IP (for display). */
  ip: string | null;
  /** The scope tokens the client requested, which bound what the wallet may grant. */
  requestedScope: string[];
  /** If set, the request is pre-bound to this DID; approving as a different DID is refused. */
  loginHint: string | null;
  /**
   * Whether approval requires the two-digit number displayed on the sign-in page (a
   * `login-approval` push was dispatched for this request — Phase C's mandatory
   * anti-MFA-fatigue check). The number itself never reaches the wallet: the user must read it
   * off the login surface, which is the whole proof.
   */
  matchRequired: boolean;
  /**
   * The capability cards the sign-in page shows, built by the server so both screens read the
   * same. Empty from a server that predates them; the screen then lists `requestedScope`.
   */
  cards: ConsentCard[];
  /**
   * The connector's host when this request is for an MCP connector, whose access is not tied to a
   * device key; the review then shows the sign-in page's notice. `null` otherwise.
   */
  connectorHost: string | null;
};

/**
 * One capability card. Mirrors `ConsentCardView` in obsign-core. `icon` and `level` are open
 * strings so a newer server's additions render with a neutral fallback instead of failing.
 */
export type ConsentCard = {
  icon: string;
  title: string;
  /** One plain sentence; may be empty when the title says it all. */
  description: string;
  /** `danger`, `caution`, or `default`. */
  level: string;
  /** Shown under a caution or danger card, in words. */
  warning: string | null;
  /** Plain lines for the expanded view. */
  details: string[];
  /** What the card's toggle grants; unchecking the card drops all of them. */
  grantValues: string[];
  /** The exact tokens, for the expanded view. */
  tokens: string[];
};

/** The recorded decision for a consent request. */
export type ConsentDecision = {
  status: 'approved' | 'denied';
  did: string;
};

/**
 * Errors from the consent commands. Matches `ConsentError` in `oauth_consent.rs`
 * (`#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]`) — codes must match exactly.
 */
export type ConsentError =
  | { code: 'REQUEST_NOT_FOUND' }
  | { code: 'APPROVAL_REJECTED' }
  | { code: 'MATCH_CODE_MISMATCH' }
  | { code: 'ALREADY_RESOLVED' }
  | { code: 'SIGNING_FAILED'; message: string }
  | { code: 'DID_MISMATCH' }
  | { code: 'SERVER_MISMATCH' }
  | SharedFailure;

/**
 * Preview a pending authorization by its typed `userCode`, against the selected DID's hosting PDS.
 * Call this BEFORE the biometric gate — the approval screen must show the client, origin, and
 * scope list first (informed consent).
 */
export const previewOAuthConsent = (did: string, userCode: string): Promise<ConsentPreview> =>
  invoke('preview_oauth_consent', { did, userCode });

/**
 * Preview a pending authorization by its high-entropy `requestId` (the QR-scan / handoff path,
 * Phase B), against the selected DID's hosting PDS. The wallet extracts only the `requestId` from
 * the scanned QR and re-fetches the client, origin, and scope from the server's record here — it
 * never trusts the QR contents for what it displays. Feeds the same review → biometric → sign flow
 * as {@link previewOAuthConsent}.
 */
export const previewOAuthConsentByRequestId = (
  did: string,
  requestId: string
): Promise<ConsentPreview> => invoke('preview_oauth_consent_by_request_id', { did, requestId });

/**
 * Sign and submit a decision for a previewed authorization. `grantedScope` is the space-joined
 * scope set the wallet chose (empty for a denial). Gate this behind `authenticateBiometric()` — it
 * is the authorization boundary that signs the consent envelope with the identity's device key.
 *
 * `matchCode` is the two-digit number the user read off the sign-in page — required to approve
 * when the preview said `matchRequired` (a wrong number is `MATCH_CODE_MISMATCH` and the request
 * stays pending for a retype); never needed to deny.
 */
export const confirmOAuthConsent = (
  did: string,
  requestId: string,
  clientId: string,
  decision: 'approve' | 'deny',
  grantedScope: string,
  matchCode?: string
): Promise<ConsentDecision> =>
  invoke('confirm_oauth_consent', {
    did,
    requestId,
    clientId,
    decision,
    grantedScope,
    matchCode: matchCode ?? null,
  });
