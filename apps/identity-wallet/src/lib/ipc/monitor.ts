import { invoke } from '@tauri-apps/api/core';
import type { OpDiff } from './claim';
import type { SharedFailure } from './errors';
import type { ChangeDetails } from './recovery';

// ── PLC Monitoring ──────────────────────────────────────────────────────────

/** What an unrecognised operation changed. Matches ChangeKind in change_confirmation.rs. */
export type ChangeKind = 'handleOnly' | 'hostOrKeys' | 'deviceKeyNotFirst';

/**
 * An unrecognised operation compared with the live one before it.
 * Matches ChangeReview in change_confirmation.rs.
 */
export interface ChangeReview extends ChangeDetails {
  kind: ChangeKind;
  /** Whether this device's key is first in the identity as it is now. */
  deviceKeyFirst: boolean;
  diff: OpDiff;
}

/**
 * An unauthorized PLC operation detected by the monitor.
 * Matches UnauthorizedChange struct in plc_monitor.rs with #[serde(rename_all = "camelCase")].
 */
export interface UnauthorizedChange {
  /** CID of the unauthorized operation. */
  cid: string;
  /** ISO 8601 timestamp when plc.directory accepted the operation. */
  createdAt: string;
  /** did:key URI of the key that signed this operation, if identified. */
  signingKey: string | null;
  /** The raw PLC operation JSON for display in alert detail. */
  operation: unknown;
  /** What it changed. Absent when the log doesn't show it. */
  review?: ChangeReview;
}

/**
 * Result of checking a single identity's PLC status.
 * Matches IdentityStatus struct in plc_monitor.rs with #[serde(rename_all = "camelCase")].
 */
export interface IdentityStatus {
  did: string;
  checkFailed: boolean;
  unauthorizedChanges: UnauthorizedChange[];
}

/**
 * Check all managed identities for unauthorized PLC operations.
 * Returns a list of IdentityStatus, one per managed DID.
 *
 * This is the foreground check command — called by the frontend when the app
 * becomes visible (visibilitychange event). It supplements the background
 * polling timer (interval defined by MONITOR_INTERVAL_SECS) with immediate checks on app foreground.
 */
export const checkIdentityStatus = (): Promise<IdentityStatus[]> =>
  invoke('check_identity_status');

// ── "This was me" ───────────────────────────────────────────────────────────

/** A change the user confirmed. Matches ConfirmedChange in change_confirmation.rs. */
export interface ConfirmedChange extends UnauthorizedChange {
  /** ISO 8601 (UTC). */
  acknowledgedAt: string;
}

/** Matches ConfirmError in change_confirmation.rs. Every `message` is diagnostic (ADR-0031). */
export type ConfirmError =
  | { code: 'CHANGE_NOT_OPEN' }
  | { code: 'EARLIER_CHANGE_OPEN' }
  | { code: 'NOT_CONFIRMABLE' }
  | { code: 'UNDO_WINDOW_OPEN' }
  | { code: 'LOG_UNREADABLE'; message: string }
  | { code: 'SIGNING_FAILED'; message: string }
  | SharedFailure;

/**
 * Record that the user made this change. Returns the alarms still open. The core applies the
 * rules itself; the caller runs `authenticateBiometric` first.
 */
export const confirmIdentityChange = (
  did: string,
  operationCid: string
): Promise<UnauthorizedChange[]> => invoke('confirm_identity_change', { did, operationCid });

/** Take a confirmation back. The next check reports the change again. */
export const withdrawIdentityChange = (did: string, operationCid: string): Promise<void> =>
  invoke('withdraw_identity_change', { did, operationCid });

/** The changes the user confirmed, oldest first: exactly the ones left out of the alarms. */
export const listConfirmedChanges = (did: string): Promise<ConfirmedChange[]> =>
  invoke('list_confirmed_changes', { did });

// ── Monitor history ─────────────────────────────────────────────────────────

/** What started a sweep. Matches SweepTrigger in plc_monitor.rs. */
export type SweepTrigger = 'background' | 'foreground';

/**
 * One completed pass over every managed identity.
 * Matches SweepRecord in plc_monitor.rs with #[serde(rename_all = "camelCase")].
 */
export interface SweepRecord {
  /** ISO 8601 (UTC) — when the pass finished. */
  at: string;
  trigger: SweepTrigger;
  identitiesChecked: number;
  /** Of those, the ones plc.directory did not answer for. */
  identitiesFailed: number;
  /** Unauthorized changes standing at the end of the pass, across all identities. */
  unauthorizedFound: number;
}

/**
 * When the directory last answered for one identity.
 * Matches IdentityLastChecked in plc_monitor.rs.
 */
export interface IdentityLastChecked {
  did: string;
  /** ISO 8601, or null if the directory has never answered for this DID. */
  lastVerifiedAt: string | null;
}

/**
 * The monitor's own record of its work.
 * Matches MonitorHistory in plc_monitor.rs.
 */
export interface MonitorHistory {
  /** Newest first. */
  sweeps: SweepRecord[];
  /** One entry per identity in the most recent sweep. */
  identities: IdentityLastChecked[];
  /** How often the unattended sweep runs, in seconds. */
  intervalSecs: number;
}

/**
 * What the background monitor has been doing — the evidence behind the Protection
 * surface. A read of a local record; it performs no check of its own, so a screen that
 * wants a fresh reading calls `checkIdentityStatus()` as well.
 */
export const getMonitorHistory = (): Promise<MonitorHistory> => invoke('get_monitor_history');
