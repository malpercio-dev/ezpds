/**
 * Map a {@link RelayClientError} to an honest, specific operator-facing message.
 *
 * The relay deliberately returns generic messages (it never reveals which check
 * failed), so the *client* is where a failure becomes a specific, actionable state —
 * "check device time", "access revoked", "relay unreachable" — per the design plan's
 * error-handling note. Keeps copy in one place so every screen reuses it.
 */
import type { RelayClientError } from './ipc';
import type { Status } from './components/ui/StatusChip.svelte';

/** How the operator recovers from a given failure. */
export type Recovery = 'pair' | 'retry' | 'forget-or-switch' | 'none';

/**
 * Bound on rendered server-quoted text (ADR-0031 rule 4), measured on the trimmed relay
 * text before the attributing lead is prepended — a proxy's HTML error page is not a
 * reason. Matches the wallet's `MAX_QUOTED_SERVER_TEXT`; the two apps share no code, so
 * the number is duplicated deliberately rather than imported across app boundaries.
 */
const MAX_QUOTED_RELAY_TEXT = 240;

/**
 * A failure rendered as a recovery state: the status chip to show, a short chip label, the
 * full message, and which recovery affordance the screen should offer. This is the
 * error matrix in one place — `describeRelayError` supplies the prose, this adds the chip
 * + CTA so every screen renders failures the same way.
 */
export interface ErrorView {
  status: Status;
  chipLabel: string;
  message: string;
  recovery: Recovery;
}

export function classifyRelayError(error: unknown): ErrorView {
  const e = error as RelayClientError | undefined;
  const message = describeRelayError(error);
  switch (e?.code) {
    case 'NOT_PAIRED':
      // Not paired — route the operator to pairing.
      return { status: 'pending', chipLabel: 'not paired', message, recovery: 'pair' };
    case 'UNREACHABLE':
      // A transient/network failure — retry, with the relay URL visible (the screen
      // renders it). Calm-slate "info", not an alarm: nothing is wrong with the credential.
      return { status: 'info', chipLabel: 'unreachable', message, recovery: 'retry' };
    case 'INVALID_RELAY_URL':
      return { status: 'error', chipLabel: 'bad server url', message, recovery: 'none' };
    case 'RELAY_REJECTED':
      // A revoked device (the relay's one non-generic status) — access is gone; the operator
      // forgets this server or switches to another, they do not blindly re-pair.
      if (e.status === 403) {
        return { status: 'revoked', chipLabel: 'access revoked', message, recovery: 'forget-or-switch' };
      }
      // A 401 is most often a clock outside the relay's ±60s window — surface the
      // "check device time" hint (in `message`) and let the operator retry after fixing it.
      if (e.status === 401) {
        return { status: 'error', chipLabel: 'check device time', message, recovery: 'retry' };
      }
      // A 404 is a definitive answer — the identifier matched nothing on this server
      // (e.g. a moderation lookup for a DID with no account). Retrying won't change it.
      if (e.status === 404) {
        return { status: 'info', chipLabel: 'not found', message, recovery: 'none' };
      }
      // A 400 is a well-formed request the relay refused on its merits (e.g. "account has
      // no password to reset", a duplicate email). `message` carries the relay's own
      // reason — a definitive answer, so no retry.
      if (e.status === 400) {
        return { status: 'info', chipLabel: 'not applicable', message, recovery: 'none' };
      }
      // A 409 is a request the relay refused because of the target's current state (a
      // redeemed code, an account that is not active). `message` carries the relay's own
      // reason. Repeating the request cannot change the answer, so no retry.
      if (e.status === 409) {
        return { status: 'info', chipLabel: 'refused', message, recovery: 'none' };
      }
      return { status: 'error', chipLabel: 'rejected', message, recovery: 'retry' };
    case 'NO_SUCH_PAIRING':
      // The pairing has been removed (likely on another screen). It may have been
      // auto-promoted or deleted, so list_pairings() will resolve the actual state.
      return { status: 'error', chipLabel: 'no such server', message, recovery: 'none' };
    case 'SELF_REVOKE_NOT_ALLOWED':
      // The remote revoke was aimed at the device in hand — not a failure to retry,
      // a redirect: self-revoke lives in Settings, where the local cleanup happens too.
      return { status: 'info', chipLabel: 'this device', message, recovery: 'none' };
    case 'DEVICE_KEY':
    case 'KEYCHAIN':
    case 'BAD_RESPONSE':
    default:
      return { status: 'error', chipLabel: 'failed', message, recovery: 'retry' };
  }
}

export function describeRelayError(error: unknown): string {
  const e = error as RelayClientError | undefined;
  switch (e?.code) {
    case 'NOT_PAIRED':
      return 'This device is not paired yet. Pair it first.';
    case 'INVALID_RELAY_URL':
      return 'That server URL is not a valid address.';
    case 'UNREACHABLE':
      return 'Could not reach the server. Check the URL and your connection.';
    case 'RELAY_REJECTED':
      // 403 is the one non-generic relay status: this device was revoked server-side.
      if (e.status === 403) {
        return 'Access to this server has been revoked. Forget it and switch to another, or pair again if access is restored.';
      }
      // 401 covers an expired/used pairing code, a bad signature, or — for a signed
      // request — a clock outside the relay's ±60s window. Surface the time hint too.
      if (e.status === 401) {
        return 'The server rejected the request. The pairing code may be expired or used, or this device clock may be off — check the device time.';
      }
      // 404: the lookup was well-formed and authenticated; the server just has no
      // matching record. Literal truth, no alarm.
      if (e.status === 404) {
        return 'Nothing on this server matches that identifier.';
      }
      // 400: a well-formed request refused on its merits. The relay's own reason is the
      // most useful thing to show an authenticated operator; fall back if it sent none.
      // Attributed and length-bounded (ADR-0031 rule 4): a pairing set can include a relay
      // this operator does not run, so its text must never read as the console's own voice,
      // and an HTML error page from something in front of it must not render as a reason.
      // A 409 states why the target's current state refuses the request, and renders
      // under the same rule.
      if (e.status === 400 || e.status === 409) {
        const reason = e.message?.trim();
        if (!reason) {
          return e.status === 400
            ? 'The server rejected the request as invalid.'
            : 'The server refused the request and gave no reason (HTTP 409).';
        }
        const quoted =
          reason.length > MAX_QUOTED_RELAY_TEXT
            ? `${reason.slice(0, MAX_QUOTED_RELAY_TEXT)}…`
            : reason;
        return `The server reported: ${quoted}`;
      }
      return `The server rejected the request (HTTP ${e.status}).`;
    case 'NO_SUCH_PAIRING':
      return 'That server is no longer in this device list. It may have been removed on another screen.';
    case 'SELF_REVOKE_NOT_ALLOWED':
      return 'This is the device in your hand. To revoke it, use Settings → Revoke on this server.';
    case 'DEVICE_KEY':
      return 'Could not use this device admin key.';
    case 'KEYCHAIN':
      return 'A secure-storage error occurred on this device.';
    case 'BAD_RESPONSE':
      return 'The server returned an unexpected response.';
    default:
      return 'Something went wrong. Try again.';
  }
}
