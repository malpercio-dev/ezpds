// Shared, presentation-only helpers for rendering claim-flow errors.
//
// The claim screens keep their own `switch` over `ClaimError.code` for context-specific phrasing,
// but the generic codes — RATE_LIMITED, SERVER_REJECTED, SERVER_ERROR — should read the
// same everywhere and are worth testing in isolation. These are pure string functions (no Svelte,
// no IPC), matching the repo's tested-utility pattern (see `deadline.ts`, `appearance.ts`).

/**
 * Turn a `RATE_LIMITED` error's `Retry-After` value into a human sentence.
 *
 * `retryAfter` is the raw HTTP `Retry-After` header the server sent, or null when it sent none. It
 * is most commonly a whole number of seconds; it can also be an HTTP date, which we don't try to
 * parse precisely (we fall back to a generic "try again later"). The point is to tell the user this
 * is a rate limit — a wait — not a connectivity failure.
 */
export function formatRateLimitMessage(retryAfter: string | null): string {
  const lead = 'Your account host is busy right now.';
  if (retryAfter == null || retryAfter.trim() === '') {
    return `${lead} Please wait a moment and try again.`;
  }
  const seconds = Number(retryAfter.trim());
  if (Number.isInteger(seconds) && seconds > 0) {
    if (seconds < 60) {
      return `${lead} Try again in about ${seconds} second${seconds === 1 ? '' : 's'}.`;
    }
    const minutes = Math.ceil(seconds / 60);
    return `${lead} Try again in about ${minutes} minute${minutes === 1 ? '' : 's'}.`;
  }
  // Non-numeric Retry-After (e.g. an HTTP date) — don't over-parse; keep it honest.
  return `${lead} Please try again later.`;
}

/**
 * The most server-quoted text a sentence will carry. A real atproto error-envelope message fits
 * comfortably; anything longer is a gateway HTML page or other non-message, and rendering it
 * would put kilobytes of markup where a sentence belongs (ADR-0031 bounds server-quoted renders).
 */
const MAX_QUOTED_SERVER_TEXT = 240;

/**
 * Text for a `SERVER_REJECTED` (or another code whose `message` is declared server-quoted,
 * ADR-0031) — the PDS's own
 * error message, shown behind an attributing lead so a third-party PDS's real reason reaches the
 * user. Falls back when the server sent no message; truncates when it sent something that isn't
 * one (a proxy's HTML error page). Only pass fields the Rust enum documents as server-quoted —
 * for the diagnostic `SERVER_ERROR` use {@link formatServerRefusal}.
 */
export function formatServerErrorMessage(message: string): string {
  const trimmed = message.trim();
  if (trimmed.length === 0) return 'Your account host turned this down.';
  if (trimmed.length > MAX_QUOTED_SERVER_TEXT) {
    return `Your account host says: ${trimmed.slice(0, MAX_QUOTED_SERVER_TEXT)}…`;
  }
  return `Your account host says: ${trimmed}`;
}

/**
 * Text for `HANDLE_REJECTED`'s `message` (agent child-account minting), declared server-quoted
 * (ADR-0031) — the reason a proposed handle failed (taken, unreachable domain, …). Rendered
 * inline as a `TextField` error, so the lead is shorter than {@link formatServerErrorMessage}'s
 * but the same bound/fallback/truncation rules apply.
 */
export function formatHandleRejection(message: string): string {
  const trimmed = message.trim();
  if (trimmed.length === 0) return 'Your account host would not accept that handle. Try another.';
  if (trimmed.length > MAX_QUOTED_SERVER_TEXT) {
    return `Your account host says: ${trimmed.slice(0, MAX_QUOTED_SERVER_TEXT)}…`;
  }
  return `Your account host says: ${trimmed}`;
}

/**
 * Text for the shared `SERVER_ERROR`, whose `message` is diagnostic and must not be quoted
 * (ADR-0040). Its `status` is always a real server verdict, so the sentence names the server.
 */
export function formatServerRefusal(status: number): string {
  return `Your account host refused this request (HTTP ${status}). Please try again.`;
}

/**
 * Text for `DEVICE_KEY_UNUSABLE` on any signing ceremony: the identity's Secure Enclave key is
 * gone (a backup restored onto a device). Retrying cannot help, so the sentence points at recovery.
 */
export const DEVICE_KEY_UNUSABLE_MESSAGE =
  'This device no longer holds the key that signs for this identity — that happens when a backup is restored onto a device. Nothing was signed. Recover the identity to use it from this device again.';
