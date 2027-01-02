/**
 * What the alarm screen says about a change this device didn't sign. Every sentence comes from the
 * before/after the core worked out (`ChangeReview`), so it claims only what the log shows.
 */
import type { ConfirmedChange, UnauthorizedChange } from './ipc';
import { formatTimestamp } from './datetime';
import { getDeadline, getUrgency } from './deadline';

export interface ChangeRow {
  variant: 'remove' | 'restore' | 'modify';
  title: string;
  value?: string;
}

export interface ChangeCopy {
  title: string;
  happened: string;
  /** Everything the sentence doesn't already state. */
  rows: ChangeRow[];
}

const bareHost = (url: string | null) => url?.replace(/^https:\/\//, '') ?? null;
// The field holds every name the operation lists, so it may not be a single handle.
const atHandle = (name: string | null) => (name && /^[\w.-]+$/.test(name) ? `@${name}` : name);

export function describeChange(change: UnauthorizedChange): ChangeCopy {
  const on = `on ${formatTimestamp(change.createdAt)}`;
  const { review } = change;
  if (!review) {
    const retired = (change.operation as { type?: string } | null)?.type === 'plc_tombstone';
    return retired
      ? {
          title: 'Your identity was retired outside Obsign',
          happened: `It was marked as permanently closed ${on}.`,
          rows: [],
        }
      : {
          title: 'Your identity was changed outside Obsign',
          happened: `It happened ${on}. Obsign couldn’t work out what changed.`,
          rows: [],
        };
  }

  const { addedKeys, removedKeys, changedServices } = review.diff;
  const keyRows: ChangeRow[] = [
    ...addedKeys.map((value): ChangeRow => ({ variant: 'modify', title: 'Key added', value })),
    ...removedKeys.map((value): ChangeRow => ({ variant: 'remove', title: 'Key removed', value })),
    ...review.changedVerificationMethods.map(
      (m): ChangeRow => ({
        variant: 'modify',
        title: m.id === 'atproto' ? 'Signing key' : `Key ${m.id}`,
        value: `${m.old ?? 'none'} → ${m.new ?? 'none'}`,
      })
    ),
    ...(review.keyOrderChanged
      ? [{ variant: 'modify', title: 'The order of your keys changed' } as const]
      : []),
  ];

  const values = [
    ...changedServices.map((s) => ({
      what: s.id === 'atproto_pds' ? 'host' : 'service',
      label: s.id === 'atproto_pds' ? 'Host address' : `Service ${s.id}`,
      old: bareHost(s.oldEndpoint),
      new: bareHost(s.newEndpoint),
    })),
    ...(review.handleChange
      ? [
          {
            what: 'handle',
            label: 'Handle',
            old: atHandle(review.handleChange.old),
            new: atHandle(review.handleChange.new),
          },
        ]
      : []),
  ];

  // The title names the most serious part: the host, then keys, then the handle.
  const host = values.find((v) => v.what === 'host');
  const handle = values.find((v) => v.what === 'handle');
  const headline = host ?? (keyRows.length === 0 ? handle : undefined);
  const title = host
    ? 'Your account’s host was changed outside Obsign'
    : keyRows.length > 0
      ? 'Your identity’s keys were changed outside Obsign'
      : handle
        ? 'Your handle was changed outside Obsign'
        : 'Your identity was changed outside Obsign';

  const stated = headline?.old && headline.new ? headline : undefined;
  const rows = [
    ...values
      .filter((v) => v !== stated)
      .map(
        (v): ChangeRow => ({
          variant: 'modify',
          title: v.label,
          value: `${v.old ?? 'none'} → ${v.new ?? 'none'}`,
        })
      ),
    ...keyRows,
  ];
  let happened = `It happened ${on}.`;
  if (stated) happened = `It went from ${stated.old} to ${stated.new} ${on}.`;
  else if (rows.length === 0) happened += ' Your handle, host address and keys are the same.';
  return { title, happened, rows };
}

/**
 * The earliest change that undoing `change` also undoes: an undo goes back past every open change
 * directly before it, and the directory counts the 72 hours from the first one
 * (`find_fork_point` in recovery.rs).
 */
export function firstUndone(
  change: UnauthorizedChange,
  open: UnauthorizedChange[]
): UnauthorizedChange {
  let first = change;
  // Bounded, so operations that name each other can't loop.
  for (let i = 0; i < open.length; i++) {
    const prev = (first.operation as { prev?: string | null } | null)?.prev;
    const before = open.find((c) => c.cid === prev);
    if (!before) break;
    first = before;
  }
  return first;
}

/** When an open change may be confirmed. Null means never. */
export interface Confirmable {
  /** Set while the change can still be undone: confirming has to wait until then. */
  after: Date | null;
  /** Changes are confirmed oldest first, and an earlier one is still open. */
  earlierOpen: boolean;
}

/** What the core will accept (`confirm_identity_change`), worked out so the screen can say it. */
export function confirmable(
  change: UnauthorizedChange,
  open: UnauthorizedChange[],
  now: number
): Confirmable | null {
  const kind = change.review?.kind;
  if (kind !== 'handleOnly' && kind !== 'hostOrKeys') return null;
  return {
    after: kind === 'hostOrKeys' && canUndo(change, now) ? getDeadline(change.createdAt) : null,
    earlierOpen: open[0]?.cid !== change.cid,
  };
}

const canUndo = (change: UnauthorizedChange, now: number) =>
  getUrgency(getDeadline(change.createdAt), now) !== 'expired';

/** The confirm screen's question, and what confirming means. */
export function confirmCopy(change: UnauthorizedChange): { question: string; meaning: string } {
  if (change.review?.kind === 'handleOnly') {
    return {
      question: 'Did you change your handle?',
      meaning:
        'Obsign will stop warning you about this change. It will still warn you about any other. You can change your handle again at any time.',
    };
  }
  const host = change.review?.diff.changedServices.find((s) => s.id === 'atproto_pds');
  return {
    question: host?.newEndpoint
      ? `Did you move to ${bareHost(host.newEndpoint)}?`
      : host
        ? 'Did you remove your account’s host?'
        : 'Did you make this change?',
    meaning:
      'The time to undo this has passed. If you confirm, Obsign will stop warning you about it. If this wasn’t you, don’t confirm.',
  };
}

/**
 * Whether taking `confirmed` back now would block an undo that still works. Its alarm would be
 * open again, so the undo would have to go back past it, and its own 72 hours are over.
 */
export function blocksUndo(
  confirmed: UnauthorizedChange,
  open: UnauthorizedChange[],
  now: number
): boolean {
  return (
    !canUndo(confirmed, now) &&
    open.some((c) => canUndo(c, now) && firstUndone(c, [...open, confirmed]).cid === confirmed.cid)
  );
}

/** The note on a change signed by the same key as one the user confirmed. Null if there is none. */
export function sameSignerNote(
  change: UnauthorizedChange,
  open: UnauthorizedChange[],
  confirmed: ConfirmedChange[],
  now: number
): string | null {
  const earlier = confirmed
    .filter((c) => c.signingKey !== null && c.signingKey === change.signingKey)
    .at(-1);
  if (!earlier) return null;
  const note = 'You confirmed an earlier change made with this key. If that one wasn’t you either, ';
  if (blocksUndo(earlier, open, now)) {
    return `${note}undo this change first, then take that one back in Protection.`;
  }
  const oneUndo =
    canUndo(earlier, now) && firstUndone(change, [...open, earlier]).cid === earlier.cid;
  return oneUndo
    ? `${note}take it back in Protection first. Then one undo covers both.`
    : `${note}take it back in Protection.`;
}
