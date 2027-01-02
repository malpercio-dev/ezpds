import { describe, it, expect } from 'vitest';
import {
  blocksUndo,
  confirmable,
  confirmCopy,
  describeChange,
  firstUndone,
  sameSignerNote,
} from './change-copy';
import { getDeadline } from './deadline';
import { formatTimestamp } from './datetime';
import { scenarios, type ScenarioName } from './harness/scenarios';
import { seedAlert, seedReview } from './harness/state';
import type { ChangeReview, ConfirmedChange, UnauthorizedChange } from './ipc';

const AT = '2026-12-30T14:14:00Z';
const ON = `on ${formatTimestamp(AT)}`;
const describeReview = (review?: Partial<ChangeReview>) =>
  describeChange(seedAlert('x', AT, review && seedReview(review)));

const handleChange = { id: 'handle', old: 'old.test', new: 'new.test' };
const diff = { addedKeys: [], removedKeys: [], changedServices: [], prevCid: null };
const host = {
  id: 'atproto_pds',
  changeType: 'modified' as const,
  oldEndpoint: 'https://old.example',
  newEndpoint: 'https://new.example',
};

describe('describeChange', () => {
  it.each<[ScenarioName, string]>([
    ['alert-active', 'Your handle was changed outside Obsign'],
    ['alert-host', 'Your account’s host was changed outside Obsign'],
    ['alert-keys', 'Your identity’s keys were changed outside Obsign'],
    ['alert-device-key-outranked', 'Your identity’s keys were changed outside Obsign'],
    ['alert-unreadable', 'Your identity was changed outside Obsign'],
  ])('%s is titled "%s"', (name, title) => {
    expect(describeChange(scenarios[name]().identities[0].alerts[0]).title).toBe(title);
  });

  it('states old and new values once', () => {
    expect(describeReview({ handleChange })).toMatchObject({
      happened: `It went from @old.test to @new.test ${ON}.`,
      rows: [],
    });
    expect(describeReview({ diff: { ...diff, changedServices: [host] } })).toMatchObject({
      happened: `It went from old.example to new.example ${ON}.`,
      rows: [],
    });
  });

  it('lists what the sentence leaves out', () => {
    const copy = describeReview({
      handleChange,
      diff: { ...diff, changedServices: [host], addedKeys: ['did:key:a'] },
    });
    expect(copy.title).toContain('host');
    expect(copy.rows.map((r) => [r.title, r.value])).toEqual([
      ['Handle', '@old.test → @new.test'],
      ['Key added', 'did:key:a'],
    ]);
  });

  it('never reads a keys change as a handle change', () => {
    const copy = describeReview({ handleChange, keyOrderChanged: true });
    expect(copy.title).toContain('keys');
    expect(copy.rows.map((r) => r.title)).toEqual(['Handle', 'The order of your keys changed']);
  });

  it('shows a removed handle as a row', () => {
    const copy = describeReview({ handleChange: { ...handleChange, new: null } });
    expect(copy.happened).toBe(`It happened ${ON}.`);
    expect(copy.rows[0].value).toBe('@old.test → none');
  });

  it('says when nothing it compares differs, and when it has no comparison', () => {
    expect(describeReview({}).happened).toContain('are the same');
    expect(describeReview().happened).toContain('couldn’t work out');
    const retired = { ...seedAlert('x', AT), operation: { type: 'plc_tombstone' } };
    expect(describeChange(retired).title).toContain('retired');
  });
});

describe('firstUndone', () => {
  const change = (cid: string, prev: string | null): UnauthorizedChange => ({
    ...seedAlert(cid, AT),
    cid,
    operation: { prev },
  });

  it('goes back through the open changes directly before', () => {
    const [a, b, c] = [change('a', 'root'), change('b', 'a'), change('c', 'b')];
    expect(firstUndone(c, [a, b, c])).toBe(a);
    // An accepted operation in between ends the run.
    expect(firstUndone(c, [a, c])).toBe(c);
  });

  it('stops on operations that name each other', () => {
    const [a, b] = [change('a', 'b'), change('b', 'a')];
    expect(['a', 'b']).toContain(firstUndone(a, [a, b]).cid);
  });
});

const HOUR = 3600_000;
const START = Date.parse(AT);

// The table in docs/design-plans/2026-12-30-confirm-own-identity-changes.md.
describe('confirmable', () => {
  const at = (review: Partial<ChangeReview> | undefined, hours: number) => {
    const change = seedAlert('x', AT, review && seedReview(review));
    return confirmable(change, [change], START + hours * HOUR);
  };
  const ready = { after: null, earlierOpen: false };

  it('allows a handle change at any time', () => {
    expect(at({ kind: 'handleOnly' }, 1)).toEqual(ready);
    expect(at({ kind: 'handleOnly' }, 73)).toEqual(ready);
  });

  it('makes a host or key change wait until it can no longer be undone', () => {
    expect(at({ kind: 'hostOrKeys' }, 71)).toEqual({ ...ready, after: getDeadline(AT) });
    expect(at({ kind: 'hostOrKeys' }, 73)).toEqual(ready);
  });

  it('never allows a change that cost this device first place, or one the log doesn’t show', () => {
    for (const hours of [1, 73]) {
      expect(at({ kind: 'deviceKeyNotFirst' }, hours)).toBeNull();
      expect(at(undefined, hours)).toBeNull();
    }
  });

  it('goes oldest first', () => {
    const open = ['a', 'b'].map((seed) => seedAlert(seed, AT, seedReview({ kind: 'handleOnly' })));
    expect(confirmable(open[1], open, START)).toEqual({ after: null, earlierOpen: true });
  });
});

describe('confirmCopy', () => {
  const question = (review: Partial<ChangeReview>) =>
    confirmCopy(seedAlert('x', AT, seedReview(review))).question;

  it('asks about the change it is confirming', () => {
    expect(question({ kind: 'handleOnly', handleChange })).toBe('Did you change your handle?');
    expect(question({ diff: { ...diff, changedServices: [host] } })).toBe(
      'Did you move to new.example?'
    );
    expect(question({ diff: { ...diff, addedKeys: ['did:key:a'] } })).toBe(
      'Did you make this change?'
    );
  });
});

describe('a new change signed by the key of a confirmed one', () => {
  const key = 'did:key:same';
  const earlier: ConfirmedChange = {
    ...seedAlert('earlier', AT),
    signingKey: key,
    acknowledgedAt: AT,
  };
  const later: UnauthorizedChange = {
    ...seedAlert('later', new Date(START + 60 * HOUR).toISOString()),
    signingKey: key,
    operation: { prev: earlier.cid },
  };
  const note = (hours: number, change = later) =>
    sameSignerNote(change, [change], [earlier], START + hours * HOUR);

  it('says so, and which to undo first', () => {
    // Both can still be undone.
    expect(note(61)).toContain('one undo covers both');
    expect(blocksUndo(earlier, [later], START + 61 * HOUR)).toBe(false);
    // Only the later one: an undo that had to go back past the earlier one would be refused.
    expect(note(80)).toContain('undo this change first');
    expect(blocksUndo(earlier, [later], START + 80 * HOUR)).toBe(true);
    // Neither.
    expect(note(200)).toMatch(/take it back in Protection\.$/);
    expect(blocksUndo(earlier, [later], START + 200 * HOUR)).toBe(false);
  });

  it('doesn’t promise one undo when an accepted change sits between them', () => {
    expect(note(61, { ...later, operation: { prev: 'other' } })).toMatch(/in Protection\.$/);
  });

  it('says nothing for another key, or one Obsign couldn’t identify', () => {
    expect(note(61, { ...later, signingKey: 'did:key:other' })).toBeNull();
    const unknown = { ...earlier, signingKey: null };
    expect(sameSignerNote({ ...later, signingKey: null }, [later], [unknown], START)).toBeNull();
  });
});
