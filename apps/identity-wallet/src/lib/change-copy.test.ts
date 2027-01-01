import { describe, it, expect } from 'vitest';
import { describeChange, firstUndone } from './change-copy';
import { formatTimestamp } from './datetime';
import { scenarios, type ScenarioName } from './harness/scenarios';
import { seedAlert, seedReview } from './harness/state';
import type { ChangeReview, UnauthorizedChange } from './ipc';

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
