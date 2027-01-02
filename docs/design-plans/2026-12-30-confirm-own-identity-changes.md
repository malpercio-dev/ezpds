# "This was me": confirming a change Obsign didn't sign

Status: agreed 2026-12-30. Design note for MM-638. Slices 1 to 4 are built; slice 5 (prevention) is not.

## The problem

Obsign raises an alarm for any operation in the public directory that this device's key didn't sign,
and the alarm stands until the operation is nullified (`plc_monitor::standing_changes`). That is right
for an attack. It is wrong when the user made the change through a key the device doesn't hold, such
as changing a handle on bsky.app while the account is still hosted there. The alarm then never ends,
and it takes over the app on every launch.

The fix has to let the user end that alarm without giving an attacker's change the same exit.

## Recommendation

Add a confirmation that covers **one operation**, is **signed by the device key**, and can be **taken
back**. How hard it is depends on what the operation changed, decided in Rust from the directory's log:

| What the operation did | While it can be undone (72 hours) | After that |
|---|---|---|
| Changed only the handle | Review, then Face ID | Same |
| Changed the host address, the signing key, or a rotation key below this device's | Can't be confirmed. The screen says when it can | Review, hold to confirm, then Face ID |
| Left this device's key anywhere but first, retired the identity, or can't be fully read | Never | Never |

The third row is the safety boundary. PLC ranks rotation keys by position, so while the device key is
first the wallet can still sign a correction at any time, even for a change the user confirmed by
mistake. Once it isn't first, confirming would hide a loss of control. That screen offers what can
still help: undo inside the window, claim the identity again, or remove it from Obsign.

The device key must be first both in the operation being confirmed and in the current state.

## Two existing gaps to fix first

I checked these with a throwaway test against `main` (bfde100). Both weaken the alarm today, and a
confirmation built on top would make them worse.

**1. "Review & override" can't undo a host's change on a newly claimed identity.** `find_fork_point`
walks back to the last operation *the device key signed*. A claim is signed by the old host, so a
claimed identity has none until the wallet signs something. The override fails with "No
device-key-signed operation found before the unauthorized change", and the screen reports that the
device couldn't sign. This is the issue's main case, so today that user can neither accept the change
nor undo it.

The same walk causes a second problem once confirmations exist. If the user confirms change A and an
attacker then makes change B, undoing B would go back past A. That reverts something the user wanted,
and the directory refuses it if A is more than 72 hours old.

*Fix:* the fork point becomes the nearest earlier live operation that isn't an open alarm: signed by
the device, confirmed by the user, or part of the history accepted at claim. The device key must still
outrank the attacker's key there, or the override is refused with an accurate message.

*Built as:* `recovery::find_fork_point`. The 72 hours are checked on the first operation being undone,
which is what the directory judges, not only on the disputed one. The undo screen's before/after also
gained the handle, signing key and key order here (`ChangeDetails`) rather than in slice 3, because
undoing a handle change showed as no change. Slice 3 kept them out of `OpDiff` and reuses
both for the alarm.

**2. The wallet's own operations can swallow an attack.** The monitor looks only at entries missing
from its cached log. Ten other call sites (`store_plc_log` in the handle, re-key, recovery, repair,
migration and similar flows) replace that cache with the latest log without classifying it. If a
hostile operation lands and the user then changes their handle in Obsign before the next sweep, the
hostile operation goes straight into the cache and never raises an alarm.

*Fix:* give those flows one shared refresh that classifies new entries before the cache advances. A
flow may name the operations it expects. Only a completed claim or migration accepts a whole log.

*Built as:* `plc_monitor::absorb_log`. Two details differ from the plan above. Nothing accepts a whole
log: with no cached log, history is accepted only up to the operation that first listed this device's
key, and an identity whose log never listed it is left out of the sweep. And accepting the handle
operation a host signs during **Change handle** moved here from slice 5, because classifying the log
would otherwise have raised an alarm for it every time. A sweep that runs mid-flow still can.

A related case, found by reading and since reproduced: a claim registers the identity before its log is
cached. If a sweep runs in between, or the user abandons the claim there, the account's whole history
can be flagged. The shared refresh should cover it by skipping identities whose claim hasn't finished.

## The questions in the issue

### Who may confirm

The person holding the unlocked device: Face ID or passcode, then a device-key signature.

The signature covers `obsign-plc-ack-v1`, the DID, the operation's CID and the time, one per line. PLC
operations are signed as DAG-CBOR maps, and this text can't decode as one, so the signature can't be
reused as an operation. The CID commits to the operation and, through `prev`, to the history before it.
The wallet recomputes the CID from the operation it displayed instead of trusting the directory's label.

Every sweep checks the signature. A planted, copied or corrupted record doesn't verify, and the alarm
stays up. An identity whose device key is unusable can't confirm anything until it is recovered.

What this doesn't prove: the Face ID check runs in the frontend, and the enclave key itself requires an
unlocked device but not a fresh Face ID. Code already running inside the app could request a signature,
as it could for an override today. So the rules in the table are enforced in Rust, not in the screen.

### What the user sees first

The change itself, compared with the live operation before it: old and new handle, old and new host
address, and keys added, removed or moved. `OpDiff` covers only rotation keys and services, so it needs
handle, signing-key and key-order fields. Without them a handle change would display as no change.

Then who signed it, in terms the wallet can back up: "a key that was already on your identity". The
wallet can't prove which key belongs to the host, so it shouldn't say "your host did this". The raw key
stays under Advanced.

With several open changes, the user confirms them oldest first, one at a time. Each builds on the one
before, so accepting a later change while disputing an earlier one makes no sense. The reverse does:
"the handle was me, the host address wasn't".

### How it interacts with the 72 hours

For a handle, confirming early costs little: the user can change it back in Obsign whenever they like.

For the middle row, waiting is the protection. For three days the alarm keeps returning and undo stays
the only action, so nobody can be talked into waving it away while undoing is still one step. Someone
who really did move hosts with another tool sees the alarm for up to three days, once. That is the main
cost of this design, and it was accepted (see [Decided](#decided)).

### Where it lives

In its own per-identity Keychain record, `{did}:plc-acks`, as `{ cid, acknowledgedAt, signature }`.

The issue suggested dropping a confirmed change from the standing record, as a nullified one is. I'd
keep it there and filter it on the way out. The audit-log cache has already moved past the change, so
once dropped it could never be raised again. Kept, a lost or invalid confirmation brings the alarm back:

- `standing`: every live operation the device didn't sign. Stored, exactly as today.
- `reported`: `standing` minus those with a valid confirmation. Sweeps, badges, the launch takeover and
  the sweep log use this.

Two records also mean a sweep and a confirmation running together can't overwrite each other.
`remove_identity` has to delete the new record too. A later unrecognised operation has a new CID, so it
still alarms, sends a notification and takes over the next launch.

*Built as:* `change_confirmation.rs`. Each open alarm also carries a `review` (its kind and
before/after), worked out from the log on every sweep and never stored. A confirmation is checked
against the current device key, so recovering the identity onto a new key brings confirmed alarms back.
Those operations don't list the new key, so they can't be confirmed again.

### Preventing the alarm

Mostly this exists already. **Change handle** in Obsign works for any host the wallet can sign in to,
bsky.social included, by asking for the account password. Two additions:

- **Say so at the right moment.** After a claim, and on the identity's Manage screen while its host still
  holds a key: "Change your handle here in Obsign. If you change it in another app, Obsign will warn you."
- **Expect our own change.** The host may sign the handle operation itself during that flow. If a sweep
  runs before the flow finishes, the user gets an alarm for their own tap. The flow should record the
  handle it asked for, and the shared refresh should accept one operation that changes only that.

Obsign can't see a change coming in another app, so prevention doesn't replace confirmation.

### Copy

Today's alarm says "A key you didn't authorize was added" for every single change, which is false for a
handle. Each kind needs its own sentence. Draft text, in the user register:

| Screen | Text |
|---|---|
| Alarm, handle | **Your handle was changed outside Obsign.** It went from @old to @new on Dec 30 at 2:14 PM. If that wasn't you, undo it. |
| Buttons | **Undo this change** (primary), **This was me** (secondary) |
| Confirm, handle | **Did you change your handle?** Obsign will stop warning you about this change. It will still warn you about any other. You can change your handle again at any time. |
| Alarm, host address | **Your account's host was changed outside Obsign.** It went from old.example to new.example. If that wasn't you, undo it before Friday at 2:14 PM. |
| Under it, during the 72 hours | If you moved hosts yourself, you can confirm it here after Friday at 2:14 PM. |
| Confirm, after the 72 hours | **Did you move to new.example?** The time to undo this has passed. If you confirm, Obsign will stop warning you about it. If this wasn't you, don't confirm. |
| Confirm button | **I made this change** |
| Device key not first | **This device no longer controls your identity.** Another key now ranks above it. |

*Built so far:* the alarm copy, old and new values, **Undo this change** and the device-key-not-first
state (`change-copy.ts`, `AlertDetailScreen.svelte`). `review` gained `deviceKeyFirst`, because claiming
the identity again puts this device first without ending the alarm, and the last row would then be false.
That state doesn't link to removal: **Remove identity** starts by deleting the account on its host.
The confirm step is `ConfirmChangeScreen.svelte`; for a host or key change the button is a hold.

"Undo" replaces "Review & override" on this tier. The dismiss action stays "Not now" and stays
in-memory: it is still not a confirmation.

## Taking it back

The Protection screen lists **Changes you confirmed**, each with its date and **This wasn't me**. That
deletes the confirmation. The alarm returns, with undo if the 72 hours are still running.

If a new alarm was signed by the same key as a confirmed change, the alarm says so: "You confirmed an
earlier change made with this key." A mistaken confirmation is most likely to matter then, and taking it
back first lets one undo cover both.

*Built as:* `sameSignerNote` and `blocksUndo` in `change-copy.ts`. That last sentence holds only while
the confirmed change can still be undone. Once its 72 hours are over, taking it back first would put an
expired alarm in the undo's path, and the undo of the newer change would be refused
(`EarlierChangeExpired`). In that case both screens say to undo the newer change first.

## Does "an attack can't be dismissed once, forever" still hold?

Yes. These are the properties the implementation has to test:

1. A confirmation covers one CID. The next unrecognised operation alarms, notifies and takes over.
2. "Not now", closing the app or updating it never creates one.
3. A change that costs the device its first place can't be confirmed, whatever the screen sends.
4. A host or key change can't be confirmed while the directory would still accept an undo.
5. A missing, corrupt or wrongly signed record means the alarm shows.
6. The user can see and withdraw every confirmation.
7. Undoing a later attack leaves earlier confirmed changes in place.

What remains: a user can be tricked into confirming a hostile handle change, or a host or key change
after three days of warnings. In both cases the device key still ranks first, so control isn't lost.
Property 4 reads the phone's clock, as the override's window check does now.

## Alternatives rejected

- **Remember "Not now".** This is the forever-dismissal the current code avoids on purpose.
- **Snooze for a week.** It hides an attack during the only 72 hours that matter, then nags about a
  change the user already explained.
- **Trust the host's key for handle changes.** It would silence a compromised host, which is one of the
  attackers the alarm exists for.
- **Let every change be confirmed at once, with more friction.** Simpler, but friction is what a
  convincing scam gets people through. A time limit isn't.

## Decided

**Host and key changes wait out the 72 hours before they can be confirmed** (Jake, 2026-12-30). The
alternative was to allow it straight away with hold-to-confirm. That spares someone who moved hosts
elsewhere up to three days of alarms, but gives a scammer a way to clear the alarm while undo still
works.

## Slices, once agreed

| # | Slice | Rough size |
|---|---|---|
| 1 | Fix: classify new entries before any flow advances the cached log (built) | ~250 lines |
| 2 | Fix: undo works on a claimed identity, and stops at the right operation (built) | ~200 lines |
| 3 | Core: change classification, confirmation record, confirm and withdraw commands (built) | ~400 lines |
| 4 | Screens: per-change copy, confirm step, "Changes you confirmed", harness scenarios (built) | ~450 lines |
| 5 | Prevention: the handle hint and the expected-change record | ~150 lines |

1 and 2 are bugs worth fixing whatever happens to the rest, and 3 depends on both. In 4, the takeover
keys alarms by their set of CIDs (`alarmKey`), so confirming one of two would count as a new alarm and
re-take the app. The screen should mark the remaining set as shown. Slice 3 also updates the
[threat model](../security/threat-model.md).

Slices 1 to 3 change what Obsign flags and what it signs to undo a change. None of them touch stored
keys, recovery shares or backups.

## Evidence

The throwaway test claimed an identity from a host that signs its own operations, then changed the
handle with the host's key. It isn't in this change. Results:

- The change raised one alarm, with the signer identified.
- `build_recovery_override` returned `SigningFailed` with the message quoted in gap 1.
- Storing the newer log first, as the wallet's flows do, gave zero alarms for the same operation.

Undo rules (a higher-ranked key, within 72 hours of the operation being undone) are from the
[did:plc specification](https://web.plc.directory/spec/v0.1/did-plc). The rest is from reading
`plc_monitor.rs`, `recovery.rs`, `claim.rs`, `handle_change.rs`, `enclave_signer.rs` and the alarm screens.
