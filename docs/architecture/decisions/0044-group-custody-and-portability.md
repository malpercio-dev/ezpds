# ADR-0044: Group accounts are steward-custodied and portable without the host

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** malpercio
- **Related:** builds on [ADR-0001](0001-client-held-rotation-key-custody.md) · [ADR-0027](0027-rotation-key-ordering.md) · [ADR-0037](0037-hd-derived-child-custody.md) · [ADR-0043](0043-dedicated-per-account-kem-key.md) · [group hosting design plan](../../design-plans/2026-12-20-group-hosting.md)

## Context

Custos is going to host group accounts under the Atmosphere Groups spec: atproto accounts with no
person behind them, acted for by members through roles. A group must be able to live on its
steward's own Custos or on a shared community Custos, and move between them and to any other
spec-conforming group host.

The spec says nothing about rotation keys. It says only that recovery without an admin depends on
"whatever recovery the host offers." Bluesky's group-host holds one PLC rotation key per group
and lets stewards add up to four recovery keys above it.

Custos already takes a firm position for people (ADR-0001): the person holds a rotation key the
host cannot override, so they can leave a host that won't cooperate. For agent children
(ADR-0037) that key is HD-derived from the owner's delegation seed, so restoring the owner's
recovery shares restores every child. A group with only a host key would be the one account kind
on Custos whose owners cannot leave without the host's help. That is the failure that matters
most on a community host, where the operator and the stewards are different people.

PLC caps `rotationKeys` at five entries, and an earlier key can override a later key's operation
within 72 hours.

## Decision

We will make every group account steward-custodied, using the same structure as people and agent
children.

- **Key order.** A group's `rotationKeys` are `[steward keys…, Custos key]`: up to four steward
  keys, founding steward first, then the host key last. Any steward key can override the host
  within the 72-hour window. Among stewards, earlier keys outrank later ones, so the founding
  steward can undo a later steward's rogue operation.
- **Founding steward key.** In Obsign the founding steward's key is derived from their
  delegation seed: `group_seed(i) = HKDF-SHA256(delegation_seed, salt "ezpds/group-seed/v1",
  info || i as big-endian u32)`, fed to the frozen `derive_recovery_keypair`. The salt differs
  from ADR-0037's child salt so group and child indices never collide. The derivation gets the
  same golden-vector pinning and the same "changing this orphans identities" warning. Restoring
  the steward's recovery shares restores their key to every group they founded.
- **Genesis.** When the founding steward's wallet is present, it signs the genesis operation,
  as for agent children. The host never holds a key that outranks a steward's.
- **Obsign is required to be a steward.** Every steward key on a Custos-hosted group is
  derived in Obsign. There is no host-key-only group and no pasted `did:key`.
- **More stewards.** Each additional steward contributes a key derived in their own Obsign. Adding or
  removing one is a PLC operation signed by an existing steward key, gated by the identity
  permission in the group's roles.
- **Moving out.** A group leaves with a steward-signed PLC operation, the repo CAR, and the
  `atproto-space-repo`/`atproto-space-meta` archives. Nothing in this path requires the old
  host. Custos also exports its host-private state (join requests, moderation history, the
  ADR-0045 audit log) as a Custos group bundle, which a Custos target imports and any other
  target may ignore. Sessions never move.
- **Moving in.** Custos accepts a group from any conforming host, and converts an existing
  `did:plc` account into a group in place.

## Consequences

- A steward can leave a community Custos whose operator has vanished or turned hostile, with
  the same guarantee a person has today.
- Group custody reuses the delegation seed. It adds no new standing secret to the wallet, only
  a new derivation and index counter. As in ADR-0037, the server's list of groups is
  authoritative and the counter is rebuilt from it.
- ADR-0037's deferred seed-rotation sweep now covers groups too. A true recovery-seed rotation
  leaves existing group keys on the old root until that sweep exists.
- **Every steward of a Custos-hosted group needs Obsign.** Creating a group, and being added
  as a steward, require a key derived in the steward's wallet. A person on bsky.social or
  another PDS can still be a member of a Custos group, with any non-identity role, but cannot
  hold a steward key until they have Obsign. This keeps every steward key recoverable through
  the same share ceremony and avoids keys the host can't vouch for. A pasted `did:key` may be
  revisited once the spec leaves beta.
- Four steward keys is a hard ceiling from PLC's five-key limit, not a policy choice.
- Private host state moves only between Custos instances. A group that moves to another host
  loses its join requests and moderation history there, which the spec already accepts.

## Alternatives considered

- **Host-only custody, as a simple group host would do.** Rejected: the group could not leave
  without the host, which defeats the community-host case and contradicts ADR-0001.
- **Steward keys below the host key.** Rejected: the host could override any steward operation,
  so a steward key would be a backup the host can veto.
- **Reuse ADR-0037's child salt and index space.** Rejected: one counter for two account kinds
  couples their recovery, and a child purge could rewind into a live group's index.
- **Put the steward's device (Secure Enclave) key in `rotationKeys`.** Rejected for the reason
  ADR-0037 gives: it publishes the steward-to-group link in the public PLC audit log and adds
  nothing the derived key doesn't already give.
- **Accept a pasted `did:key` from stewards without Obsign.** Deferred: it lets bsky.social
  users steward a group, but the host cannot know whether that key is recoverable, and a lost
  key leaves the group on the host key alone without anyone noticing.
- **Wait for the spec to define recovery.** Rejected: the spec says recovery is out of scope,
  and custody decides the database schema and the genesis ceremony, both of which ship in
  Phase 2.
