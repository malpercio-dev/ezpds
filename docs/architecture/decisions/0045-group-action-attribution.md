# ADR-0045: Group actions are attributed by an `act` claim and a members-readable audit log

- **Status:** Proposed
- **Date:** 2026-12-20
- **Deciders:** malpercio
- **Related:** [ADR-0044](0044-group-custody-and-portability.md) · [ADR-0024](0024-hosted-agent-credential-forwarding.md) · [group hosting design plan](../../design-plans/2026-12-20-group-hosting.md) · prior art: [Account delegation for atproto](https://nelind.leaflet.pub/3mljaycxcqc2h) (Tranquil)

## Context

A group account's records are signed by the group. When three stewards share a group, nobody
reading the repo can tell which one posted, deleted, or changed a role. The spec requires the
host to record "which user authorized each session," but says nothing about exposing it.

People who need the answer:

- **The app making the write**, to show "posted by Ann for the Garden Club" and to apply its
  own per-person limits.
- **Services receiving the group's service-auth JWTs**, for the same reasons.
- **The group's members**, to see who did what after the fact, including after the session ends.

Tranquil, the closest prior art, plans an `act` claim on its inter-service JWTs naming the
controller currently acting, and the same idea in OAuth token responses. Its write-up does not
fix the claim's format.

Writing the actor into each group-authored record would answer all three, but the
`org.atgrp.*` and app lexicons don't define such a field. Apps that validate records strictly
would reject them, and the field would be public forever.

## Decision

We will attribute group actions in two places and never in the records themselves.

- **`act` claim.** Every group access token Custos issues, and every service-auth JWT minted
  from a group session, carries `act: { "sub": "<member DID>" }` in the RFC 8693 shape. The
  OAuth token response for a group session includes the same `act` object as an extra member,
  which clients that don't know it ignore. The RFC 8693 object is chosen because it is a
  published standard and can express a chain (an agent acting for a member acting for the
  group). Nobody emits or reads an `act` claim on atproto yet, so there is no interop break
  today; before Phase 2 ships we propose this shape to Tranquil and the community-standards
  working group so it becomes the shared one. Readers we write accept both `act.sub` and a bare
  DID string.
- **Audit log.** Custos appends one entry per write, role change, membership change, and
  identity operation made for the group: time, member DID, client ID, session, method or
  collection and record key, and the resulting CID or PLC operation CID. It is host-private
  state, kept for the life of the group, and exported in the Custos group bundle
  (ADR-0044).
- **Who reads it.** Any current member of the group can read the whole log through a
  member-service-auth XRPC method, the same auth the spec uses for `mod.submitReport`. Former
  members cannot.
- **No record fields.** Group-authored records carry exactly what their lexicon defines.

## Consequences

- Apps and services that care who acted can find out at write time with no lexicon change.
  Apps that don't care see nothing new.
- Attribution survives the session but stays inside the group. The public sees the group, as
  the spec intends.
- The audit log is a promise to members, so it must be complete. The append happens in the
  same transaction as the write it describes, through the group write seam. A write path that
  skips the seam is a bug.
- Members can see each other's actions, including moderators'. That is a governance choice
  some groups may not want. A role-gated reader is easy to add later; the default is open to
  members because the log exists to keep stewards accountable to them.
- A group moved to a non-Custos host loses its log there. Its new host may keep its own.
- The log's XRPC method needs an NSID under a domain we control, which Custos doesn't have yet.

## Alternatives considered

- **An attribution field on group-authored records.** Rejected: off-lexicon, breaks strict
  validators, and makes every member's action public forever.
- **A separate public attribution record per write.** Rejected: doubles every write, leaks
  member activity to the network, and no app would read it.
- **`act` only, no log.** Rejected: the claim reaches the app at write time and is then gone.
  Members asking "who deleted this?" a week later need a durable record.
- **Log only, no `act`.** Rejected: apps would have to call the group host after every write to
  learn who made it.
- **A bare DID string for `act`.** Not rejected; it is the open alignment question with
  Tranquil. It is simpler, but cannot express a chain (an agent acting for a member acting for
  the group).
