# Group hosting in Custos: design plan

Status: draft for review, 2026-12-20. Phase 1 (design and ADRs) of the plan below. Research and
prior-art survey: [Group hosting for Custos: research and recommendation](https://claude.ai/artifact/BQUgSRhmckB3GLfn1Tkabx).
Decisions recorded in [ADR-0044](../architecture/decisions/0044-group-custody-and-portability.md)
(custody and portability) and [ADR-0045](../architecture/decisions/0045-group-action-attribution.md)
(who acted for the group).

## Goal

A Custos instance can host **group accounts**: atproto accounts with no person behind them, whose
members keep their own accounts on their own PDS and act for the group through roles. Custos
conforms to the [Atmosphere Groups spec](https://atmospheregroups.org/spec/) (`org.atgrp.*`,
beta since 1 Dec 2026). Bluesky's [group-host](https://github.com/bluesky-social/group-host) is
one interop peer, not the reference: where it and the spec differ, the spec wins.

Two deployments, one code path:

- **Steward's own Custos.** A family, club or church group lives on hardware someone in it owns,
  next to that person's own account. This is the "grandma's Mac" case.
- **Shared community Custos.** One operator hosts groups for stewards whose accounts live
  elsewhere: other Custos instances, bsky.social, any atproto PDS.

A group moves between the two, and to and from any other spec-conforming group host, without the
old host's cooperation.

## Non-goals

- Embedding or forking Bluesky's group-host. A second PDS stack in one binary doubles the
  conformance surface.
- Attribution fields on group-authored records. They aren't in the lexicons and break other
  apps' validation ([ADR-0045](../architecture/decisions/0045-group-action-attribution.md)).
- N-of-M approval, notice periods and other governance beyond roles. The spec leaves these to
  hosts; we add them only when a real group asks.
- Phase 0 (Custos users as members of groups hosted elsewhere). It ships first and separately.

## Where it lives

A new `custos-groups` feature crate, shaped like `custos-spaces`: it depends on `custos-core`,
`custos-db` and `custos-spaces`, never on `pds` or `custos-oauth`. The OAuth hooks it needs
(steward resolution and scope capping at consent, the role recheck at write) are traits that
`custos-oauth` and the write seam call through `CoreState`, the same inversion the feature-crates
plan used for spaces.

- `[groups] enabled` gates the router and a `groups` capability entry in `describeServer`.
  `enabled` requires `[spaces] enabled`, since every group record lives in a space.
- One migration adds the account kind and the host-private tables (below). Group records
  themselves are space records written through `space_record_write`, the only write path.

## Account model

- A `group` account kind beside human and agent-child accounts: no email, password or device key.
  Handles come from `available_user_domains`.
- Every group has the spec's three spaces from creation: `meta/self`, `members/self`, and the
  group's own app spaces as stewards create them. Policies (`org.atgrp.policy`) map roles to
  read and write per space.
- Custody: `rotationKeys = [steward keys…, Custos key]`, at most four steward keys. The founding
  steward's key is HD-derived in Obsign under a new salt. Every steward needs Obsign; people on
  other PDSes can be members but not stewards. Full rules in
  [ADR-0044](../architecture/decisions/0044-group-custody-and-portability.md).
- The repo signing key and the `#atproto_kem` key (ADR-0043) are host-held, as for any account
  this host serves.

## Roles

Flat RBAC per the spec: a member's grant is the union of their roles' grants, with no deny rules.
Each role's `canAssign` lists the roles its holder may hand out (`*` for all). `member` is the
default role; the founding steward holds a built-in `owner` role with `canAssign: ["*"]` and the
identity permissions (recovery keys, moving hosts).

The role check is a pure function (Functional Core): `effective_grant(roles, membership) ->
ScopeSet`. It runs at two points: when consent caps the requested scopes, and on every write
made with a group token, against the member's *current* roles. Removing a role takes effect on
the next write, not at token expiry.

## Signing in as the group

The spec's flow, mapped onto `custos-oauth`:

1. An app starts PAR for the group's DID at Custos.
2. Custos asks "who are you?" If the answer is an account on this Custos, it already knows them:
   skip to step 4.
3. Otherwise Custos runs an authentication-only OAuth flow, as a client, against the person's
   own PDS and learns their DID. (Phase 3.)
4. Custos loads that person's roles, caps the requested scopes at what the roles grant, and shows
   consent naming both the group and the person.
5. Custos issues a DPoP-bound group token that carries the person's DID as its `act` claim and
   records the session in the host-private session table.

`prompt=create` runs the same flow and ends in a new group with the signed-in person as owner.
Creation is gated like human signup (ADR-0026): a local account, a claim code, or an allowlisted
partner app, with rate limits from `custos-core`.

Step 2 is why Phase 2 ships without an OAuth client: on the steward's own Custos every steward
is local. Step 3 arrives with community hosting.

## Who acted

Every group token and every service-auth JWT minted from it carries `act: { sub: <member DID> }`.
Custos appends each write and each role or membership change to a per-group audit log that
current members can read. Group-authored records carry nothing extra. Full rules in
[ADR-0045](../architecture/decisions/0045-group-action-attribution.md).

## Moving a group

Out:

1. Export the group's repo (CAR) and its spaces (`atproto-space-repo` and `atproto-space-meta`
   archives, which `custos-spaces` already writes).
2. Export the host-private state (sessions excepted) as a Custos group bundle: join requests,
   moderation queue and history, audit log.
3. A steward recovery key signs the PLC operation that points the DID at the new host. The old
   host's cooperation is not required.

In: the same, reversed. A Custos target imports the bundle; any other target ignores it, which
the spec permits. An existing `did:plc` account (a person's account, or a group from a host that
didn't export a bundle) can also be converted into a group in place.

Sessions never move: members sign in again at the new host, as the spec requires.

## Host-private state

Held in `custos-db`, never in a space:

| Table | Contents | Moves with the group |
|---|---|---|
| `group_sessions` | which member authorized which group token, client, scopes | No |
| `group_audit_log` | ADR-0045 entries | Custos-to-Custos |
| `group_join_requests` | pending `requestJoin` calls | Custos-to-Custos |
| `group_mod_subjects` / `group_mod_events` | moderation queue and history (Phase 4) | Custos-to-Custos |

## Obsign and the Brass Console

- **Obsign.** A "Groups you look after" section beside the owner's own identity, using the
  recovery and agent-child safety framing. Creating a group, adding a steward key, and moving a
  group are wallet ceremonies with one biometric tap each. User-facing language: "a group your
  family owns", never "group host".
- **Brass Console.** A host-wide groups list with counts, the operator's takedown (ADR-0035)
  extended to group accounts, and, in Phase 4, a host view of moderation queues.

## Phases

| Phase | Scope | Gate to start |
|---|---|---|
| 0. Member interop | Custos users join and post in groups hosted elsewhere. Tracked separately | None |
| 1. Design + ADRs | This plan, ADR-0044, ADR-0045, the Linear issues below | Done with this plan |
| 2. Groups on the steward's own Custos | `custos-groups` crate, account kind, creation, same-host sign-in, roles, `act` + audit log, migration in and out, Obsign groups screen | `role`/`membership`/`invite` lexicons stable in the spec |
| 3. Community Custos + multi-steward | OAuth client for remote stewards, extra steward keys, join requests | Spec out of beta |
| 4. Moderation | `org.atgrp.mod.*`, per-group queue, labels, Brass Console host view | One real group on Phase 2 |

## Linear issues

Created 2026-12-20 in Linear (team MM, project `ezpds`, label **Wave 12: Groups**; "Wave 11"
was already taken by v2 In Place). Phase 0 issues are tracked separately.

**Phase 2: groups on the steward's own Custos**

1. MM-787: Scaffold `custos-groups` feature crate, `[groups]` config and `groups` capability entry
2. MM-788: Group account kind and host-private tables migration
3. MM-789: Vendor `org.atgrp.*` lexicons and record validation for `meta`/`members` records
4. MM-790: Role engine: `effective_grant` pure function, `canAssign` checks, golden tests from the spec's examples
5. MM-791: Group creation (`prompt=create`) with ADR-0026 gating and rate limits
6. MM-792: Group sign-in for same-host stewards: consent capping, group token, `act` claim
7. MM-793: Write-time role recheck on every group-token write
8. MM-794: `act` claim on service-auth JWTs minted for a group
9. MM-795: Group audit log: write path and a members-only read method
10. MM-796: Invites, `membership`/`confirmation` handling and `leaveGroup`
11. MM-797: Obsign: group seed derivation (ADR-0044) with golden vectors
12. MM-798: Obsign: "Groups you look after" screen and create-group ceremony
13. MM-799: Group export: CAR + space archives + Custos group bundle
14. MM-800: Group import, and converting an existing `did:plc` account into a group
15. MM-801: Steward-signed PLC move to a new host, from Obsign
16. MM-802: Brass Console: groups list and group takedown
17. MM-803: Interop: run the group sign-in flow against Bluesky's group-host in the conformance suite
18. MM-804: Bruno requests and operator docs for the groups surface

**Phase 3: community Custos and multi-steward**

19. MM-805: Authentication-only OAuth client for remote stewards
20. MM-806: Additional steward recovery keys (up to four) and their PLC ceremony
21. MM-807: Join requests: `requestJoin`, `listJoinRequests`, `denyJoinRequest`, `cancelJoinRequest`

**Phase 4: moderation**

22. MM-808: `org.atgrp.mod.*` methods and per-group queue tables
23. MM-809: Obsign per-group moderation queue
24. MM-810: Brass Console host-wide moderation view

## Open questions

- **`act` claim alignment.** Decided: RFC 8693's `{ "sub": did }` object. Still to do: propose
  it to Tranquil and the community-standards working group before Phase 2 freezes it.
- **Audit log method name.** Needs an NSID under a domain we control; no Custos-specific XRPC
  namespace exists yet.
- **Liability for a community host.** Group creation and group membership are separate gates;
  ADR-0026 covers only the first. Phase 3 needs an operator policy for groups admitting members
  the operator never vetted.
