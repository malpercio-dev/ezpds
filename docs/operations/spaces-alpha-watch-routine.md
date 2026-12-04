# Spaces alpha watch routine

**Last verified:** 2026-12-04

A cloud-hosted Claude Code Routine (fresh remote session per run, surviving any
one machine — unlike the machine-local routines in
[`scheduled-agents.md`](scheduled-agents.md)) that tracks **Atproto Spaces**
upstream. The alpha shipped updates on **Thursdays**
([announcement](https://atproto.com/blog/atproto-spaces-alpha)), and the routine keeps that
cadence now that Spaces is in beta: it
runs **Fridays at 10:00 America/New_York** and re-diffs the spec and the reference so the gap analysis and the
Wave 10: Spaces implementation issues never silently drift from upstream.

- **Schedule:** `CRON_TZ=America/New_York 0 10 * * 5` (Fridays 10:00 New York time: 15:00 UTC in winter, 14:00 UTC in summer)
- **Mode:** fresh session per fire, in the ezpds remote environment; push
  notification on completion.
- **Conformance pin:** the atproto release tag `@atproto/pds@0.6.0`, commit
  `fd0f815af7cbbd4db21301449e1036ae70e2c2ce` on `main` (the first release with
  Spaces, published with `@atproto/space@0.1.0`).
- **Freeze policy (unchanged):** the pin moves only through an issue. The
  routine reports each upstream delta, and nothing upstream is adopted silently.
- **Watches:** the `0016-permissioned-data` proposal in
  `bluesky-social/proposals` (the canonical spec), and `bluesky-social/atproto`
  `main`: new `@atproto/pds` and `@atproto/space` release tags, and the diff
  from the pin in `lexicons/`, `packages/space`, and the reference PDS's Spaces
  handlers. The `permissioned-data` branch stopped at `355b733` when Spaces
  merged to `main`, and the routine no longer reads it.
- **Output:** nothing when the week is quiet; otherwise a PR updating
  [`docs/design-plans/2026-07-17-permissioned-data-gap-analysis.md`](../design-plans/2026-07-17-permissioned-data-gap-analysis.md)
  (dated entries in its §0 spec-delta log + corrections to affected sections)
  with implementation impact on the Wave 10 issues named in the PR body.
- **Retirement:** delete the Routine when Spaces reaches its official launch
  and the gap analysis is superseded by implementation docs (or fold the watch
  into a release-note check at that point).

**Prompt (recreate verbatim if the Routine is lost):**

> You are the weekly Atproto Spaces watcher for the ezpds repository (Custos
> PDS). Spaces is in beta and ships from atproto `main`; you run on Friday to
> catch this week's changes.
>
> Context: docs/operations/spaces-alpha-watch-routine.md in the repo documents
> this routine. docs/design-plans/2026-07-17-permissioned-data-gap-analysis.md
> is the living gap analysis pinned to the Spaces spec. Its §0 is a dated
> spec-delta log naming the proposals-repo commit and the atproto release tags
> it was last synced against. Implementation is tracked in Linear (team MM,
> project ezpds, label "Wave 10: Spaces") as the open issues titled
> "Spaces: …"; the slice plan is the resolution comment on MM-675. The closed
> issues MM-506…MM-518 are history: never map a delta to them. The conformance
> target is frozen at the `bluesky-social/atproto` release tag
> `@atproto/pds@0.6.0`, commit fd0f815af7cbbd4db21301449e1036ae70e2c2ce on
> `main`. The freeze policy: the pin moves only through an issue. Anything
> upstream past that commit is a NEW issue for the maintainer to triage, never
> a silent pin bump. The `permissioned-data` branch is dead: do not read it.
>
> Steps:
> 1. In the ezpds checkout, `git fetch origin main` and read the gap-analysis
>    doc from origin/main. Note the newest proposals-repo commit and the newest
>    `@atproto/pds` and `@atproto/space` release tags its §0 references.
> 2. `git clone --filter=blob:none
>    https://github.com/bluesky-social/proposals` into scratch space and diff
>    `0016-permissioned-data/` from that last-synced commit to HEAD.
> 3. `git ls-remote --tags https://github.com/bluesky-social/atproto
>    '@atproto/pds@*' '@atproto/space@*'` and list the release tags newer than
>    the ones the doc references.
> 4. If the proposal changed or a new release tag exists, clone
>    `bluesky-social/atproto` (`--filter=blob:none`) and diff the pin
>    fd0f815af7cbbd4db21301449e1036ae70e2c2ce against the newest
>    `@atproto/pds` release tag (against `main` if the proposal changed and no
>    release followed) in `lexicons/com/atproto/{space,memberspace,
>    managedspace,personalspace}/`, `packages/space/`,
>    `packages/pds/src/api/com/atproto/space/`, and the KEM-key paths of
>    `packages/pds/src/api/com/atproto/{identity,server}/`. Check whether the
>    lexicon file set, golden test vectors, endpoint surface, or reference-PDS
>    behavior moved relative to what the doc claims and relative to the pin.
> 5. If there are NO material changes: finish with a one-line "no spec changes
>    this week" report. Do not commit, push, or open a PR.
> 6. If there ARE material changes: update the doc — append dated entries to
>    §0 and correct every affected section (repo format, auth, endpoints,
>    scopes, phasing, risks). Name the proposals commit and the release tags
>    you compared. Branch `claude/spaces-alpha-watch-YYYYMMDD` from
>    origin/main, run `scripts/docs-check.sh`, commit, push, and open a PR
>    titled "Spaces alpha watch: spec deltas for YYYY-MM-DD". In the PR body,
>    summarize each delta and, for each, either name the open "Spaces: …"
>    issue it affects or, if it lands past the pin or fits no open issue,
>    propose a new issue (title plus one-paragraph scope) for the maintainer
>    to file. Do not change the pin, the vendored lexicons, or
>    `tools/interop/bin/reference-pds`. Never write MM-659 (the closed
>    conformance map) in a PR title or body: merging would cascade Done to its
>    children. Docs-only changes need no changelog fragment.
> 7. If the Linear connector is available in your session, also comment the
>    relevant deltas on the affected open "Spaces: …" issues, writing upstream
>    pull requests as "pull request 5864" (no `#`, which Linear links to
>    unrelated ezpds PRs). Do not create issues yourself. If the connector is
>    not available, the PR body is the record.
>
> Follow the repo conventions in CLAUDE.md / AGENTS.md throughout.
