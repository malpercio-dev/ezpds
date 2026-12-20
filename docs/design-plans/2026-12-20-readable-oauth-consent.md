# Readable OAuth consent: proposal

Status: design agreed 2026-12-20. The server consent page (grouping fix, name clamp, capability cards, danger acknowledgment, account-first sign-in) is in PR #851, and the wallet review screen showing the same cards is in PR #860. Covers the Custos consent page (`crates/custos-oauth/src/oauth_templates.rs`) and the Obsign wallet review (`OAuthConsentApprovalScreen.svelte`).

## What's wrong today

A realistic Bluesky-client request (full Bluesky app access, chat, files, email, handle, and four app-specific collections) renders at **3.8 phone screens** (measured with a Playwright render of the page at 390×844). The causes:

1. **Permission sets are flattened.** `include:` is expanded to granular tokens before display, and the set's `title`/`detail` are never parsed (`permission_sets.rs` keeps only the permissions). The one sentence the app author wrote for the user is thrown away.
2. **Raw tokens are the label.** Every non-described row is a mono `<span>` of the token. A permission-set entry with many collections/methods becomes one token of 500 to 1,500 characters, word-broken into a wall.
3. **Bug: multi-collection tokens land under "Other".** `resource_group_label` splits on `:` only, so the canonical `repo?collection=…&collection=…` and `rpc?aud=…&lxm=…` forms (what any multi-entry expansion produces) are grouped as "Other", not "Repository writes" / "Cross-service requests".
4. **Self-asserted client name is unbounded.** `client_name` renders in full with no clamp or wrap rule; the verified part (the `client_id` host) is a small mono line under it.
5. **Danger is not ordered.** `identity:handle` sits mid-list with the same weight as "upload files".
6. **Two describers.** The page uses Rust `resource_group_label`; the wallet uses TS `describeScope`. They already disagree.

## How others do it

- **Reference PDS (`@atproto/oauth-provider-ui`)**: one card per capability (icon, title, one-line description), details behind a "?" dialog. Permission sets render as their own card with `title`/`detail` (localized). All `app.bsky.*` grants fold into one "Bluesky" card, chat into "Chat". Repo grants show as a collection × create/update/delete table. Identity is "danger" unless the client is trusted first-party, and danger requires an explicit acknowledgment. Untrusted clients are named by host, not `client_name`. No per-scope toggles (only email).
- **pds.js**: one table row per collection with C/U/D columns; `atproto`-only shows a single sentence; `transition:generic` shows a warning instead of a table.
- **Google granular consent**: grouped checkboxes per product, with "Select all".

## Proposal

1. **Lead with "This app wants to:" and a short list of capability cards.** Each card has an icon, a plain title, and one sentence. Most requests should fit on one screen.
2. **Keep permission sets as one card.** Parse `title`, `detail` and `title:lang`/`detail:lang` from the permission-set record and carry the include → expanded-tokens mapping to the renderer. Enforcement doesn't change: the expanded tokens are still what's granted.
3. **Fold everything else by resource.** Bluesky app (`app.bsky.*` + bsky appview rpc) becomes one card, Bluesky chat another, other repo collections are grouped by NSID authority ("plyr.fm data"), blobs by MIME type, and email and account items get their own cards.
4. **Put tokens one tap away.** Native `<details>` (no JS needed) under each card shows a collection × action table plus the raw tokens with `overflow-wrap:anywhere`. Tokens stay visible, but they no longer lead.
5. **Danger first, in words.** Identity, account, full access (`transition:generic`) and broad spaces sort to the top with a warning line and icon, never colour alone. Optionally require a "I understand" checkbox, as the reference does.
6. **Bound the long strings.** Clamp `client_name` to 2 lines (and ~64 chars). Show "from **plyr.fm**" (the verified client_id host) as the anchor. Loopback clients become "An app on this device". Middle-ellipsis DIDs (`did:plc:abcd…wxyz`) in summaries, with the full value in details.
7. **Toggle per card, not per token.** Unchecking a card drops all its tokens. Per-token toggles live only inside the expanded details, if at all.
8. **One describer.** The server builds a `ConsentSummary` (cards + tokens per card) used by the HTML page and returned in the wallet's consent preview, so the page and Obsign always say the same thing. The wallet keeps its own token fallback for older servers.

## Decisions (2026-12-20)

- **Toggles are per card.** Unchecking a card drops all of its tokens. Per-token toggles come back only if we find they're needed.
- **Danger needs an acknowledgment.** Identity, account, full-access and broad-space grants need an explicit "I understand" before Approve, as in the reference.
- **No trusted-client list.** Nobody maintains a list that grows with the atmosphere. Instead, `client_name` is clamped and always shown with the verified host ("from plyr.fm"). An optional operator config entry can come later if anyone asks for it.
- **Permissions go above the wallet QR block.**
- **Ask for the account first.** If the request carries a `login_hint`, or once the user answers "Which account?", the page shows only the path that account can use: wallet approval for a passwordless account, the password field for a password account. An unknown handle gets the same next step as a known one, so the page doesn't reveal which accounts exist. Agreed: use `login_hint` whenever the client sends one.

## Suggested PR slicing

1. Fix the "Other" grouping bug plus the long-string CSS and clamps. Small and safe.
2. Parse permission-set title/detail, add `ConsentSummary`, and render the cards on the server page.
3. Have the wallet render `ConsentSummary`, with per-card toggles.
