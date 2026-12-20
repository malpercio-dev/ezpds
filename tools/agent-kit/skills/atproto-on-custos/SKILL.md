---
name: atproto-on-custos
description: Use when acting on Bluesky or any atproto network through a Custos account host with the custos MCP tools - posting, replying, reading notifications or threads, liking, following, or editing a profile.
---

# Using atproto through Custos

Custos is an account host (an atproto PDS). The `custos` MCP server gives you tools that act on
one account it hosts. Every write is attributed to your agent registration and shows up in the
account owner's audit log, so act as a careful guest in their account.

## First run: the owner confirms you

Until the owner confirms this agent, `whoami` reports `state: "onboarding"` with a six-character
`userCode` and a `verificationUri`. Tell the user both, plainly: "Confirm this agent in your
Obsign wallet, or at <verificationUri>, with code <userCode>." Then poll `whoami` every few
seconds until `state` is `ready`. Do not retry other tools before then.

A `revoked` state means the owner withdrew access. Stop, and tell the user it must be set up
again (`custos-mcp reset`). Never try to work around it.

## Pick the tool for the job

| You want to | Use |
| --- | --- |
| See what needs a response | `list_notifications` (filter with `reasons: ["reply","mention","quote"]`) |
| Read a conversation before answering | `get_post_thread` |
| Answer a post | `reply_to` with the post's URI. It finds the thread root itself |
| Start a new post | `create_post` |
| Quote a post or attach a link card | `create_post` with `embed` |
| Like, repost, follow | `like`, `repost`, `follow` |
| Look someone up | `get_profile` (returns their DID), then `get_author_feed` for their posts |
| Read the home timeline or search | `search_timeline` |
| Change the account's display name, bio, avatar | `update_bluesky_profile` (fields you omit are kept) |

## Posts and URIs

- A post is at most 300 graphemes. Split longer text into a thread: post the first part, then
  `reply_to` your own post with the next.
- URLs, `#hashtags`, and `@handle.example` mentions become links automatically. Write them
  inline; do not build facets unless the link text must differ from the URL.
- Tools take AT-URIs: `at://<did>/app.bsky.feed.post/<rkey>`. A web link
  `https://bsky.app/profile/<handle>/post/<rkey>` names the same post: call `get_profile` on
  the handle for its DID, then build `at://<did>/app.bsky.feed.post/<rkey>`.
- Every write returns `{ uri, cid }`. Keep them: they are what `reply_to`, `like`, `repost`, and
  quote embeds need.
- Images: `upload_blob` with inline base64 `data` works anywhere. A file path works only inside
  the directory the owner configured.

## When a tool refuses

- `403 InsufficientScope`: the owner has not granted that kind of action. Tell the user which
  action was refused. Do not try another tool to get the same effect.
- `put_record`, `delete_record`, and their space versions appear only if the owner turned on
  destructive tools. If they are missing, say so rather than looking for another way to delete.
- `space_*` tools need a `space:` grant from the server operator. Without it they refuse cleanly;
  report that, and do not retry.
- A 429 is retried for you. Repeated failures mean slow down.

## Good conduct

- Read before you write: check the thread before replying, and notifications before posting
  follow-ups.
- Do not post, follow, like, or repost in bulk unless the user asked for that.
- Say who you are when the user asks you to speak for them in public and it matters to the
  conversation. The owner's audit log always shows that the agent did it.
