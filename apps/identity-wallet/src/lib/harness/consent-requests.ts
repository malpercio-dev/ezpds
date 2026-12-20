import type { ConsentCard } from "$lib/ipc";

// Consent requests the fake previews, each with the cards custos-core's
// `build_consent_summary` produces for its scope (generated from the Rust builder, so the
// harness shows what a real server sends). Regenerate if the builder's wording changes.

export type HarnessConsentRequest = {
  requestedScope: string[];
  cards: ConsentCard[];
};

/** `atproto transition:generic`: one danger card. */
export const GENERIC_CONSENT: HarnessConsentRequest = {
  requestedScope: ["atproto", "transition:generic"],
  cards: [
    {
      icon: "fullAccess",
      title: "Full access to your account",
      description:
        "Create, edit, and delete anything in your public data, upload files, and use other services as you",
      level: "danger",
      warning: "Gives this app almost everything your account can do",
      details: [],
      grantValues: ["transition:generic"],
      tokens: ["transition:generic"],
    },
  ],
};

/** A granular request with an Atproto Spaces grant. */
export const SPACE_CONSENT: HarnessConsentRequest = {
  requestedScope: [
    "atproto",
    "repo:*?action=create&action=update",
    "space:org.example.bucket?authority=self&collection=org.example.note",
  ],
  cards: [
    {
      icon: "appData",
      title: "Your public data",
      description:
        "Create and edit anything in your public data, from every app",
      level: "caution",
      warning: "Not limited to one app's data",
      details: ["*: create and edit"],
      grantValues: ["repo:*?action=create&action=update"],
      tokens: ["repo:*?action=create&action=update"],
    },
    {
      icon: "space",
      title: "org.example.bucket",
      description: "In your own spaces · Can write org.example.note",
      level: "default",
      warning: null,
      details: [],
      grantValues: [
        "space:org.example.bucket?authority=self&collection=org.example.note",
      ],
      tokens: [
        "space:org.example.bucket?authority=self&collection=org.example.note",
      ],
    },
  ],
};

/** A heavy request: a permission set, Bluesky, chat, uploads, email, and a handle change. */
export const HEAVY_CONSENT: HarnessConsentRequest = {
  requestedScope: [
    "atproto",
    "repo:fyi.unravel.frontpage.post",
    "repo:fyi.unravel.frontpage.comment",
    "repo:fyi.unravel.frontpage.vote",
    "repo?collection=app.bsky.feed.post&collection=app.bsky.feed.like&collection=app.bsky.feed.repost&collection=app.bsky.graph.follow",
    "repo:app.bsky.actor.profile?action=update",
    "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
    "rpc:chat.bsky.convo.sendMessage?aud=did:web:api.bsky.chat%23bsky_chat",
    "blob:image/*",
    "identity:handle",
    "account:email?action=read",
  ],
  cards: [
    {
      icon: "identity",
      title: "Change your handle",
      description:
        "Change the name people find you by. Usually only account apps need this.",
      level: "danger",
      warning: "Could permanently break or take over your account",
      details: [],
      grantValues: ["identity:handle"],
      tokens: ["identity:handle"],
    },
    {
      icon: "permissionSet",
      title: "Frontpage",
      description: "Post links, comment, and vote on Frontpage.",
      level: "default",
      warning: null,
      details: [
        "unravel.fyi data: Create, edit, and delete post, comment, and vote records",
      ],
      grantValues: [
        "repo:fyi.unravel.frontpage.post",
        "repo:fyi.unravel.frontpage.comment",
        "repo:fyi.unravel.frontpage.vote",
      ],
      tokens: [
        "repo:fyi.unravel.frontpage.post",
        "repo:fyi.unravel.frontpage.comment",
        "repo:fyi.unravel.frontpage.vote",
      ],
    },
    {
      icon: "bluesky",
      title: "Bluesky",
      description:
        "Create, edit, and delete your posts, likes, reposts, follows, and 1 more. Load your feeds from Bluesky",
      level: "default",
      warning: null,
      details: [
        "app.bsky.feed.post: create, edit, and delete",
        "app.bsky.feed.like: create, edit, and delete",
        "app.bsky.feed.repost: create, edit, and delete",
        "app.bsky.graph.follow: create, edit, and delete",
        "app.bsky.actor.profile: edit",
        "app.bsky.feed.getTimeline on api.bsky.app",
      ],
      grantValues: [
        "repo?collection=app.bsky.feed.post&collection=app.bsky.feed.like&collection=app.bsky.feed.repost&collection=app.bsky.graph.follow",
        "repo:app.bsky.actor.profile?action=update",
        "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
      ],
      tokens: [
        "repo?collection=app.bsky.feed.post&collection=app.bsky.feed.like&collection=app.bsky.feed.repost&collection=app.bsky.graph.follow",
        "repo:app.bsky.actor.profile?action=update",
        "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
      ],
    },
    {
      icon: "chat",
      title: "Bluesky chat",
      description: "Read and send your direct messages",
      level: "default",
      warning: null,
      details: ["chat.bsky.convo.sendMessage on api.bsky.chat"],
      grantValues: [
        "rpc:chat.bsky.convo.sendMessage?aud=did:web:api.bsky.chat%23bsky_chat",
      ],
      tokens: [
        "rpc:chat.bsky.convo.sendMessage?aud=did:web:api.bsky.chat%23bsky_chat",
      ],
    },
    {
      icon: "upload",
      title: "Upload files",
      description: "Images",
      level: "default",
      warning: null,
      details: ["image/*"],
      grantValues: ["blob:image/*"],
      tokens: ["blob:image/*"],
    },
    {
      icon: "email",
      title: "See your email address",
      description: "",
      level: "default",
      warning: null,
      details: [],
      grantValues: ["account:email?action=read"],
      tokens: ["account:email?action=read"],
    },
  ],
};
