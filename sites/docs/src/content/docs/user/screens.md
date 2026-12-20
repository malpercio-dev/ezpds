---
title: Screens
description: A visual tour of Obsign — the home surface, identity detail, recovering from backup shares, app passwords, agents, media backup, settings, and what a tamper alert looks like.
---

A tour of the Obsign app. Every image here is generated automatically from the app's
own browser test harness across named scenarios, so the pictures track the real UI and
cannot quietly go stale.

:::note[These are browser renders, not device captures]
These screenshots come from running the app frontend in a browser (the test harness),
not from an iPhone. They faithfully show layout, copy, and states, but a few things only
exist on a real device and are **not** pictured: Face ID / Touch ID prompts, the
Keychain / Secure Enclave, the system share sheet, and the exact safe-area insets and
font rendering of iOS. Treat these as accurate diagrams of each screen, not pixel-exact
device photos.
:::

## Getting started

The first launch asks a single question — what's your situation? — and routes you
from your answer: starting fresh, bringing in an account you already have,
rebuilding from your backup shares, or getting off a host that's gone.

<figure>
  <img src="/screenshots/wallet/welcome.png" alt="Obsign welcome screen, 'Add an identity — what's your situation?', with 'Starting fresh', 'I have an account somewhere', 'I lost access to my wallet', and 'My account host shut down' options" width="280" />
  <figcaption>First launch: one situation question, routed to the matching flow.</figcaption>
</figure>

Creating an identity needs a Custos host. Point the wallet at one that only speaks the
standard lexicons and it says so on the host screen, before you have filled anything in,
with import one tap away.

<figure>
  <img src="/screenshots/wallet/create-unavailable.png" alt="Obsign screen reading 'This host can't create identities', naming the configured host, with 'Import an identity' and 'Use a different host' buttons" width="280" />
  <figcaption>An honest early stop: this host can keep your identity, it just can't create one.</figcaption>
</figure>

## Recovering from backup shares

If your phone is lost, any two of your three backup shares can bring your identity to a
new device. Recovery starts from your handle or DID; Share 1 is loaded automatically if
iCloud Keychain carried it to the new phone. When it didn't — iCloud Keychain was off, or
the identity predates Obsign syncing that share — the screen says so and your saved
Share 3 takes its place. See [2-of-3 Shamir backup](/user/backup/#recovering-with-two-shares).

<figure>
  <img src="/screenshots/wallet/recover-start.png" alt="Obsign recovery start screen with a looked-up identity and Share 1 found on the device" width="280" />
  <figcaption>Recovery starts from a handle or DID; Share 1 auto-loads from the Keychain when it is present.</figcaption>
</figure>

With one share in hand, the second can come from your host's escrow (released with an
emailed code) or from the word-phrase backup you saved.

<figure>
  <img src="/screenshots/wallet/recover-shares.png" alt="Obsign share-collection screen showing one of two shares collected, with escrow and manual-entry options" width="280" />
  <figcaption>Collecting two of three shares: ask your account host for its escrow share, or enter a saved one.</figcaption>
</figure>

A host can hold the escrow share for a waiting period before handing it over. The delay
is a protection — anyone still signed in to your account can stop a release they didn't
ask for, and the wait continues on your account host even if you close the app.

<figure>
  <img src="/screenshots/wallet/recover-escrow-pending.png" alt="Obsign escrow release wait screen showing when the share becomes available and a 'Check again' button" width="280" />
  <figcaption>The escrow waiting period — a release you didn't ask for can be cancelled from any signed-in device.</figcaption>
</figure>

## Your identities

The home surface lists your seals with tamper monitoring shown live at the top.

<figure>
  <img src="/screenshots/wallet/home.png" alt="Obsign home screen showing one identity and an 'All identities secure' banner" width="280" />
  <figcaption>The home surface, with monitoring shown live at the top.</figcaption>
</figure>

A single wallet can hold several identities; the root-key badge is tracked per identity.

<figure>
  <img src="/screenshots/wallet/home-multi.png" alt="Obsign home screen with two identities, one marked 'Root key' and one 'Not root'" width="280" />
  <figcaption>Several identities in one wallet; the root-key badge is per identity.</figcaption>
</figure>

Tapping an identity opens its DID document, decoded. A current-model identity carries
three rotation keys — your device key, your recovery key, and the host's key.

<figure>
  <img src="/screenshots/wallet/identity-detail.png" alt="Obsign identity detail showing the decoded DID document with three rotation keys" width="280" />
  <figcaption>An identity's DID document — identifier, handle, all three keys that can change it (device, recovery, and your host’s), services.</figcaption>
</figure>

An identity created before the recovery-key model was introduced is offered a calm,
one-tap upgrade on the home surface — an improvement, not an alarm.

<figure>
  <img src="/screenshots/wallet/home-rekey.png" alt="Obsign home screen showing an 'Add a recovery key' prompt beneath an identity card" width="280" />
  <figcaption>An older identity without a recovery key is offered the upgrade in place.</figcaption>
</figure>

## Signing in to other apps

App passwords are separate, revocable credentials for signing the official Bluesky app —
or any app that asks for a password — into your account without ever exposing your keys.
Direct-message access is off unless you allow it per credential.

<figure>
  <img src="/screenshots/wallet/app-passwords.png" alt="Obsign app-passwords screen with a create form and two active credentials, one marked 'DMs allowed'" width="280" />
  <figcaption>App passwords: what they can and cannot do, and each active credential with its own revoke.</figcaption>
</figure>

## Agents

Agents you have authorized to act on your behalf are listed under **My agents**, each
with its permissions and full activity record. You can also give an agent an account of
its own — one you still control and can recover — so what it does is attributed to the
agent rather than to you. Any agent can be turned off from here, and an agent with its own
account can be removed for good.

<figure>
  <img src="/screenshots/wallet/agents.png" alt="Obsign 'My agents' screen showing a connected agent" width="280" />
  <figcaption>The agents you've approved, with their permissions and activity record.</figcaption>
</figure>

When your account host starts allowing agents more than one of yours holds, its page shows **More
permissions available**. Tapping it lists everything your account host allows, with the new
permissions marked, and one approval grants the whole set. If your account host stops allowing a
permission, the agent's page shows it as suspended; it comes back on its own if your account host
allows it again.

<figure>
  <img src="/screenshots/wallet/agent-more-permissions.png" alt="Obsign 'More permissions' screen listing an agent's permissions, two of them tagged 'New'" width="280" />
  <figcaption>Approving more permissions: everything your account host allows, with the new ones marked.</figcaption>
</figure>

<figure>
  <img src="/screenshots/wallet/agent-suspended.png" alt="An agent's permissions with one struck through and tagged 'Suspended'" width="280" />
  <figcaption>A permission your account host no longer allows, suspended until it does again.</figcaption>
</figure>

## Settings

<figure>
  <img src="/screenshots/wallet/settings.png" alt="Obsign settings screen with the appearance control" width="280" />
  <figcaption>Appearance and app settings.</figcaption>
</figure>

## Backing up your content

The **Media backup** screen (opened from an identity) holds two backups you control: your
media and your posts.

Choosing **Back up media** keeps your own content-verified copy of that account's photos
and video in iCloud Drive, restorable to your account host byte for byte if your host ever
loses the originals. The mirror size is always shown.

<figure>
  <img src="/screenshots/wallet/media-backup.png" alt="Obsign media-backup screen showing 3 items backed up, 8.7 MB of iCloud storage, and 'Back up now' and 'Restore to host' actions" width="280" />
  <figcaption>The media backup for one identity: how much is mirrored, back up now, or restore it to your account host.</figcaption>
</figure>

A **Media backup** section in Settings keeps opted-in identities topped up in the
background, with controls to turn that off, restrict it to while charging, or skip
cellular data.

<figure>
  <img src="/screenshots/wallet/media-backup-settings.png" alt="Obsign settings screen showing the Media backup section with 'Back up in the background', 'Only while charging', and 'Use Wi-Fi only' switches" width="280" />
  <figcaption>The background media-backup controls in Settings — status is carried by the switch position, never color alone.</figcaption>
</figure>

Below the media controls, **Back up your posts** mirrors an integrity-checked snapshot of your
repository — every post, like, follow, and profile edit — into the same iCloud Drive. It's the
one part of your account that otherwise lives only on your account host.

<figure>
  <img src="/screenshots/wallet/repo-backup.png" alt="Obsign 'Back up your posts' section showing a 2.3 MB repository snapshot backed up to iCloud, with a 'Back up posts now' action" width="280" />
  <figcaption>Backing up your posts — an integrity-checked snapshot of your repository, held in your own iCloud Drive.</figcaption>
</figure>

## When something is wrong

If Obsign detects an unauthorized change to your identity's public record, the home
surface raises an alert — status is always shown with text and an icon, never color
alone.

<figure>
  <img src="/screenshots/wallet/home-alert.png" alt="Obsign home screen showing a tamper alert banner" width="280" />
  <figcaption>A tamper alert on the home surface — text and icon, not color alone.</figcaption>
</figure>

Opening the alert shows the change and a live countdown of the 72-hour recovery window.

<figure>
  <img src="/screenshots/wallet/alert-detail.png" alt="Obsign alert detail with a recovery-window countdown" width="280" />
  <figcaption>The alert detail, with a live recovery-window countdown.</figcaption>
</figure>

Local failures are surfaced inline with a way to retry, never a dead end.

<figure>
  <img src="/screenshots/wallet/home-load-error.png" alt="Obsign home screen showing an inline “Couldn’t load your identities” error with a Try again button" width="280" />
  <figcaption>An injected local failure surfaces inline with a retry, never a dead end.</figcaption>
</figure>
