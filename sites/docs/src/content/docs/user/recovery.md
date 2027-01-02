---
title: Tamper monitoring & recovery
description: How Obsign watches your identity for unexpected changes, and the 72 hours you have to undo one.
---

Obsign continuously checks that your identity document (your DID) still says
what it should. If something changes that you didn't initiate, Obsign tells
you: in words, with an icon and a place in the list, never by color alone.

<figure>
  <img src="/screenshots/wallet/home-alert.png" alt="Obsign home screen with a banner reading that an unauthorized change needs attention, paired with an icon and text" width="280" />
  <figcaption>A detected change surfaces on the home screen as a banner with text and icon, not color alone.</figcaption>
</figure>

## Reading a status

Every identity shows a status. The status is always carried by **text + icon +
position**, so it is legible without relying on color:

:::note[Monitoring]
Nothing unexpected. Obsign is watching and the identity document matches what
you last approved.
:::

:::caution[Change detected]
The identity document changed in a way you did not initiate. You have a window
to review and, if needed, undo it.
:::

:::danger[Action needed]
The time to undo a change is running out, or a change would remove your ability to
recover. This state is paired with an explicit label and a persistent banner,
not a red dot alone.
:::

## The 72 hours to undo a change

ATProtocol's PLC directory gives the higher-precedence key a **72-hour window**
to contest a change. Your device key sits at the top of that list (see
[Who holds the keys](/user/getting-started/#who-holds-the-keys)), so you hold
that power:

1. Obsign detects a change your device didn't sign and starts the countdown.
2. The alert says what changed (your handle, your account host or your keys),
   with the old and new values.
3. If it wasn't you, tap **Undo this change**. You see what goes back, then your
   device key signs the undo.

If you made the change yourself, see
[When the change was yours](#when-the-change-was-yours).

If the alert says **This device no longer controls your identity**, the change put
another key above yours. Undo it if there's still time. After that, **Claim this
identity again** works as long as you can still sign in to your account host.

<figure>
  <img src="/screenshots/wallet/alert-detail.png" alt="Obsign alert detail screen showing the contested change and a time-remaining countdown for the recovery window" width="280" />
  <figcaption>The alert detail: what changed, and the time remaining in the 72-hour window, shown as a duration rather than a color.</figcaption>
</figure>

## When the change was yours

Obsign also warns you about a change you made somewhere else, such as a new
handle set in the Bluesky app. To stop the warning, tap **This was me**, check
the old and new values, and confirm with Face ID.

- **A handle change** can be confirmed right away.
- **A change to your account host or keys** can be confirmed once its 72 hours
  are over. Until then the alert keeps coming back and says when you can. This
  stops someone talking you into dismissing it while you can still undo it.
- **A change that put another key above yours**, or one Obsign can't read, can't
  be confirmed.

Confirming covers that one change. Obsign still warns you about the next one.
**Not now** only closes the alert until you next open the app.

If you confirmed something by mistake, open **Protection** and find it under
**Changes you confirmed**. Tap **This wasn't me** and the alert comes back, with
the undo if its 72 hours are still running.

:::tip
An undo is signed by the device key already on your phone — no share to
reassemble and no scramble in the moment. (Your
[Shamir backup](/user/backup/) is the separate safety net for getting a key
back onto a _new_ device.)
:::

:::note[This page describes did:plc identities]
Monitoring and the 72-hour undo are properties of the PLC directory, so
they apply to **did:plc** identities — the default. A
[did:web identity](/user/getting-started/#advanced-anchor-your-identity-to-a-domain-you-own-didweb)
is anchored to your domain instead: defending it means defending the domain.
:::
