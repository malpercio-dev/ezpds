# iOS CI/CD — TestFlight

**Last verified:** 2026-06-30

## Overview

CI/CD runs on **GitHub Actions**, split into two lanes by platform. The Linux PDS lane
(`.github/workflows/ci.yml`) runs the `just ci-pds` test gate, and Railway deploys the
PDS natively from GitHub (see [`docs/deploy.md`](deploy.md)). The `identity-wallet`
Tauri iOS app can't build on the Linux runners — `cargo tauri ios build` needs macOS +
Xcode + the Apple toolchain (this is exactly why `just ci-pds` builds the workspace with
`--exclude identity-wallet`), so it gets its own macOS lane.

That macOS lane is this workflow. GitHub-hosted macOS runners (Apple Silicon) are **free
for public repositories**, so the cloud iOS lane costs nothing. The workflow builds a
signed App Store IPA and uploads it to **TestFlight**; you install/update the app from the
TestFlight app on your device.

```
  git push main ──►  Actions: ci.yml             →  Railway: PDS staging/production   (Linux)
                ├─►  Actions: ios-testflight      →  TestFlight: Obsign               (macOS)
                └─►  Actions: admin-testflight    →  TestFlight: Admin Companion      (macOS)
```

There are **two** iOS apps, each with its own macOS lane and TestFlight app: the
`identity-wallet` (Obsign) wallet and the `admin-companion` operator console. The runbook
below covers the wallet end-to-end; the [Admin Companion lane](#admin-companion-lane-second-ios-app)
section documents the (small) delta for the second app.

The two lanes never overlap: the PDS lane proves the shared Rust core is correct on Linux
and ships the server; the iOS lane only proves the iOS-specific surface (cross-compile →
sign → package → ship).

- **Trigger:** push to `main` (paths-filtered) + manual `workflow_dispatch`. Never
  `pull_request` — a public repo must not expose signing secrets to fork PRs.
- **Workflow:** [`.github/workflows/ios-testflight.yml`](../.github/workflows/ios-testflight.yml)
- **Shared recipes:** `just ios-ipa`, `just ios-upload`, `just ios-release` (the same
  commands CI runs; usable locally as an escape hatch).
- **PR gate:** [`.github/workflows/ios-pr-check.yml`](../.github/workflows/ios-pr-check.yml)
  runs on `pull_request` with **no secrets**: frontend type-check + unit tests (ubuntu) and,
  on the same `xcode-27` runner image, `cargo tauri ios init` (renders the committed
  `scripts/ios/project.yml` template) → `just ios-postinit` / `admin-postinit` (the
  template-seam gate) → `just ios-pr-check` / `admin-pr-check`
  (frontend build + staticlib cross-compile for `aarch64-apple-ios`, plus — on the wallet lane
  only — `swiftc -typecheck` of the Notification Service Extension and its test bundle).
  Everything short of xcodebuild archiving/signing, so iOS breakage surfaces on the PR instead
  of post-merge.

## One-Time Setup

These steps need your Apple and GitHub accounts; do them once.

### 1. Public GitHub repo

The repo lives on **GitHub** and must be **public** so the macOS runners are free (and so
Railway can connect to it for native PDS deploys). Point `origin` at it and push `main`:

```bash
git remote set-url origin git@github.com:youruser/ezpds.git
git remote -v
git push origin main
```

### 2. App Store Connect

1. **App record** — App Store Connect → Apps → **+** → New App. Platform iOS, bundle
   ID **`dev.malpercio.identitywallet`** (must match `tauri.conf.json > identifier`).
   You may need to register the App ID first at Certificates, Identifiers & Profiles.
2. **Distribution certificate** — Xcode → Settings → Accounts → your team → **Manage
   Certificates** → **+** → **Apple Distribution**. Then in **Keychain Access** (login
   keychain → Certificates) select the `Apple Distribution: … (<TeamID>)` cert **and its
   private key** → right-click → **Export 2 items** → `Distribution.p12` with a password.
3. **App Store provisioning profile** — Certificates, Identifiers & Profiles → **Profiles**
   → **+** → **App Store Connect** (Distribution) → App ID `dev.malpercio.identitywallet`
   → select the Distribution cert from step 2 → download the `.mobileprovision`.

   **Capabilities the wallet's entitlements demand.** Signing here is *explicit* — Tauri
   reads the profile straight out of `IOS_MOBILE_PROVISION` — so every capability named in
   `apps/identity-wallet/src-tauri/Entitlements.ios.plist` must be enabled on the App ID
   **and** the profile regenerated afterwards. A profile minted before a capability was
   added fails signing with an entitlements mismatch; regenerating is the whole point, and
   the regenerated profile has to go back into the `IOS_MOBILE_PROVISION` secret.

   - **iCloud** (media + repo backup) — enable with the container
     `iCloud.dev.malpercio.identitywallet` assigned.
   - **Push Notifications** (the notification relay) — enable it; the `aps-environment`
     entitlement is what makes `registerForRemoteNotifications` return a device token at
     all, and without it the whole relay path is inert rather than broken-looking.

   Not on this list, deliberately: `keychain-access-groups` is **not** a registerable App
   ID capability, and a provisioning profile already authorizes the whole team prefix via a
   `<TeamID>.*` wildcard — which is why `org.obsign.shared` signs fine under a
   `dev.malpercio.*` bundle id with no portal work at all.
4. **API key (upload)** — Users and Access → **Integrations** → App Store Connect API →
   **Team Keys** (NOT "Individual Keys" — those don't expose an Issuer ID) → generate a key
   with the **App Manager** role (it uploads builds; Admin also works). Download the `.p8`
   **once**; note the **Key ID** (the key's row) and the **Issuer ID** (the team-wide UUID
   at the top of the Team Keys list).
5. **Internal tester** — TestFlight tab → Internal Testing → add yourself (no review;
   builds appear minutes after upload).
6. **Team ID** — Apple Developer → Membership → your 10-character Team ID.

### 3. GitHub repo secrets

Settings → Secrets and variables → Actions → **New repository secret**:

| Secret | Value | Where it comes from |
|---|---|---|
| `IOS_CERTIFICATE` | base64 of `Distribution.p12` | `base64 -i Distribution.p12 \| pbcopy` |
| `IOS_CERTIFICATE_PASSWORD` | the `.p12` export password | you set it in step 2 |
| `IOS_MOBILE_PROVISION` | base64 of the `.mobileprovision` | `base64 -i *.mobileprovision \| pbcopy` |
| `IOS_MOBILE_PROVISION_NSE` | base64 of the **extension's** `.mobileprovision` | same, for the `…identitywallet.NotificationService` profile — used *alongside* the one above, not instead of it |
| `APPLE_API_ISSUER` | Issuer ID (UUID) | Top of the **Team Keys** list (team-wide) |
| `APPLE_API_KEY` | Key ID | The key's row under **Team Keys** |
| `APPLE_API_KEY_B64` | base64 of the `.p8` | `base64 -i AuthKey_<KeyID>.p8 \| pbcopy` |
| `APPLE_DEVELOPMENT_TEAM` | Team ID | Apple Developer → Membership |

The first three **sign** the app (Tauri reads them directly); the rest authenticate the
TestFlight **upload**. Nothing secret is committed — secrets are injected at build time and
the public repo only ever holds source.

## How the Pipeline Works

Each run on `xcode-27`:

1. Checkout, install `just`, pnpm, Node 22, and the Rust iOS target (driven by
   `rust-toolchain.toml`), then `cargo binstall tauri-cli`.
2. **Decode** `APPLE_API_KEY_B64` to `~/.appstoreconnect/private_keys/AuthKey_<KeyID>.p8`
   and export `APPLE_API_KEY_PATH` (for the `altool` upload). Signing itself is **explicit**:
   Tauri reads `IOS_CERTIFICATE` / `IOS_CERTIFICATE_PASSWORD` / `IOS_MOBILE_PROVISION`
   directly and signs with your Apple Distribution cert + App Store profile.
3. `cargo tauri ios init` regenerates the **gitignored** Xcode project from the committed
   `scripts/ios/project.yml` template (which keeps the Rust staticlib `libapp.a` out of the
   app bundle — App Store rejects loose libraries); `just ios-postinit` then checks the
   swift-rs fork, installs the app icon, and verifies the rendered project.
4. `just ios-ipa` **stamps** a unique, monotonic `bundle.iOS.bundleVersion` (UTC epoch
   seconds; TestFlight rejects duplicate build numbers) and then runs
   `cargo tauri ios build --export-method app-store-connect`, producing a signed IPA at
   `src-tauri/gen/apple/build/arm64/*.ipa`. Because the stamp lives in the recipe (not
   the workflow), a local `just ios-release` uses the same scheme and can never collide
   with CI; the stamped `tauri.conf.json` is restored when the recipe exits.
6. `just ios-upload` → `xcrun altool --upload-app` sends it to TestFlight.

Signing is **explicit, not automatic**. Tauri's automatic iOS signing emits an
`Apple Distribution: Tauri (unset)` placeholder that App Store Connect rejects (tauri#11092),
so the pipeline signs with a stored Apple Distribution cert + App Store profile
(`IOS_CERTIFICATE` / `IOS_MOBILE_PROVISION`); the App Store Connect API key (`APPLE_API_*`)
is **upload-only** — it authenticates `altool`, not the signature. The cert and profile are
therefore two artifacts you store as secrets and renew when Apple expires them (both are
annual). A credential manager such as `fastlane match` could automate that rotation across
both apps, but it adds a Ruby toolchain plus some Tauri-signing glue — not worth it at this
scale.

## Local Usage (escape hatch)

The same recipes run on your Mac when you want a build without pushing:

```bash
export APPLE_API_ISSUER=...        # Issuer ID
export APPLE_API_KEY=...           # Key ID
export APPLE_DEVELOPMENT_TEAM=...  # Team ID
# place AuthKey_<KeyID>.p8 in ~/.appstoreconnect/private_keys/

just ios-release      # = ios-ipa (build+sign) then ios-upload (TestFlight)
# or run them separately:
just ios-ipa
just ios-upload
```

The first bring-up should be **local**, not CI: run `just ios-release` on your Mac
once to shake out signing and the App Store Connect app record where you can see
errors directly — only then trust the push-triggered cloud job. Don't debug signing
for the first time inside a CI log.

## Gotchas / Verification

- **Export-method token.** `--export-method app-store-connect` follows current Tauri
  docs (Xcode 15+ renamed `app-store` → `app-store-connect`). If a Tauri/Xcode version
  rejects it, confirm the accepted values with `cargo tauri ios build --help` and
  update the `ios-ipa` recipe.
- **`bundle.iOS.frameworks` is the framework-link source of truth.** The
  `scripts/ios/project.yml` template renders it into `OTHER_LDFLAGS` (plus xcodegen `sdk:`
  dependencies) on every `cargo tauri ios init`, and `just ios-check` verifies every listed
  framework landed. (Historically this config was cosmetic — it only seeded a fresh
  project.yml — and a pbxproj patch enforced the link instead.) See
  [`apps/identity-wallet/AGENTS.md`](../apps/identity-wallet/AGENTS.md) (Troubleshooting).
- **First TestFlight upload.** It can only succeed after the App Store Connect app
  record exists for the bundle ID, and each upload's build number must exceed anything
  previously seen. The run-number scheme handles the latter automatically.
- **`Apple Distribution: Tauri (unset)` placeholder cert / `Invalid Provisioning Profile`.**
  Tauri's *automatic* iOS signing is unreliable (tauri#11092). Sign **explicitly** with
  `IOS_CERTIFICATE` + `IOS_CERTIFICATE_PASSWORD` + `IOS_MOBILE_PROVISION` (Apple
  Distribution cert + App Store profile), not the API key.

  Locally this is the easiest mistake to make, because tauri does not complain when the
  variables are absent — `signing_from_env()` just returns "no signing", the build runs to
  completion under automatic signing, and it dies at the export with
  `No signing certificate "iOS Distribution" found`, which names neither the cause nor the
  variable. `just ios-ipa` therefore pre-flights all three and refuses in a second. A local
  release run needs the full set in the shell:

  ```bash
  export IOS_CERTIFICATE="$(base64 -i Distribution.p12)"
  export IOS_CERTIFICATE_PASSWORD='…'
  export IOS_MOBILE_PROVISION="$(base64 -i Obsign_App_Store.mobileprovision)"
  export IOS_MOBILE_PROVISION_NSE="$(base64 -i Obsign_NSE_App_Store.mobileprovision)"
  export APPLE_API_KEY=… APPLE_API_ISSUER=…   # only for the upload step
  ```
- **Second and subsequent LOCAL release builds fail with the `Tauri (unset)` placeholder.**
  `cargo tauri ios build` writes signing settings into `project.pbxproj` at line numbers its
  parser recorded, and those go stale as earlier insertions shift the file. A project it has
  already stamped comes back with build settings sitting after a closing brace — or after
  `/* End XCBuildConfiguration section */`. Its parser then finds no `_iOS` build-configuration
  list and silently skips **both** the signing settings and the `provisioningProfiles` /
  `signingStyle` half of the generated ExportOptions, so the build falls back to automatic
  signing and dies at the export blaming a missing `iOS Distribution` certificate.

  Xcode and `plutil -lint` both accept the mangled file, so `just ios-check` cannot see it. CI
  was never affected because it regenerates `gen/` every run; only repeated local builds
  accumulate the damage, and one build is enough to break the next. `just ios-ipa` therefore
  regenerates the project itself before building — matching CI's init → postinit → build — and
  then runs `scripts/ios/pbxproj-parseable.py`, a port of tauri's own parser state machine, as a
  post-condition. If you ever see the placeholder cert again, that check is the thing to run.

- **`base64: invalid option -- 'o'` during signing (local only).** In the devenv, Nix's
  GNU `base64` shadows macOS's BSD one, but Tauri's cert decode uses BSD flags. `ios-env.sh`
  shims `/usr/bin/base64` ahead of it under `EZPDS_IOS_BUILD`. No-op on CI (BSD base64 there).
- **`libapp.a … is not permitted` / `Invalid bundle structure`.** cargo-mobile2 copies the
  Rust staticlib into the `.app`; App Store rejects loose libraries (tauri#13578). The
  `scripts/ios/project.yml` template sets `Externals → buildPhase: none`, so the generated
  project never bundles it; the `framework: libapp.a` link entry stays. `just ios-check`
  verifies. CI runs `ios-postinit`, which ends with that check.
- **Export compliance ("Missing Compliance" in TestFlight).** `src-tauri/Info.ios.plist`
  sets `ITSAppUsesNonExemptEncryption = false` (standard-crypto exemption), merged into the
  Info.plist on every build, so uploads clear the encryption gate automatically — no per-build
  click. It's a legal self-declaration; flip to `true` + supply docs if a review concludes
  the app's encryption is non-exempt.
- **CocoaPods** is pre-installed on GitHub macOS runners; `cargo tauri ios init`
  invokes it. A transient pod failure usually clears on re-run.
- **Runner Xcode / iOS SDK.** `xcode-27` ships Xcode 27 / the iOS 27 SDK on macOS 27, which
  Apple requires for uploads from April 2027. Local builds use whichever Xcode the
  workstation has, so they can differ from CI. If Apple raises the minimum SDK again, bump
  `runs-on` in both `ios-testflight-reusable.yml` and `ios-pr-check.yml`; image labels are
  listed in [`actions/runner-images`](https://github.com/actions/runner-images).
- **iOS 27 SDK needs the UIScene lifecycle.** An app linked against that SDK aborts at
  launch unless it declares `UIApplicationSceneManifest`. The PR gate never launches the app,
  so it cannot catch this.
- **Hardening follow-up.** Actions are pinned to tags (`@v4`, `@v2`). For a public repo,
  pinning to commit SHAs is the stricter supply-chain posture; consider it once the
  pipeline is stable.

## Admin Companion lane (second iOS app)

The operator console (`apps/admin-companion/`, bundle id `dev.malpercio.admincompanion`)
ships through its own macOS lane,
[`.github/workflows/admin-testflight.yml`](../.github/workflows/admin-testflight.yml). Both
TestFlight lanes are thin callers of one reusable workflow,
[`.github/workflows/ios-testflight-reusable.yml`](../.github/workflows/ios-testflight-reusable.yml)
(the whole build/sign/upload body): each caller keeps only its per-app `on.push.paths`
filter and passes `app`, `recipe-prefix`, and its provisioning-profile secret. The admin
caller is driven by `admin-*` recipes (`just admin-ipa`, `just admin-upload`,
`just admin-release`) and triggers on push to `main` under `apps/admin-companion/**` (plus
the shared `crates/crypto/**`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
`scripts/ios/**`, and the shared `.github/actions/ios-setup/**` composite action + reusable
workflow) and on manual `workflow_dispatch`. The reusable workflow and the ios-pr-check
`ios-compile` job share the `.github/actions/ios-setup` composite action for the toolchain
preamble (pnpm/node, Rust iOS target, warm rust-cache, the pinned tauri-cli, the arm64 brew
shim).

**Reused as-is** (team-wide; already configured for the wallet): the Apple Distribution
cert (`IOS_CERTIFICATE` / `IOS_CERTIFICATE_PASSWORD`), the App Store Connect API key
(`APPLE_API_ISSUER` / `APPLE_API_KEY` / `APPLE_API_KEY_B64`), and `APPLE_DEVELOPMENT_TEAM`.

**New, one-time, for this app:**

1. **App ID** — register `dev.malpercio.admincompanion` at Certificates, Identifiers & Profiles.
2. **App Store Connect app record** — New App with that bundle ID (its own name + SKU), then
   add yourself as an internal tester (TestFlight tab).
3. **App Store provisioning profile** — a Distribution profile bound to the new App ID,
   signed by the **same** Apple Distribution cert from the wallet setup. A profile is
   per-bundle-id, so it cannot be shared with identity-wallet — this is the one artifact
   that must be minted fresh.
4. **GitHub secret `IOS_MOBILE_PROVISION_ADMIN`** — base64 of that profile
   (`base64 -i *.mobileprovision | pbcopy`). The workflow maps this secret into the
   `IOS_MOBILE_PROVISION` env var Tauri reads, so the admin build signs with the admin
   profile while the wallet lane keeps using its own `IOS_MOBILE_PROVISION` secret.

Everything else is identical — the template's `libapp.a` bundle exclusion, the build-number stamp, the
`ITSAppUsesNonExemptEncryption=false` plist, and the Rosetta `brew` shim — so the
[Gotchas](#gotchas--verification) above apply unchanged (admin-companion links only
`SystemConfiguration`, not `AuthenticationServices`, since it has no OAuth auth-session).
Do the **first build locally** the same way: `just admin-release` on your Mac, with the
admin profile's base64 in `IOS_MOBILE_PROVISION`, before trusting the cloud job.

## Push notifications: three artifacts, often confused

"Set up APNs" collapses three separate things that live in different places and fail in
different ways. Keeping them apart is what makes a broken push diagnosable.

**1. The app's `aps-environment` entitlement** (shipped). Enabled on the App ID and carried
in the wallet's tracked entitlements; it is what makes `registerForRemoteNotifications`
return a device token. Missing it means the app never obtains a token at all — the wallet
reports `AWAITING_APNS_TOKEN` forever and registers with no server, which reads as "nothing
happens" rather than as an error. This is the only one of the three that gates the wallet's
own build, via the profile-regeneration rule in [step 3](#2-app-store-connect) above.

**2. The Notification Service Extension's App ID** (shipped — the extension itself now
exists). An app extension is a **separate bundle**, here
`dev.malpercio.identitywallet.NotificationService`, so it needs its own explicit App ID, its
own distribution profile signed by the same team cert, and its own `IOS_MOBILE_PROVISION_*`-style
secret — the same three-artifact shape the Admin Companion lane above already establishes. It
does **not** need `aps-environment` (that is an app entitlement, not an extension one); what
it needs is the shared keychain access group, which needs no portal work for the reason given
in step 3.

> **This is a release blocker, not a nicety.** The extension is embedded into the app bundle by
> the XcodeGen template, so from the change that added it onward the wallet's TestFlight lane
> archives two bundles and needs a profile for each. Until the App ID and profile below exist,
> `just ios-ipa` (and therefore `ios-testflight.yml`) fails at signing. Nothing else is blocked:
> `just ios-pr-check` runs no `xcodebuild` and stays green.
>
> **The same shape now applies to the Admin Companion.** Since the console's notification
> adoption widened the template's gate, `admin-testflight.yml` also archives two bundles and
> needs the console's own extension artifacts: an App ID for
> `dev.malpercio.admincompanion.NotificationService`, a distribution profile bound to it, and
> the **`IOS_MOBILE_PROVISION_ADMIN_NSE`** secret (fed to the reusable workflow's
> `IOS_MOBILE_PROVISION_NSE`). The console's *app* profile must also be regenerated after
> enabling Push Notifications on its App ID (its entitlements now carry `aps-environment`),
> and the notification relay's served-topics list (`EZPDS_NOTIFY_APNS_TOPICS`) must include
> `dev.malpercio.admincompanion`, or the relay refuses to mint push handles for the console.

**Setting it up** (one time, mirroring the Admin Companion list above):

1. **App ID** — register `dev.malpercio.identitywallet.NotificationService`. No capabilities to
   enable: the extension's only entitlement is `keychain-access-groups`, which a profile
   authorizes through its `<TeamID>.*` wildcard. There is **no** App Store Connect app record —
   an extension ships inside its host app, not beside it.
2. **App Store provisioning profile** — a Distribution profile bound to that App ID, signed by
   the same Apple Distribution cert the wallet already uses.
3. **GitHub secret `IOS_MOBILE_PROVISION_NSE`** — base64 of that profile
   (`base64 -i *.mobileprovision | pbcopy`). Unlike `IOS_MOBILE_PROVISION_ADMIN`, this is not an
   *alternative* to `IOS_MOBILE_PROVISION` — both are used in the **same** build, because the app
   and the extension are separate bundles that each need their own profile.

### Why the release lane re-exports the archive

`cargo tauri ios build` archives and exports in one step, and its generated ExportOptions carries
exactly one provisioning-profile entry — the app's bundle id. It also only stamps signing
settings onto build-configuration lists whose comment contains `_iOS`, so an extension target is
left unsigned in the archive. `xcodebuild -exportArchive` then re-signs the extension with the
distribution identity but, having no profile for its bundle id, gives it **empty entitlements and
no embedded profile**.

Nothing fails along the way. The archive succeeds, the export succeeds, a normal-looking `.ipa`
lands on disk, and the first thing to object is App Store Connect, minutes later:

```
Validation failed (409) Missing Code Signing Entitlements. No entitlements found in bundle
'dev.malpercio.identitywallet.NotificationService' for executable '…/identity-wallet_NSE.appex/…'
```

The obvious escape hatch is closed: tauri merges a user-supplied `gen/apple/ExportOptions.plist`,
but its `merge_plist` is a shallow later-wins merge, so tauri's own single-entry
`provisioningProfiles` overwrites yours. There is also no archive-only mode to hook between.

So `just ios-ipa` runs `just _reexport-embedded-extensions` after the tauri build: it installs
the extension profile, reads the app's profile UUID out of the pbxproj tauri just stamped (so the
export uses exactly the profile the archive was built against), writes an ExportOptions naming a
profile for **every** embedded bundle, and re-exports over the `.ipa`. `-exportArchive` re-signs
everything from scratch, so the ad-hoc-signed archive is a fine input and the second export costs
seconds. It no-ops for an app with no extensions, so admin-companion shares the recipe untouched.

The recipe also signs the archived `.appex` with the tracked `Entitlements.NSE.plist` (resolving
`$(AppIdentifierPrefix)` from the extension profile's team id) **before** the re-export. The
template's `CODE_SIGN_ENTITLEMENTS` setting never reaches this lane: tauri's archive invocation
passes `CODE_SIGNING_ALLOWED=NO` and a command-line `CODE_SIGN_ENTITLEMENTS=""` override, which
beats the per-target setting for every target — so the archived extension carries no entitlements
for the export re-sign to preserve. An extension exported that way is *worse* than the 409 above:
it carries profile-derived basics, uploads cleanly, installs, and runs — but has no
`keychain-access-groups`, so it cannot read the notification key (every push renders as the
unverified notice) and its failure breadcrumbs land in its own implicit keychain group, where the
app's Settings diagnostics can never see them. Pre-signing the archived bundle gives the export
real entitlements to carry through.

`just _verify-signed-ipa` then asserts every bundle in the `.ipa` — app and each `.appex` — has
non-empty entitlements and its own `embedded.mobileprovision`, **and** that any
`keychain-access-groups` the bundle's tracked entitlements file declares survived signing exactly
(same groups, same order — the first entry is where iOS files unqualified writes). Both checks
exist because these failures are invisible locally; without them the only signals are a 409 after
a full upload, or — for the entitlements half — a shipped build whose every push says
"couldn't verify" while the app reports no notification problems.

Verify locally first — `just ios-release` on your Mac with both profiles installed — before
trusting the cloud job, exactly as the Admin Companion section advises.

**The extension's Swift is typechecked in CI; its tests are not run there.** `just ios-pr-check`
includes `just _nse-typecheck`, which runs `swiftc -typecheck` over the extension's sources and
then over the test bundle as the template composes it, against the real iOS SDK — no simulator,
no signing, no generated project. That is what keeps a Swift compile error out of a release
archive, since the archive itself only runs on push to `main`.

Actually *running* the tests still needs `xcodebuild`, which `ios-pr-check` does not do — so the
CryptoKit cross-check against `crates/crypto`'s golden HPKE vectors stays a local step. The
template generates a dedicated `<app>_NSETests` scheme that builds only the extension (not the
app, and therefore not the Rust staticlib), so it runs in seconds:

```bash
xcodebuild test -project apps/identity-wallet/src-tauri/gen/apple/identity-wallet.xcodeproj -scheme identity-wallet_NSETests -destination 'platform=iOS Simulator,name=iPhone 17'
```

The scheme is named from cargo-mobile2's `app.name`, which is the **crate** name
(`identity-wallet`) rather than the product name (`Obsign`) — so the targets are
`identity-wallet_NSE` and `identity-wallet_NSETests`. Confirm with `xcodebuild -list` if a
future tauri-cli derives it differently.

**3. The relay's APNs auth key** (not an app artifact at all). Certificates, Identifiers &
Profiles → **Keys** → a new key with **Apple Push Notifications service (APNs)** enabled,
downloadable exactly once. It configures `crates/notify-relay`, not either app:

| Relay config | Env | What it is |
|---|---|---|
| `apns.key_path` | `EZPDS_NOTIFY_APNS_KEY_PATH` | the `.p8` file |
| `apns.key_id` | `EZPDS_NOTIFY_APNS_KEY_ID` | the key's identifier (the JWT `kid`) |
| `apns.team_id` | `EZPDS_NOTIFY_APNS_TEAM_ID` | the 10-character Team ID |
| `apns.topics` | `EZPDS_NOTIFY_APNS_TOPICS` | the bundle ids this relay serves |

Config validation requires the first three together, and the relay refuses to register a
handle whose topic is outside `apns.topics`. This key is the structural reason the relay
exists: an APNs key is team-bound, so a self-hoster cannot push to the official bundle ids
and must route through a relay that holds it — see
[the notification relay design](archive/design-plans/2026-07-10-notification-relay.md).

**One to watch.** The tracked entitlement sets `aps-environment` to `development`, on the
standard understanding that an App Store export rewrites it to `production`. That has not
been verified through Tauri's `--export-method app-store-connect` path. The symptom if it
does not hold is quiet: registration succeeds, and the relay's pushes come back from APNs as
`400 BadDeviceToken`. The fix is to set the tracked value to `production` and let local
development be the exception.

## Relationship to the PDS lane

The lanes share the repo but never overlap. A push to `main` fires
`.github/workflows/ci.yml` (PDS test gate → Railway deploys staging) plus, when their
paths match, the two iOS lanes (`ios-testflight.yml` and `admin-testflight.yml` → their
respective TestFlight apps); production PDS deploys are driven separately by advancing the
`production` branch to a release tag. See [`docs/deploy.md`](deploy.md) for the PDS side.
