# obsign-platform-ios

Last verified: 2026-11-07

## Purpose

The iOS implementations of `obsign-core`'s platform traits ([ADR-0039](../../docs/architecture/decisions/0039-obsign-core-bound-rust-core.md)). The wallet's `run()` constructs them and hands them to its `Core`. Apple-only: off Apple targets the crate compiles to nothing, so the Linux PDS gate builds the workspace without the Apple toolchain, and its tests run in the iOS PR lane (`just ios-pr-check`).

## Map

| File | What it is |
|---|---|
| `src/keychain.rs` | `AppleKeychain`, the `KeyStore`: generic-password items under the app's service name, the `kSecAttrSynchronizable` store as the cloud slot, delete-then-add for `AfterFirstUnlock` |
| `src/enclave_signer.rs` | `EnclaveSigner`, the Secure Enclave `Signer` (real device only) for every `KeyId`, the global key included; `classify_se_fast_path` and `resolve_se_fast_path`, the host-tested decision behind its restore-safe fast path and the per-key metadata reads that feed it |
| `src/icloud.rs` | `ICloudBackupStore`, the `BackupStore`: the iCloud Drive ubiquity container, no location on a device with iCloud Drive off, the shell's local folder off-device, `EZPDS_BLOB_BACKUP_DIR` over all of them for a dev build; the open folder's file I/O (temp file and rename) and evicted-placeholder download |
| `src/scheduler.rs` | `IosScheduler`, the `Scheduler` (iOS only): each job a `BGProcessingTask` or a `BGAppRefreshTask` (`TaskKind`, chosen by the app) under an app-supplied identifier, re-armed as it fires, "unmetered only" checked at fire time, completed exactly once |

## Contracts

- **Nothing here names an app.** The Keychain service, the `BGTaskScheduler` identifiers, and the off-device backup folder are constructor arguments. Each identifier must also be listed in the app's `Info.ios.plist` `BGTaskSchedulerPermittedIdentifiers`, with the `UIBackgroundModes` entry its kind needs (`processing`, or `fetch` for app refresh).
- **`IosScheduler::register` runs before app launch completes** (the wallet calls it from Tauri's `setup`). It needs a `StartJob` from the shell, which owns the async runtime and the app's `Core`.

## Boundaries

- No Tauri. The APNs bridge stays in the wallet: it patches the Tauri app delegate's class.
- `ios-device-key` is the console's key crate and is not in the wallet's dependency graph: every wallet device key, the global one included, is `EnclaveSigner`'s under its `KeyId`.
