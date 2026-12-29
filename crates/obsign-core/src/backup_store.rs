//! Where the user-held backup lives: the [`BackupStore`] trait a shell implements, and the
//! [`BackupFolder`] it opens.
//!
//! The media and posts mirrors (`blob_backup`, `repo_backup`) read and write bytes by name in a
//! folder the platform chooses; the core never sees a filesystem path, because a folder an
//! Android user picks has none. On iOS that is the app's iCloud Drive container, which survives the
//! device; with iCloud Drive off there is no acceptable location on a real device, because a
//! silent local fallback would tell the user they hold a device-loss-surviving copy when they
//! do not. Off-device (macOS, the Simulator) a local app-data directory keeps the surface
//! exercisable. A cloud folder can also evict a file to a placeholder, which restore must
//! download before reading.
//!
//! [`Core`](crate::oauth::Core) owns the store (`core.backup_store()`). A store reporting no
//! location makes every backup surface read "unavailable" rather than write somewhere the
//! user was not told about.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use serde::Serialize;

/// Where the mirror lives, as reported to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupLocation {
    /// The app's iCloud Drive ubiquity container (survives the device; Files-app visible).
    Icloud,
    /// A local app-data directory (dev/simulator/desktop fallback, or the env override).
    Local,
}

pub type BackupIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;
pub type Materialize<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

pub trait BackupStore: Send + Sync {
    /// The mirror folder, or `None` when no acceptable location exists right now (iCloud Drive
    /// off on a device). A pass opens it once and keeps that folder to the end, so signing in or
    /// out of iCloud mid-pass cannot split one pass across two locations.
    fn open(&self) -> Option<Arc<dyn BackupFolder>>;
}

/// An open mirror folder. A `name` is relative and `/`-separated (`blobs/{cid}`), and built by
/// the core only from sanitized parts.
pub trait BackupFolder: Send + Sync {
    fn location(&self) -> BackupLocation;

    /// The file's bytes. A missing or evicted file is [`io::ErrorKind::NotFound`]; callers tell
    /// "never backed up" from "unreadable" by that kind.
    fn read<'a>(&'a self, name: &'a str) -> BackupIo<'a, Vec<u8>>;

    /// Create or replace the file, creating its parent folder. Atomic: a crash or a failed write
    /// leaves the previous contents readable under `name`, never truncated ones.
    fn write<'a>(&'a self, name: &'a str, bytes: &'a [u8]) -> BackupIo<'a, ()>;

    /// Whether the file is here to read now. An evicted file is not.
    fn exists<'a>(&'a self, name: &'a str) -> BackupIo<'a, bool>;

    /// If the file was evicted to a cloud placeholder, download it and return `Ok(true)` once it
    /// is readable. `Ok(false)` means there is no placeholder (the file is genuinely missing);
    /// `Err` means the download failed or timed out.
    fn materialize<'a>(&'a self, name: &'a str) -> Materialize<'a>;
}
