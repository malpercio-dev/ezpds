//! [`ICloudBackupStore`], the iOS [`BackupStore`]: where the user-held media and posts mirrors
//! live, and how an evicted iCloud file is brought back.
//!
//! The rules (see `obsign_core::backup_store` for why): the iCloud Drive ubiquity container
//! when the user has iCloud Drive on; on a real device with it off, **no** location; on every
//! other target (macOS, the Simulator), the local folder the shell supplies, so the surface
//! stays exercisable off-device. Either way the open mirror is a [`DirFolder`].

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use obsign_core::backup_store::{BackupFolder, BackupIo, BackupLocation, BackupStore, Materialize};

/// Dev override for the mirror folder: when set, backups land there (reported as `local`) on any
/// platform, so a desktop build can drive the full flow without iCloud.
const BACKUP_DIR_ENV: &str = "EZPDS_BLOB_BACKUP_DIR";

pub struct ICloudBackupStore {
    /// The off-device fallback folder (an app-data directory). Never used on a real device.
    #[cfg_attr(all(target_os = "ios", not(target_env = "sim")), allow(dead_code))]
    local_fallback: Option<PathBuf>,
}

impl ICloudBackupStore {
    pub fn new(local_fallback: Option<PathBuf>) -> Self {
        Self { local_fallback }
    }
}

impl BackupStore for ICloudBackupStore {
    fn open(&self) -> Option<Arc<dyn BackupFolder>> {
        let (root, location) = self.root()?;
        Some(Arc::new(DirFolder { root, location }))
    }
}

impl ICloudBackupStore {
    fn root(&self) -> Option<(PathBuf, BackupLocation)> {
        if let Some(dir) = std::env::var_os(BACKUP_DIR_ENV).filter(|dir| !dir.is_empty()) {
            return Some((PathBuf::from(dir), BackupLocation::Local));
        }
        if let Some(dir) = ubiquity_documents_dir() {
            return Some((dir, BackupLocation::Icloud));
        }
        #[cfg(all(target_os = "ios", not(target_env = "sim")))]
        {
            None
        }
        #[cfg(not(all(target_os = "ios", not(target_env = "sim"))))]
        {
            self.local_fallback
                .clone()
                .map(|dir| (dir, BackupLocation::Local))
        }
    }
}

/// A mirror folder that is a directory on disk.
struct DirFolder {
    root: PathBuf,
    location: BackupLocation,
}

impl BackupFolder for DirFolder {
    fn location(&self) -> BackupLocation {
        self.location
    }

    fn read<'a>(&'a self, name: &'a str) -> BackupIo<'a, Vec<u8>> {
        Box::pin(tokio::fs::read(self.root.join(name)))
    }

    fn write<'a>(&'a self, name: &'a str, bytes: &'a [u8]) -> BackupIo<'a, ()> {
        Box::pin(write_atomically(self.root.join(name), bytes))
    }

    fn exists<'a>(&'a self, name: &'a str) -> BackupIo<'a, bool> {
        Box::pin(tokio::fs::try_exists(self.root.join(name)))
    }

    fn materialize<'a>(&'a self, name: &'a str) -> Materialize<'a> {
        Box::pin(async move {
            #[cfg(target_os = "ios")]
            {
                icloud_materialize(&self.root.join(name)).await
            }
            #[cfg(not(target_os = "ios"))]
            {
                let _ = name;
                Ok(false)
            }
        })
    }
}

/// Write a uniquely named temp file beside `path`, then rename it into place. Unique because two
/// identities' passes can write the same content-addressed blob at once.
async fn write_atomically(path: PathBuf, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp, bytes).await?;
    tokio::fs::rename(&tmp, &path).await
}

/// The app's iCloud Drive ubiquity container `Documents/` directory, if available.
///
/// `URLForUbiquityContainerIdentifier(nil)` resolves the app's default container
/// (from the `com.apple.developer.ubiquity-container-identifiers` entitlement) and
/// extends the sandbox to it; iOS syncs anything written there and the mirror is
/// user-visible in the Files app. Returns `None` when the user has iCloud Drive off
/// (or the entitlement is absent). Called off the main thread by construction —
/// the app's async commands run on a worker pool, and Apple documents the call as
/// potentially slow.
#[cfg(target_os = "ios")]
fn ubiquity_documents_dir() -> Option<PathBuf> {
    use objc2_foundation::NSFileManager;
    let manager = NSFileManager::defaultManager();
    let url = manager.URLForUbiquityContainerIdentifier(None)?;
    let path = url.path()?;
    Some(PathBuf::from(path.to_string()).join("Documents"))
}

#[cfg(not(target_os = "ios"))]
fn ubiquity_documents_dir() -> Option<PathBuf> {
    None
}

/// How long to wait for iOS to finish downloading an evicted placeholder before giving
/// up on that blob (recorded as a per-blob failure). Bounded so restoring a large,
/// mostly-evicted mirror can't wedge indefinitely on one slow or stalled download.
#[cfg(target_os = "ios")]
const MATERIALIZE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
/// How often to re-check whether the file has materialized while awaiting the download.
#[cfg(target_os = "ios")]
const MATERIALIZE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// iOS: if `path` has an evicted `.{name}.icloud` placeholder, ask iCloud to download it
/// and poll (bounded) until the real file appears at `path`. Contract per
/// `BackupFolder::materialize`.
#[cfg(target_os = "ios")]
async fn icloud_materialize(path: &Path) -> Result<bool, String> {
    let Some(placeholder) = icloud_placeholder_path(path) else {
        return Ok(false);
    };
    // No `.icloud` sibling → the file is genuinely gone, not merely evicted.
    if !tokio::fs::try_exists(&placeholder).await.unwrap_or(false) {
        return Ok(false);
    }

    // Kick off the download (this also extends our sandbox to the item). Confined to a
    // synchronous helper so no non-`Send` Foundation object is held across an await.
    start_downloading_ubiquitous_item(path)?;

    let deadline = tokio::time::Instant::now() + MATERIALIZE_TIMEOUT;
    loop {
        // iOS replaces the placeholder with the real file at the original path once the
        // download completes; a partial download never surfaces here (and if one somehow
        // did, restore's own CID check would reject it before upload).
        if tokio::fs::try_exists(path).await.unwrap_or(false) {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "iCloud did not finish downloading within {}s",
                MATERIALIZE_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(MATERIALIZE_POLL_INTERVAL).await;
    }
}

/// `…/blobs/{name}` → `…/blobs/.{name}.icloud`, iOS's evicted-placeholder naming.
#[cfg(target_os = "ios")]
fn icloud_placeholder_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    Some(path.with_file_name(format!(".{name}.icloud")))
}

/// Ask `NSFileManager` to begin downloading the ubiquitous item at `path`. Synchronous
/// and self-contained: every Foundation object is created and dropped here, so the
/// caller's future stays `Send`.
#[cfg(target_os = "ios")]
fn start_downloading_ubiquitous_item(path: &Path) -> Result<(), String> {
    use objc2_foundation::{NSFileManager, NSString, NSURL};

    let path_str = path
        .to_str()
        .ok_or_else(|| "blob path is not valid UTF-8".to_string())?;
    let ns_path = NSString::from_str(path_str);
    // objc2 exposes both of these as safe wrappers (same as the `NSFileManager` call in
    // `ubiquity_documents_dir`); the returned `NSError` is formatted via its Debug impl.
    let url = NSURL::fileURLWithPath(&ns_path);
    let manager = NSFileManager::defaultManager();
    manager
        .startDownloadingUbiquitousItemAtURL_error(&url)
        .map_err(|e| format!("failed to start iCloud download: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(dir: &tempfile::TempDir) -> Arc<dyn BackupFolder> {
        ICloudBackupStore::new(Some(dir.path().join("mirror")))
            .open()
            .unwrap()
    }

    #[tokio::test]
    async fn write_creates_the_folder_replaces_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let folder = folder(&dir);
        assert_eq!(folder.location(), BackupLocation::Local);

        folder.write("blobs/a", b"one").await.unwrap();
        folder.write("blobs/a", b"two").await.unwrap();

        assert_eq!(folder.read("blobs/a").await.unwrap(), b"two");
        assert!(folder.exists("blobs/a").await.unwrap());
        // The on-disk layout is what existing mirrors already hold.
        let names: Vec<_> = std::fs::read_dir(dir.path().join("mirror/blobs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["a"]);
    }

    #[tokio::test]
    async fn a_missing_file_reads_as_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let folder = folder(&dir);
        let err = folder.read("repo/none.json").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!folder.exists("repo/none.json").await.unwrap());
        assert_eq!(folder.materialize("repo/none.json").await, Ok(false));
    }

    #[test]
    fn no_folder_means_no_mirror() {
        assert!(ICloudBackupStore::new(None).open().is_none());
    }
}
