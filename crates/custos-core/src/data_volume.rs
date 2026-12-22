// pattern: Mixed (unavoidable): the thresholds are pure; `measure` reads the filesystem

//! Free space on the volume that holds the database and blob files.
//!
//! A full volume fails every SQLite commit, logins included. Two thresholds keep that from
//! arriving unannounced: `pds`'s `data_volume` watch warns the operator while space
//! [`is_low`](VolumeUsage::is_low), and `uploadBlob` stops accepting blobs that would eat into
//! the [reserve](VolumeUsage::has_room_for), which leaves the rest for the database and its WAL.

use std::io;
use std::path::{Path, PathBuf};

use crate::CoreState;

/// Space is low below this share of the volume...
const LOW_FREE_PERCENT: u64 = 20;
/// ...unless this much is still free, so a mostly full large disk does not warn forever.
const AMPLE_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Share of the volume that blob uploads may not use...
const RESERVE_PERCENT: u64 = 10;
/// ...up to this much, so a large disk does not refuse uploads with plenty of room left.
const MAX_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;

/// One sample of the data volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeUsage {
    /// Bytes an unprivileged process can still write (excludes root-reserved blocks).
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// Size of the SQLite write-ahead log; `0` when there is no WAL file.
    pub wal_bytes: u64,
}

impl VolumeUsage {
    /// Whether the operator should hear about it.
    pub fn is_low(&self) -> bool {
        self.free_bytes < AMPLE_FREE_BYTES
            && self.free_bytes < self.total_bytes / 100 * LOW_FREE_PERCENT
    }

    /// Whether `bytes` more can be written without eating into the space kept for the database.
    pub fn has_room_for(&self, bytes: u64) -> bool {
        let reserve = (self.total_bytes / 100 * RESERVE_PERCENT).min(MAX_RESERVE_BYTES);
        self.free_bytes.saturating_sub(bytes) >= reserve
    }
}

/// Sample the volume holding `config.data_dir`, and the WAL beside the open database.
pub async fn measure(state: &CoreState) -> anyhow::Result<VolumeUsage> {
    let data_dir = state.config.data_dir.clone();
    let mut wal = state
        .db
        .connect_options()
        .get_filename()
        .as_os_str()
        .to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    Ok(tokio::task::spawn_blocking(move || read_usage(&data_dir, &wal)).await??)
}

fn read_usage(data_dir: &Path, wal: &Path) -> io::Result<VolumeUsage> {
    let stat = rustix::fs::statvfs(data_dir)?;
    let wal_bytes = match std::fs::metadata(wal) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    Ok(VolumeUsage {
        free_bytes: stat.f_bavail.saturating_mul(stat.f_frsize),
        total_bytes: stat.f_blocks.saturating_mul(stat.f_frsize),
        wal_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn usage(free_mib: u64, total_mib: u64) -> VolumeUsage {
        VolumeUsage {
            free_bytes: free_mib * MIB,
            total_bytes: total_mib * MIB,
            wal_bytes: 0,
        }
    }

    #[test]
    fn low_needs_both_a_small_share_and_little_absolute_space() {
        for (free_mib, total_mib, low) in [
            (0, 434, true),
            (80, 434, true),
            (100, 434, false),
            // 10% of 40 GiB is 4 GiB: low. 10% of 1 TiB is over 100 GiB: plenty.
            (4 * 1024, 40 * 1024, true),
            (100 * 1024, 1024 * 1024, false),
        ] {
            assert_eq!(
                usage(free_mib, total_mib).is_low(),
                low,
                "{free_mib} MiB free of {total_mib} MiB"
            );
        }
    }

    #[test]
    fn uploads_stop_at_the_reserve() {
        // 434 MiB keeps just over 43 MiB back.
        assert!(usage(60, 434).has_room_for(10 * MIB));
        assert!(!usage(60, 434).has_room_for(20 * MIB));
        assert!(!usage(20, 434).has_room_for(0));
        // The reserve is capped at 1 GiB, so 2% free of 100 GiB still accepts uploads.
        assert!(usage(2048, 100 * 1024).has_room_for(50 * MIB));
        assert!(!usage(1000, 100 * 1024).has_room_for(0));
    }

    #[test]
    fn reads_the_filesystem_and_the_wal_size() {
        let dir = tempfile::tempdir().unwrap();
        let wal = dir.path().join("relay.db-wal");
        assert_eq!(read_usage(dir.path(), &wal).unwrap().wal_bytes, 0);

        std::fs::write(&wal, [0u8; 4096]).unwrap();
        let usage = read_usage(dir.path(), &wal).unwrap();
        assert_eq!(usage.wal_bytes, 4096);
        assert!(usage.total_bytes > 0 && usage.free_bytes <= usage.total_bytes);

        assert!(read_usage(&dir.path().join("missing"), &wal).is_err());
    }
}
