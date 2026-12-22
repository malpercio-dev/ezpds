// pattern: Imperative Shell

//! Free space on the volume that holds the database and blob files.
//!
//! A full volume fails every SQLite commit, logins included, so the operator has to hear about
//! it while there is still room to act. [`DataVolumeWatch`] samples the volume once a minute,
//! records the `data_volume_*` gauges, and logs a warning while space is low. It is a watcher,
//! not a sweep: it never deletes anything. `GET /v1/admin/health` takes its own sample per
//! request through [`measure`].

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::app::AppState;
use custos_core::sweep::{Pass, Sweep};
use custos_core::sweep_status::names;

const WATCH_INTERVAL: Duration = Duration::from_secs(60);
/// How often the warning repeats while space stays low.
const WARN_EVERY: Duration = Duration::from_secs(60 * 60);
/// Space is low below this share of the volume...
const LOW_FREE_PERCENT: u64 = 20;
/// ...unless this much is still free, so a mostly full large disk does not warn forever.
const AMPLE_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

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
    fn is_low(&self) -> bool {
        self.free_bytes < AMPLE_FREE_BYTES
            && self.free_bytes < self.total_bytes / 100 * LOW_FREE_PERCENT
    }
}

/// Sample the volume holding `config.data_dir`, and the WAL beside the open database.
pub async fn measure(state: &AppState) -> anyhow::Result<VolumeUsage> {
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

#[derive(Default)]
pub struct DataVolumeWatch {
    last_warned: Mutex<Option<Instant>>,
}

impl DataVolumeWatch {
    /// Whether to log the low-space warning for a sample taken at `now`.
    fn should_warn(&self, usage: &VolumeUsage, now: Instant) -> bool {
        if !usage.is_low() {
            return false;
        }
        let mut last = self
            .last_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|at| now.duration_since(at) < WARN_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }
}

impl Sweep<AppState> for DataVolumeWatch {
    const NAME: &'static str = names::DATA_VOLUME_WATCH;
    /// The health payload carries a live sample instead of a last-run entry.
    const REPORTS_STATUS: bool = false;

    fn interval(&self) -> Duration {
        WATCH_INTERVAL
    }

    fn first_pass_at_boot(&self) -> bool {
        true
    }

    fn skip_missed_ticks(&self) -> bool {
        true
    }

    async fn run(&self, state: &AppState) -> anyhow::Result<Pass> {
        let usage = measure(state).await?;
        let metrics = &state.metrics;
        metrics.data_volume_free_bytes.record(usage.free_bytes, &[]);
        metrics
            .data_volume_total_bytes
            .record(usage.total_bytes, &[]);
        metrics.sqlite_wal_bytes.record(usage.wal_bytes, &[]);

        if self.should_warn(&usage, Instant::now()) {
            tracing::warn!(
                free_bytes = usage.free_bytes,
                total_bytes = usage.total_bytes,
                wal_bytes = usage.wal_bytes,
                data_dir = %state.config.data_dir.display(),
                "data volume is low on space; every write, logins included, fails once it is \
                 full. Grow the volume or free space on it"
            );
        }
        Ok(Pass::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_state;
    use custos_core::sweep::run_once;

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
    fn warning_repeats_hourly_while_low() {
        let watch = DataVolumeWatch::default();
        let start = Instant::now();
        assert!(!watch.should_warn(&usage(400, 434), start));
        assert!(watch.should_warn(&usage(50, 434), start));
        assert!(!watch.should_warn(&usage(40, 434), start + WATCH_INTERVAL));
        assert!(watch.should_warn(&usage(40, 434), start + WARN_EVERY));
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

    #[tokio::test]
    async fn pass_records_the_gauges() {
        let state = test_state().await;
        run_once(&DataVolumeWatch::default(), &state).await.unwrap();

        let rendered = state.metrics.render().unwrap().unwrap();
        for name in [
            "data_volume_free_bytes",
            "data_volume_total_bytes",
            "sqlite_wal_bytes",
        ] {
            assert!(
                rendered.contains(&format!("\n{name}{{")),
                "missing {name} in:\n{rendered}"
            );
        }
    }
}
