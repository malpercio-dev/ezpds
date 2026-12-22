// pattern: Imperative Shell

//! The data-volume watch: samples `custos_core::data_volume` once a minute, records the
//! `data_volume_*` gauges, and logs a warning while space is low. It is a watcher, not a sweep:
//! it never deletes anything.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::app::AppState;
use custos_core::data_volume::{measure, VolumeUsage};
use custos_core::sweep::{Pass, Sweep};
use custos_core::sweep_status::names;

const WATCH_INTERVAL: Duration = Duration::from_secs(60);
/// How often the warning repeats while space stays low.
const WARN_EVERY: Duration = Duration::from_secs(60 * 60);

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
    fn warning_repeats_hourly_while_low() {
        let watch = DataVolumeWatch::default();
        let start = Instant::now();
        assert!(!watch.should_warn(&usage(400, 434), start));
        assert!(watch.should_warn(&usage(50, 434), start));
        assert!(!watch.should_warn(&usage(40, 434), start + WATCH_INTERVAL));
        assert!(watch.should_warn(&usage(40, 434), start + WARN_EVERY));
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
