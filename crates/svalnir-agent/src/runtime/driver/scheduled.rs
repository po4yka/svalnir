use std::path::{Path, PathBuf};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, SystemTime};

use svalnir_core::config::{ScanSettings, ValidatedConfig};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::policy::CapacityLevel;
use svalnir_core::process::Uid;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::state::PressureState;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::{ClockHandle, Driver, TimeReading};
use crate::client::cleanup::{MiseRequest, summary};
use crate::client::state::CATALOG_FILE_NAME;
use crate::client::storage::{self, FolderChoice, SystemHistory};
use crate::platform::{process::DarwinProcessSource, volume};
use crate::protection::ProtectedLocations;
use crate::rules::{DiscoveryHost, ReviewedRules, SourceEnvironment};
use crate::scan::{
    self, CancellationToken, ConsentGate, NoObserver, ScanLimits, ScanRequest, ScanTimestamp,
};
use crate::store::{RetentionPolicy, Store, StoreOptions};

const CHECK: Nanoseconds = Nanoseconds::new(600_000_000_000);
const TIME_LIMIT: Nanoseconds = Nanoseconds::new(300_000_000_000);

struct Running {
    handle: JoinHandle<Result<(), ()>>,
    cancel: CancellationToken,
    revision: Option<u64>,
    start: MonotonicNanos,
}

pub(super) struct Scheduled {
    directory: PathBuf,
    last_check: Option<MonotonicNanos>,
    running: Option<Running>,
    pub(super) failed: bool,
}

impl Scheduled {
    pub(super) fn new(directory: &Path) -> Self {
        Self {
            directory: directory.into(),
            last_check: None,
            running: None,
            failed: false,
        }
    }

    pub(super) fn cancel(&self) {
        if let Some(job) = &self.running {
            job.cancel.cancel();
        }
    }

    fn reap(&mut self) {
        if self
            .running
            .as_ref()
            .is_some_and(|job| job.handle.is_finished())
            && let Some(job) = self.running.take()
        {
            self.failed = !matches!(job.handle.join(), Ok(Ok(()))) && !job.cancel.is_cancelled();
        }
    }
}

impl Drop for Scheduled {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn enabled(settings: &ScanSettings) -> bool {
    settings.scheduled_root.is_some() || settings.inspection_interval.is_some()
}

impl Driver {
    #[cfg(all(test, target_os = "macos"))]
    pub(in crate::runtime) fn finish_scheduled_check(&mut self) -> bool {
        let Some(job) = &self.scheduled.running else {
            return false;
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !job.handle.is_finished() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!job.cancel.is_cancelled());
        self.scheduled.reap();
        assert!(!self.scheduled.failed);
        true
    }

    pub(super) fn update_schedule(&mut self, time: &TimeReading, fresh: bool) {
        self.scheduled.reap();
        let now = time.clock.now;
        let normal = !self.over_budget
            && !self.optional_reduced
            && !self.stopping
            && !self.authority_unread
            && !self.record_health.unavailable()
            && !self.history.unavailable()
            && !self.state.paused
            && self.state.outstanding.is_none()
            && self.state.disk_incidents.is_empty()
            && self.state.memory_incident.is_none()
            && !self.fast_sampling
            && self
                .last_sample_at
                .and_then(|at| now.checked_duration_since(at))
                .is_some_and(|age| age < self.settings.sample_stale_after)
            && matches!(
                self.startup_capacity,
                Some((
                    CapacityLevel::AtRecoveryTarget | CapacityLevel::AboveWarning,
                    _
                ))
            )
            && matches!(
                self.observations
                    .memory
                    .pressure
                    .as_ref()
                    .and_then(|p| p.value()),
                Some(PressureState::Normal)
            );
        if let Some(job) = &self.scheduled.running {
            if !normal
                || job.revision != self.authority_revision
                || now
                    .checked_duration_since(job.start)
                    .is_none_or(|age| age >= TIME_LIMIT)
            {
                job.cancel.cancel();
            }
            return;
        }
        let Some(config) = self
            .effective
            .as_ref()
            .filter(|config| enabled(config.scan()))
        else {
            self.scheduled.failed = false;
            self.scheduled.last_check = None;
            return;
        };
        if !fresh
            || !normal
            || self
                .scheduled
                .last_check
                .and_then(|last| now.checked_duration_since(last))
                .is_some_and(|age| age < CHECK)
        {
            return;
        }
        self.scheduled.last_check = Some(now);
        let Some(home) = self.settings.home_directory.clone() else {
            self.scheduled.failed = true;
            return;
        };
        let work = Work {
            directory: self.scheduled.directory.clone(),
            home,
            user: self.settings.principal,
            config: config.clone(),
            cancel: CancellationToken::new(),
            now: time.wall,
            clock: ClockHandle(std::sync::Arc::clone(&self.clock)),
        };
        let cancel = work.cancel.clone();
        match Builder::new()
            .name("storage-schedule".into())
            .spawn(move || work.run())
        {
            Ok(handle) => {
                self.scheduled.running = Some(Running {
                    handle,
                    cancel,
                    revision: self.authority_revision,
                    start: now,
                });
            }
            Err(_) => self.scheduled.failed = true,
        }
    }
}

fn due(last: Option<i64>, now: i64, interval: Duration) -> bool {
    last.is_none_or(|last| {
        now.checked_sub(last)
            .and_then(|seconds| u64::try_from(seconds).ok())
            .is_some_and(|seconds| seconds >= interval.as_secs())
    })
}

struct Work {
    directory: PathBuf,
    home: LosslessPath,
    user: Uid,
    config: ValidatedConfig,
    cancel: CancellationToken,
    now: WallTime,
    clock: ClockHandle,
}

impl scan::ScanClock for ClockHandle {
    fn now(&self) -> ScanTimestamp {
        let time = self.0.now();
        ScanTimestamp {
            wall: time.as_ref().map(|reading| reading.wall),
            monotonic_ns: time.map(|reading| reading.clock.now),
        }
    }
}

impl Work {
    fn run(&self) -> Result<(), ()> {
        if !scan::utility_disk_io_for_this_thread() || self.cancel.is_cancelled() {
            return Err(());
        }
        let limits = self.config.history();
        let options = StoreOptions {
            max_database_size: Some(limits.max_database_size),
            ..StoreOptions::default()
        };
        let mut store =
            Store::open(&self.directory.join(CATALOG_FILE_NAME), &options).map_err(|_| ())?;
        let scan = self.scan_if_due(&mut store);
        let inspect = self.inspect_if_due(&mut store);
        if (scan == Ok(true) || inspect == Ok(true)) && !self.cancel.is_cancelled() {
            let retention =
                RetentionPolicy::for_history(limits.retention, limits.max_database_size);
            store
                .apply_retention(self.now, &retention)
                .map_err(|_| ())?;
        }
        scan.and(inspect).map(|_| ())
    }

    fn scan_if_due(&self, store: &mut Store) -> Result<bool, ()> {
        let settings = self.config.scan();
        let Some(path) = &settings.scheduled_root else {
            return Ok(false);
        };
        let home = self.home.to_path_buf();
        let path = path.expand(&home).map_err(|_| ())?;
        let root = LosslessPath::from_path(&path).map_err(|_| ())?;
        let last = store.last_scan_time(&root).map_err(|_| ())?;
        if !due(last, self.now.unix_seconds(), settings.scheduled_interval)
            || self.cancel.is_cancelled()
        {
            return Ok(false);
        }
        let consent = ConsentGate {
            home: self.home.clone(),
            full_disk_access: crate::capability::full_disk_access(),
            left_out: FolderChoice::of(Some(&self.config)).left_out(),
        };
        if consent.closed_area_containing(root.as_bytes()).is_some()
            || path.ancestors().any(|p| {
                consent
                    .left_out_area(p.as_os_str().as_encoded_bytes())
                    .is_some()
            })
            || !path.starts_with(&home)
            || path.canonicalize().map_err(|_| ())? != path
        {
            return Err(());
        }
        let mounted = volume::volume_at(&path).map_err(|_| ())?;
        if mounted.identity != volume::volume_at(&home).map_err(|_| ())?.identity {
            return Err(());
        }
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| ())?
            .as_nanos();
        let request = ScanRequest {
            scan_id: ScanId::new(format!("scan_{stamp:x}_{:x}", std::process::id()))
                .map_err(|_| ())?,
            root,
            volume: Some(mounted.identity),
            consent: Some(consent),
            categories: Some(storage::classifier_context(
                Some(&home),
                self.user,
                Some(&self.config),
            )),
            deferred: Vec::new(),
            limits: ScanLimits {
                workers: 1,
                max_duration: Some(TIME_LIMIT),
                max_indexed_directories: scan::MAX_INDEXED_DIRECTORIES,
                kind_files: Some(scan::DEFAULT_KIND_FILES),
                ..ScanLimits::default()
            },
        };
        let result = storage::incremental_scan(
            Some(store),
            &request,
            &mut SystemHistory,
            &self.cancel,
            &self.clock,
            &mut NoObserver,
        )
        .map_err(|_| ())?;
        if self.cancel.is_cancelled() {
            return Ok(false);
        }
        storage::save_scan(store, &result, self.now).map_err(|_| ())?;
        Ok(true)
    }

    fn inspect_if_due(&self, store: &mut Store) -> Result<bool, ()> {
        let Some(interval) = self.config.scan().inspection_interval else {
            return Ok(false);
        };
        let now = self.now.unix_seconds();
        if !due(store.last_inspection_time().map_err(|_| ())?, now, interval)
            || self.cancel.is_cancelled()
        {
            return Ok(false);
        }
        let registry = ReviewedRules::new().map_err(|_| ())?;
        let locations =
            ProtectedLocations::resolve(Some(&self.home.to_path_buf()), Some(&self.directory));
        let host = DiscoveryHost::automatic(self.user, locations, &self.config);
        let environment = SourceEnvironment(DarwinProcessSource::new());
        let inputs = summary::SummaryInputs {
            registry: &registry,
            config: &self.config,
            host: &host,
            environment: &environment,
            mise: MiseRequest {
                read: false,
                state_home: None,
                config_home: None,
            },
        };
        let records = summary::inspect_each_rule(&inputs, &self.cancel).map_err(|_| ())?;
        if self.cancel.is_cancelled() {
            return Ok(false);
        }
        store
            .record_rule_totals(now, &summary::rule_totals(&records))
            .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schedule_waits_for_the_interval_and_rejects_a_clock_rollback() {
        let interval = Duration::from_hours(24);
        assert!(due(None, 0, interval));
        assert!(!due(Some(10), 9, interval));
        assert!(!due(Some(10), 86_409, interval));
        assert!(due(Some(10), 86_410, interval));
        assert!(!due(Some(i64::MIN), i64::MAX, interval));
    }
}
