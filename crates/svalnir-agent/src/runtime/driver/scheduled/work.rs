use std::path::PathBuf;
use std::time::SystemTime;

use svalnir_core::config::ValidatedConfig;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::process::Uid;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::{ClockHandle, DEADLINE, Task};
use crate::client::cleanup::{MiseRequest, summary};
use crate::client::state::CATALOG_FILE_NAME;
use crate::client::storage::{self, FolderChoice, SystemHistory};
use crate::platform::{process::DarwinProcessSource, volume};
use crate::protection::ProtectedLocations;
use crate::rules::{DiscoveryHost, ReviewedRules, SourceEnvironment};
use crate::scan::{
    self, CancellationToken, ConsentGate, NoObserver, ScanCompletion, ScanLimits, ScanRequest,
    ScanTimestamp,
};
use crate::store::{InspectionSource, RetentionPolicy, Store, StoreOptions};

pub(super) struct Saved {
    pub(super) finished: i64,
    pub(super) retention_failed: bool,
    pub(super) detail: Option<&'static str>,
}

pub(super) struct Work {
    pub(super) directory: PathBuf,
    pub(super) home: LosslessPath,
    pub(super) user: Uid,
    pub(super) config: ValidatedConfig,
    pub(super) cancel: CancellationToken,
    pub(super) start: MonotonicNanos,
    pub(super) clock: ClockHandle,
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
    fn check(&self, kind: Task) -> Result<WallTime, &'static str> {
        if self.cancel.is_cancelled() {
            return Err("The agent cancelled the task.");
        }
        let time = self
            .clock
            .0
            .now()
            .ok_or("The agent clock is unavailable.")?;
        if time
            .clock
            .now
            .checked_duration_since(self.start)
            .is_none_or(|age| age >= kind.budget())
        {
            return Err(DEADLINE);
        }
        Ok(time.wall)
    }

    pub(super) fn run(&self, kind: Task) -> Result<Saved, &'static str> {
        if !scan::utility_disk_io_for_this_thread() {
            return Err("The system could not reduce disk priority.");
        }
        self.check(kind)?;
        let limits = self.config.history();
        let options = StoreOptions {
            max_database_size: Some(limits.max_database_size),
            ..StoreOptions::default()
        };
        let mut store = Store::open(&self.directory.join(CATALOG_FILE_NAME), &options)
            .map_err(|_| "The storage history database could not be opened.")?;
        self.check(kind)?;
        let (finished, detail) = match kind {
            Task::Scan => self.scan(&mut store)?,
            Task::Inspection => (self.inspect(&mut store)?, None),
        };
        let retention = RetentionPolicy::for_history(limits.retention, limits.max_database_size);
        let retention_failed =
            self.check(kind).is_ok() && store.apply_retention(finished, &retention).is_err();
        Ok(Saved {
            finished: finished.unix_seconds(),
            retention_failed,
            detail: if retention_failed {
                Some("Results saved. The history size check failed.")
            } else {
                detail
            },
        })
    }

    fn scan(&self, store: &mut Store) -> Result<(WallTime, Option<&'static str>), &'static str> {
        let path = self
            .config
            .scan()
            .scheduled_root
            .as_ref()
            .ok_or("No scan folder is set.")?;
        let home = self.home.to_path_buf();
        let path = path
            .expand(&home)
            .map_err(|_| "The home directory is unavailable.")?;
        let root =
            LosslessPath::from_path(&path).map_err(|_| "The scan folder path is invalid.")?;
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
        {
            return Err("The scan folder is excluded or needs access in System Settings.");
        }
        if !path.starts_with(&home)
            || path
                .canonicalize()
                .map_err(|_| "The scan folder is missing or inaccessible.")?
                != path
        {
            return Err("The scan folder must be in the home directory and use no symbolic links.");
        }
        let mounted = volume::volume_at(&path).map_err(|_| "The scan volume is unavailable.")?;
        if mounted.identity
            != volume::volume_at(&home)
                .map_err(|_| "The home volume is unavailable.")?
                .identity
        {
            return Err("The scan folder is on a different volume from the home directory.");
        }
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| "The agent could not create a scan ID.")?
            .as_nanos();
        let request = ScanRequest {
            scan_id: ScanId::new(format!("scan_{stamp:x}_{:x}", std::process::id()))
                .map_err(|_| "The agent could not create a scan ID.")?,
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
                max_duration: Some(Task::Scan.budget()),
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
        .map_err(|_| "The agent could not scan the folder.")?;
        let now = self.check(Task::Scan)?;
        match result.completion {
            ScanCompletion::Finished => {}
            ScanCompletion::DeadlineReached => return Err(DEADLINE),
            ScanCompletion::EntryLimitReached => return Err("The scan reached its entry limit."),
            ScanCompletion::Cancelled => return Err("The scan was cancelled."),
        }
        storage::save_scan(store, &result, now)
            .map_err(|_| "The agent could not save the scan.")?;
        let detail = (result.coverage != svalnir_core::observation::Coverage::Complete)
            .then_some("Scan saved with partial coverage. Some entries could not be measured.");
        Ok((result.finished.wall.unwrap_or(now), detail))
    }

    fn inspect(&self, store: &mut Store) -> Result<WallTime, &'static str> {
        let registry = ReviewedRules::new().map_err(|_| "The inspection rules are unavailable.")?;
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
        let records = summary::inspect_each_rule(&inputs, &self.cancel)
            .map_err(|_| "The inspection was cancelled.")?;
        let totals = summary::rule_totals(&records, &self.config);
        let now = self.check(Task::Inspection)?;
        if !store
            .record_rule_totals(now.unix_seconds(), InspectionSource::Scheduled, &totals)
            .map_err(|_| "The agent could not save the inspection.")?
        {
            return Err("The inspection was too close to a previous measurement to save.");
        }
        Ok(now)
    }
}
