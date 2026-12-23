//! The live source: the shared read layer of the agent library, in process.

use super::folder_index::FolderRow;
use super::{
    DataSource,
    model::{
        AgentSnapshot, AgentState, CategoryOrigin, CategoryRow, CategoryState, CategoryView,
        ChildSize, FolderIndex, GapRow, GuardRow, HostSnapshot, KindRow, LargeItem, Measured,
        OperationPhase, OperationRow, PROVISIONAL_OPEN_SHOWN, PressureLevel, ProvisionalNote,
        ScanEnd, ScanProgress, ScanSummary, ServiceSnapshot,
    },
};
use super::{
    live_records::{self, observed_bytes, system_time},
    records::{
        AutomationSnapshot, ControllerSnapshot, DiagnosticsSnapshot, HistorySnapshot,
        MemorySnapshot, ProcessesSnapshot,
    },
};
use std::os::unix::ffi::OsStrExt as _;
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use svalnir_agent::{
    client::location::{self, BuildProfile},
    client::storage::{
        FolderChoice, SavedScan, SystemHistory, classifier_context, folder_choice_in_effect,
        incremental_scan, newest_saved_scan,
    },
    journal::AgentRecord,
    observe::{self, ClientClock, DiskReading, Host},
    platform::{process::ProcessSnapshot, volume},
    runtime::{AgentStatus, RunState, journal_path},
    scan::{
        CancellationToken, CategoryBreakdown, CategoryUnavailable, ConsentGate, DEFAULT_KIND_FILES,
        DirectoryRecord, EntryKind, EntryRecord, LargeFile, MAX_INDEXED_DIRECTORIES, NoObserver,
        RegionCause, ScanCompletion, ScanError, ScanLimits, ScanObserver, ScanRequest, ScanResult,
        WallScanClock, default_deferred_folders, run_scan,
    },
    store::{DirectoryRow, Store},
};
use svalnir_core::{
    config::ValidatedConfig, file::LosslessPath, grant::AuthorityState, id::ScanId,
    observation::Coverage, storage::ItemLabel, storage::StorageCategory, time::WallTime,
};
use svalnir_core::{observation::Observation, quantity::Bytes, state::PressureState};

/// Reads the host in this process. It never creates the state directory or
/// the journal.
#[derive(Debug)]
pub struct LiveSource {
    host: Mutex<Option<Arc<Host>>>,
    /// The process snapshot of the previous read of the processes, for the
    /// footprint growth. Only one snapshot is kept.
    previous_processes: Mutex<Option<ProcessSnapshot>>,
    state_directory: Option<PathBuf>,
}

impl LiveSource {
    /// Creates the source for `state_directory`. `None` means that the
    /// directory is not known, so the agent state is `NoJournal`.
    #[must_use]
    pub fn new(state_directory: Option<PathBuf>) -> Self {
        Self {
            host: Mutex::new(None),
            previous_processes: Mutex::new(None),
            state_directory,
        }
    }

    /// The host of this source, which it opens one time. The lock is held
    /// only to open or to share the host, not during a read, so that a slow
    /// read does not stop the reads of other kinds.
    fn shared_host(&self) -> Result<Arc<Host>, String> {
        let mut guard = self.host.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(host) = guard.as_ref() {
            return Ok(Arc::clone(host));
        }
        let host: Arc<Host> = Arc::new(Host::open().map_err(|error| error.to_string())?);
        *guard = Some(Arc::clone(&host));
        Ok(host)
    }

    /// Runs `read` with the host of this source.
    fn with_host<T>(&self, read: impl FnOnce(&Host) -> Result<T, String>) -> Result<T, String> {
        let host: Arc<Host> = self.shared_host()?;
        read(&host)
    }

    /// The clocks of this process, read as the agent reads them.
    fn client_clock(&self) -> Result<ClientClock, String> {
        self.with_host(|host| ClientClock::read(host).map_err(|error| error.to_string()))
    }

    /// Creates the source for the state directory of the environment.
    #[must_use]
    pub fn from_environment() -> Self {
        Self::new(default_state_directory())
    }
}

/// The consent gate of a window scan: the home directory of the account
/// record (or `HOME` when the record cannot be read) and the Full Disk
/// Access state of this process (`docs/RESOURCE_MODEL.md` section 8,
/// "Consent-gated areas"). With no known home directory, there is no gate.
pub(crate) fn consent_gate(state_directory: Option<&Path>) -> Option<ConsentGate> {
    let account = svalnir_agent::platform::account::process_account_source();
    let home: PathBuf = match account.home_directory() {
        Ok(Some(home)) => home,
        _ => PathBuf::from(std::env::var_os("HOME")?),
    };
    // The guarded folders that the choice in effect leaves out; with no
    // choice, or one that cannot be read, each one (`ACC-04`).
    let left_out = state_directory
        .and_then(|directory| folder_choice_in_effect(directory).ok())
        .unwrap_or(FolderChoice::NotChosen)
        .left_out();
    Some(ConsentGate {
        home: LosslessPath::from_path(&home).ok()?,
        full_disk_access: svalnir_agent::capability::full_disk_access(),
        left_out,
    })
}

/// The name of the catalog store in the state directory; the same as the
/// CLI uses.
pub(super) const CATALOG_FILE: &str = "catalog.sqlite";

/// The home directory of the account record, or `HOME` when the record
/// cannot be read.
fn account_home() -> Option<PathBuf> {
    let account = svalnir_agent::platform::account::process_account_source();
    match account.home_directory() {
        Ok(Some(home)) => Some(home),
        _ => std::env::var_os("HOME").map(PathBuf::from),
    }
}

impl LiveSource {
    /// Saves `result` in the catalog store of the state directory, as
    /// `svalnir scan --save` does: the `HOME` check first, then the private
    /// state directory, the record, and the retention in effect.
    fn save_scan(&self, result: &ScanResult) -> Result<(), String> {
        let directory: &Path = self
            .state_directory
            .as_deref()
            .ok_or_else(|| "the state directory is not known".to_owned())?;
        svalnir_agent::platform::account::verify_process_home()
            .map_err(|error| error.to_string())?;
        svalnir_agent::client::create_state_directory(directory)
            .map_err(|error| error.to_string())?;
        let (options, retention) =
            svalnir_agent::client::storage::effective_catalog_limits(directory)?;
        let mut store: Store = Store::open(&directory.join(CATALOG_FILE), &options)
            .map_err(|error| format!("the catalog store cannot be opened: {error}"))?;
        let now: WallTime = WallTime::try_from(SystemTime::now()).unwrap_or(WallTime::UNIX_EPOCH);
        let record = svalnir_agent::client::storage::scan_record(result, now)
            .map_err(|_| "the scan result cannot be encoded".to_owned())?;
        svalnir_agent::client::storage::insert_with_index(
            &mut store,
            &record,
            &svalnir_agent::client::storage::index_rows(result),
        )
        .map_err(|error| format!("the scan record is not saved: {error}"))?;
        if let Some(retention) = retention {
            // The record is committed; a failed retention does not undo it.
            let report = store
                .apply_retention(now, &retention)
                .map_err(|error| format!("The scan was written but retention failed: {error}"))?;
            if report.scans_deleted_by_size.get() > 0
                && store
                    .scan(&record.scan_id)
                    .map_err(|error| format!("Cannot verify the saved scan: {error}"))?
                    .is_none()
            {
                return Err("The catalog size limit removed this scan.".to_owned());
            }
        }
        Ok(())
    }

    /// The configuration of the revision in effect, from the journal, which
    /// the window opens read-only. `None` with no journal, no revision, or a
    /// text that does not agree with the revision.
    /// The newest saved scan of `root` in the catalog store, of the schema
    /// version of this build. `None` with no state directory, no store, or no
    /// saved scan of the root. The window never creates the store.
    fn newest_saved(&self, root: &Path) -> Result<Option<SavedScan>, String> {
        let Some(directory) = &self.state_directory else {
            return Ok(None);
        };
        let path: PathBuf = directory.join(CATALOG_FILE);
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("the catalog store cannot be inspected: {error}")),
        }
        let store: Store = Store::open_read_only(&path)
            .map_err(|error| format!("the catalog store cannot be opened: {error}"))?;
        let root: LosslessPath = LosslessPath::from_path(root)
            .map_err(|error| format!("the root is not valid: {error}"))?;
        newest_saved_scan(&store, Some(&root))
            .map_err(|error| format!("the saved scans cannot be read: {error}"))
    }

    /// The newest saved scan of `root`, as [`Self::newest_saved`] reads it,
    /// with the rows of its directory index. A failed read of the rows
    /// gives the scan with no index.
    fn newest_saved_with_index(
        &self,
        root: &Path,
    ) -> Result<Option<(SavedScan, Vec<DirectoryRow>)>, String> {
        let Some(saved) = self.newest_saved(root)? else {
            return Ok(None);
        };
        let rows: Vec<DirectoryRow> = self
            .state_directory
            .as_ref()
            .and_then(|directory| Store::open_read_only(&directory.join(CATALOG_FILE)).ok())
            .and_then(|store| store.scan_directories(&saved.scan_id).ok())
            .unwrap_or_default();
        Ok(Some((saved, rows)))
    }

    fn active_config(&self) -> Option<ValidatedConfig> {
        let directory: &Path = self.state_directory.as_deref()?;
        let journal = observe::open_existing_journal_read_only(&journal_path(directory)).ok()??;
        let stored = observe::read_authority(&journal, observe::current_uid()).ok()?;
        svalnir_agent::client::active_config(&journal, &stored.state)
            .ok()
            .map(|active| active.config)
    }
}

/// One entry of a list of the largest items, with the names for display.
fn large_item(
    path: &LosslessPath,
    (logical, allocated): (u64, u64),
    modified: Option<WallTime>,
    kind: Option<&'static str>,
) -> LargeItem {
    let path: PathBuf = PathBuf::from(OsStr::from_bytes(path.as_bytes()));
    LargeItem {
        name: path.file_name().map_or_else(
            || path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        ),
        parent: path
            .parent()
            .map_or_else(String::new, |parent| parent.display().to_string()),
        path,
        logical,
        allocated,
        modified: modified.map(system_time),
        kind,
        label: None,
    }
}

/// The category totals of a scan result as the views read them.
fn category_state(breakdown: &CategoryBreakdown) -> CategoryState {
    match breakdown {
        CategoryBreakdown::Available { totals, .. } => CategoryState::Available(
            totals
                .iter()
                .map(|total| CategoryRow {
                    category: total.category,
                    logical: total.logical_bytes.get(),
                    allocated: total.allocated_bytes.get(),
                })
                .collect(),
        ),
        CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::NotRequested,
        } => CategoryState::Unavailable("the scan did not ask for the categories".to_owned()),
        CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::Inconsistent,
        } => CategoryState::Unavailable(
            "a sum of the categories is not the total of the scan".to_owned(),
        ),
    }
}

/// The state directory by the rule of the CLI
/// ([`location::resolve_state_directory`]): an absolute override, else the
/// default directory of this build below `$HOME`.
fn default_state_directory() -> Option<PathBuf> {
    let home: Option<PathBuf> = std::env::var_os("HOME").map(PathBuf::from);
    location::resolve_state_directory(
        std::env::var_os(location::STATE_DIRECTORY_VARIABLE).as_deref(),
        home.as_deref(),
        BuildProfile::CURRENT,
    )
    .ok()
}

fn pressure(observation: &Observation<PressureState>) -> Measured<PressureLevel> {
    match observation.value() {
        Some(PressureState::Normal) => Measured::Value(PressureLevel::Normal),
        Some(PressureState::Warning) => Measured::Value(PressureLevel::Warning),
        Some(PressureState::Critical) => Measured::Value(PressureLevel::Critical),
        Some(PressureState::Unrecognized(text)) => {
            Measured::Unavailable(format!("unrecognized pressure state `{}`", text.as_str()))
        }
        None => Measured::Unavailable(
            observation
                .reason()
                .map_or_else(|| "unrecognized".to_owned(), ToString::to_string),
        ),
    }
}

impl DataSource for LiveSource {
    fn warning_forecast(&self) -> Result<svalnir_agent::capacity::ThresholdForecast, String> {
        use svalnir_agent::capacity::{
            DEFAULT_HISTORY_LIMIT, EstimateLimits, capacity_history, current_forecast,
            series_points,
        };
        use svalnir_agent::store::QueryLimit;
        use svalnir_core::quantity::Nanoseconds;

        let directory = self
            .state_directory
            .as_deref()
            .ok_or("No state directory.")?;
        let config = match svalnir_agent::client::storage::config_in_effect(directory)? {
            Some(config) => config,
            None => svalnir_core::config::parse_and_validate("schema_version = 1")
                .result
                .map_err(|_| "No default policy.")?,
        };
        let interval = Nanoseconds::try_from(config.agent().sample_interval)
            .map_err(|_| "Invalid sample interval.")?;
        let limits = EstimateLimits::for_sample_interval(interval);
        let host = self.shared_host()?;
        let disk = observe::collect_disk(&host);
        let DiskReading::Measured { identity, .. } = &disk else {
            return Err("No current capacity.".into());
        };
        let path = directory.join(CATALOG_FILE);
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Err("No saved capacity samples.".into());
        }
        let store = Store::open_read_only(&path).map_err(|error| error.to_string())?;
        let now = WallTime::try_from(SystemTime::now()).map_err(|_| "Clock unavailable.")?;
        let from = WallTime::from_unix(now.unix_seconds().saturating_sub(86_400), 0)
            .map_err(|_| "Clock unavailable.")?;
        let history = capacity_history(
            &store,
            &identity.volume_id,
            &host.context().host_scope(),
            from,
            Some(now),
            QueryLimit::new(DEFAULT_HISTORY_LIMIT).map_err(|error| error.to_string())?,
            limits.max_gap,
        )
        .map_err(|error| error.to_string())?;
        let points = series_points(
            &history,
            host.context().sleep_time_observation().ok().as_ref(),
        );
        Ok(current_forecast(
            &points,
            &disk,
            config.disk_guard().warn_below,
            limits,
        ))
    }

    fn rule_growth(&self, days: u32) -> Result<Vec<svalnir_agent::store::RuleGrowth>, String> {
        let directory = self
            .state_directory
            .as_ref()
            .ok_or_else(|| "The state directory is unavailable.".to_owned())?;
        let path = directory.join(CATALOG_FILE);
        if !path.try_exists().map_err(|error| error.to_string())? {
            return Ok(Vec::new());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let from = i64::try_from(now.saturating_sub(u64::from(days) * 86_400))
            .map_err(|error| error.to_string())?;
        let through = i64::try_from(now).map_err(|error| error.to_string())?;
        Store::open_read_only(&path)
            .and_then(|store| store.rule_growth(from, through))
            .map_err(|error| error.to_string())
    }

    fn host(&self) -> Result<HostSnapshot, String> {
        let host: Arc<Host> = self.shared_host()?;
        let reading = observe::collect(&host).map_err(|error| error.to_string())?;
        let unavailable =
            |reason: &str| -> Measured<u64> { Measured::Unavailable(reason.to_owned()) };
        let (volume_name, disk_total, disk_available, disk_free) = match &reading.disk {
            DiskReading::Measured {
                identity, capacity, ..
            } => (
                Some(identity.mount_point.display_label()),
                observed_bytes(&capacity.total),
                observed_bytes(&capacity.available),
                observed_bytes(&capacity.free),
            ),
            DiskReading::CapacityUnavailable { identity, reason } => (
                Some(identity.mount_point.display_label()),
                unavailable(reason),
                unavailable(reason),
                unavailable(reason),
            ),
            DiskReading::Unresolved(reason) => (
                None,
                unavailable(reason),
                unavailable(reason),
                unavailable(reason),
            ),
        };
        let captured_at: SystemTime = SystemTime::now();
        Ok(HostSnapshot {
            captured_at,
            utc_offset: crate::platform::utc_offset_seconds(captured_at),
            volume_name,
            disk_total,
            disk_available,
            disk_free,
            pressure: pressure(&reading.memory.pressure),
            memory_total: observed_bytes(&reading.memory.physical),
            swap_used: observed_bytes(&reading.memory.swap.used),
            swap_total: observed_bytes(&reading.memory.swap.allocated),
            source: "in-process collection",
        })
    }

    fn agent(&self) -> AgentSnapshot {
        let (state, agent_version): (AgentState, Option<String>) = match &self.state_directory {
            None => (AgentState::NoJournal, None),
            Some(directory) => agent_state(&journal_path(directory)),
        };
        AgentSnapshot {
            state,
            agent_version,
            captured_at: SystemTime::now(),
        }
    }

    fn service(&self) -> ServiceSnapshot {
        let captured_at: SystemTime = SystemTime::now();
        let mut snapshot = ServiceSnapshot {
            journal_present: false,
            active_revision: None,
            guards: Vec::new(),
            latest_operation: None,
            problems: Vec::new(),
            captured_at,
        };
        let uid = observe::current_uid();
        let Ok(now) = WallTime::try_from(captured_at) else {
            snapshot.problems.push(
                "The system clock has no usable value, so the guards are not shown.".to_owned(),
            );
            return snapshot;
        };
        let opened = match &self.state_directory {
            None => Ok(None),
            Some(directory) => observe::open_existing_journal_read_only(&journal_path(directory)),
        };
        let journal = match opened {
            Ok(Some(journal)) => journal,
            Ok(None) => {
                snapshot.guards = guard_rows(&AuthorityState::new(uid), now);
                return snapshot;
            }
            Err(error) => {
                snapshot.journal_present = true;
                snapshot
                    .problems
                    .push(format!("The journal cannot be read: {error}."));
                return snapshot;
            }
        };
        snapshot.journal_present = true;
        match observe::read_authority(&journal, uid) {
            Ok(stored) => {
                snapshot.active_revision = stored
                    .state
                    .active
                    .as_ref()
                    .map(|active| active.revision.revision_id.to_string());
                snapshot.guards = guard_rows(&stored.state, now);
            }
            Err(error) => snapshot
                .problems
                .push(format!("The authority record cannot be read: {error}.")),
        }
        match journal.recent_operations(1) {
            Ok(operations) => {
                snapshot.latest_operation = operations.first().map(|operation| {
                    let (state, state_text) = OperationPhase::of(operation.state());
                    OperationRow {
                        operation_id: operation.operation_id().to_string(),
                        state,
                        state_text,
                        admitted_at: system_time(operation.admitted_at()),
                        trigger: operation.trigger_class().as_str().to_owned(),
                    }
                });
            }
            Err(error) => snapshot
                .problems
                .push(format!("The latest operation cannot be read: {error}.")),
        }
        snapshot
    }

    fn memory(&self) -> Result<MemorySnapshot, String> {
        self.with_host(live_records::memory)
    }

    fn processes(&self) -> Result<ProcessesSnapshot, String> {
        self.with_host(|host| live_records::processes(host, &self.previous_processes))
    }

    fn sessions(&self) -> Result<super::sessions::SessionsSnapshot, String> {
        self.with_host(super::sessions::read_sessions)
    }

    fn automation(&self) -> AutomationSnapshot {
        live_records::automation(self.state_directory.as_deref(), self.client_clock())
    }

    fn controller(&self) -> ControllerSnapshot {
        live_records::controller(self.state_directory.as_deref(), self.client_clock())
    }

    fn history(&self) -> HistorySnapshot {
        live_records::history(self.state_directory.as_deref())
    }

    fn diagnostics(&self) -> DiagnosticsSnapshot {
        live_records::diagnostics(self.state_directory.as_deref())
    }

    fn application_storage(&self) -> Result<super::app_storage::AppStorageSnapshot, String> {
        let gate: ConsentGate = consent_gate(self.state_directory.as_deref())
            .ok_or_else(|| "the home directory is not known".to_owned())?;
        Ok(super::app_storage::read_host(
            &gate.home.to_path_buf(),
            gate.full_disk_access,
        ))
    }

    fn trash(&self) -> Result<super::model::TrashSnapshot, String> {
        let gate: ConsentGate = consent_gate(self.state_directory.as_deref())
            .ok_or_else(|| "the home directory is not known".to_owned())?;
        let report = svalnir_agent::capacity::read_trash(
            &gate,
            &svalnir_agent::capacity::TrashLimits::default(),
            &CancellationToken::new(),
            &WallScanClock,
        );
        Ok(super::model::TrashSnapshot {
            captured_at: SystemTime::now(),
            report,
        })
    }

    fn scan(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String> {
        let lossless: LosslessPath = LosslessPath::from_path(root)
            .map_err(|error| format!("the root is not valid: {error}"))?;
        let nanoseconds: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let scan_id: ScanId = ScanId::new(format!("scan_{nanoseconds:x}_{:x}", std::process::id()))
            .map_err(|_| "the scan identity cannot be made".to_owned())?;
        let mut request = ScanRequest {
            scan_id,
            root: lossless,
            limits: ScanLimits {
                // The index lets the screen open a folder with no new scan
                // (`SCAN-07`).
                max_indexed_directories: MAX_INDEXED_DIRECTORIES,
                kind_files: Some(DEFAULT_KIND_FILES),
                ..ScanLimits::default()
            },
            volume: volume::volume_at(root).ok().map(|mounted| mounted.identity),
            // The same classifier context as `svalnir scan`, with the
            // configuration of the revision in effect.
            categories: Some(classifier_context(
                account_home().as_deref(),
                observe::current_uid(),
                self.active_config().as_ref(),
            )),
            // The window opens no consent-gated area without Full Disk
            // Access, so macOS shows no prompt for it.
            consent: Some(
                consent_gate(self.state_directory.as_deref())
                    .ok_or_else(|| "the home directory is not known".to_owned())?,
            ),
            // The application containers come in a second phase, after a
            // provisional result (`SCAN-06`).
            deferred: account_home()
                .map_or_else(Vec::new, |home| default_deferred_folders(root, &home)),
        };
        let store: Option<Store> = self
            .state_directory
            .as_ref()
            .map(|directory| directory.join(CATALOG_FILE))
            .filter(|path| path.exists())
            .and_then(|path| Store::open_read_only(&path).ok());
        let mut observer = ChildObserver::new(root, progress);
        let result: ScanResult = match incremental_scan(
            store.as_ref(),
            &request,
            &mut SystemHistory,
            cancel,
            &WallScanClock,
            &mut observer,
        ) {
            // The identity is evidence, not a requirement: scan without it.
            Err(ScanError::VolumeMismatch) => {
                request.volume = None;
                observer = ChildObserver::new(root, progress);
                incremental_scan(
                    store.as_ref(),
                    &request,
                    &mut SystemHistory,
                    cancel,
                    &WallScanClock,
                    &mut observer,
                )
            }
            other => other,
        }
        .map_err(|error| format!("the scan did not run: {error}"))?;
        let (children, unsized_children) = observer.into_children();
        let mut summary: ScanSummary = summarize(root, &result, children, unsized_children);
        attach_index(&mut summary, folder_index(root, &result));
        // A scan that was not cancelled is saved as `scan --save` saves it,
        // so that a Trash plan can name its entries (`STOR-13`).
        if result.completion != ScanCompletion::Cancelled {
            match self.save_scan(&result) {
                Ok(()) => summary.scan_id = Some(result.scan_id.to_string()),
                Err(problem) => summary.save_problem = Some(problem),
            }
        }
        Ok(summary)
    }

    fn measure_child(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> Result<Option<ChildSize>, String> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("the child cannot be read: {error}")),
        };
        let name: String = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        if !metadata.is_dir() {
            use std::os::unix::fs::MetadataExt as _;
            return Ok(Some(ChildSize {
                name,
                path: path.to_path_buf(),
                is_directory: false,
                logical: metadata.len(),
                allocated: metadata.blocks().saturating_mul(512),
                entries: None,
                modified: metadata.modified().ok(),
                category: None,
                group: None,
            }));
        }
        let lossless: LosslessPath = LosslessPath::from_path(path)
            .map_err(|error| format!("the path is not valid: {error}"))?;
        let request = ScanRequest {
            scan_id: ScanId::new("scan_remeasure")
                .map_err(|_| "the scan identity cannot be made".to_owned())?,
            root: lossless,
            limits: ScanLimits {
                max_entries: svalnir_core::quantity::EntryCount::new(super::REMEASURE_MAX_ENTRIES),
                ..ScanLimits::default()
            },
            volume: None,
            categories: None,
            consent: Some(
                consent_gate(self.state_directory.as_deref())
                    .ok_or_else(|| "the home directory is not known".to_owned())?,
            ),
            deferred: Vec::new(),
        };
        let result: ScanResult = match run_scan(&request, cancel, &WallScanClock, &mut NoObserver) {
            Ok(result) => result,
            Err(ScanError::RootUnavailable(error))
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None);
            }
            Err(error) => return Err(format!("the child was not measured: {error}")),
        };
        // A measurement that stopped is not the size of the child: the
        // stale mark stays.
        if result.completion != ScanCompletion::Finished || result.coverage != Coverage::Complete {
            return Err("the new measurement is incomplete".to_owned());
        }
        Ok(Some(ChildSize {
            name,
            path: path.to_path_buf(),
            is_directory: true,
            logical: result.totals.logical_bytes.get(),
            allocated: result.totals.allocated_bytes.get(),
            entries: Some(result.totals.entries.get()),
            modified: metadata.modified().ok(),
            category: None,
            group: None,
        }))
    }

    fn folder_choice(&self) -> Result<FolderChoice, String> {
        match &self.state_directory {
            None => Ok(FolderChoice::NotChosen),
            Some(directory) => folder_choice_in_effect(directory),
        }
    }

    fn newest_saved_categories(&self, root: &Path) -> Result<Option<CategoryView>, String> {
        let newest: Option<SavedScan> = self.newest_saved(root)?;
        Ok(newest.and_then(|saved| {
            let CategoryState::Available(rows) = category_state(&saved.result.categories) else {
                return None;
            };
            Some(CategoryView {
                rows,
                root: PathBuf::from(saved.root.display_label()),
                finished_at: system_time(saved.finished_at),
                origin: CategoryOrigin::SavedScan {
                    scan_id: saved.scan_id.to_string(),
                },
                complete: saved.result.coverage == Coverage::Complete
                    && saved.result.completion == ScanCompletion::Finished,
            })
        }))
    }

    fn newest_saved_scan(&self, root: &Path) -> Result<Option<ScanSummary>, String> {
        let newest = self.newest_saved_with_index(root)?;
        Ok(newest.map(|(saved, rows)| indexed_summary(&saved, rows)))
    }

    fn trash_review_directory(&self) -> Option<&Path> {
        self.state_directory.as_deref()
    }

    fn monitoring_directory(&self) -> Option<&Path> {
        self.state_directory.as_deref()
    }

    fn duplicates(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(super::duplicates::DuplicateProgress),
    ) -> Result<super::duplicates::DuplicateReview, String> {
        super::duplicates::detect_live(
            self.state_directory.as_deref(),
            self.active_config(),
            root,
            cancel,
            progress,
        )
    }

    fn default_scan_root(&self) -> Option<PathBuf> {
        let home: PathBuf = PathBuf::from(std::env::var_os("HOME")?);
        (home.is_absolute() && home.is_dir()).then_some(home)
    }

    fn label(&self) -> &'static str {
        "in-process collection"
    }

    fn first_run(&self) -> Arc<dyn super::first_run::FirstRunPort> {
        Arc::new(super::first_run::LiveFirstRunPort::new(
            self.state_directory.clone(),
        ))
    }

    fn actions(&self) -> Arc<dyn crate::actions::ActionPort> {
        Arc::new(crate::actions::live::LivePort::new(
            self.state_directory.clone(),
        ))
    }
}

/// The shortest interval between two progress calls.
// design-lint: allow(the interval of the progress calls of a scan, not motion)
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// The most children that one progress value carries.
const PROGRESS_CHILDREN: usize = 32;

/// Sums the sizes of the direct children of the root and reports progress.
struct ChildObserver<'a> {
    root: PathBuf,
    children: HashMap<OsString, ChildSize>,
    /// The names of `children` in the order of their first insertion.
    order: Vec<OsString>,
    entries: u64,
    logical: u64,
    allocated: u64,
    /// Direct children with neither a logical nor an allocated size.
    unsized_children: u64,
    current: Option<PathBuf>,
    last_report: Option<Instant>,
    progress: &'a dyn Fn(ScanProgress),
    /// The provisional result of the first phase, when the scan gave one.
    provisional: Option<ProvisionalNote>,
}

impl<'a> ChildObserver<'a> {
    fn new(root: &Path, progress: &'a dyn Fn(ScanProgress)) -> Self {
        Self {
            root: root.to_path_buf(),
            children: HashMap::new(),
            order: Vec::new(),
            entries: 0,
            logical: 0,
            allocated: 0,
            unsized_children: 0,
            current: None,
            last_report: None,
            progress,
            provisional: None,
        }
    }

    /// The sized children and the number of direct children with no size.
    fn into_children(self) -> (Vec<ChildSize>, u64) {
        (self.children.into_values().collect(), self.unsized_children)
    }

    /// The direct child that `path` names, keyed by its exact name.
    fn child_key(&self, path: &Path) -> Option<OsString> {
        (path.parent() == Some(self.root.as_path()))
            .then(|| path.file_name().map(OsStr::to_os_string))
            .flatten()
    }

    /// Records `child`; a name seen first joins the end of the order.
    fn record(&mut self, key: OsString, child: ChildSize) {
        if self.children.insert(key.clone(), child).is_none() {
            self.order.push(key);
        }
    }

    /// The at most 32 largest children by allocated size, in first-seen order.
    fn snapshot_children(&self) -> Vec<ChildSize> {
        let mut largest: Vec<(&OsString, u64)> = self
            .children
            .iter()
            .map(|(key, child)| (key, child.allocated))
            .collect();
        if largest.len() > PROGRESS_CHILDREN {
            largest.select_nth_unstable_by(PROGRESS_CHILDREN, |a, b| {
                b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0))
            });
            largest.truncate(PROGRESS_CHILDREN);
        }
        let keep: HashSet<&OsString> = largest.into_iter().map(|entry| entry.0).collect();
        self.order
            .iter()
            .filter(|key| keep.contains(key))
            .filter_map(|key| self.children.get(key).cloned())
            .collect()
    }

    fn report(&mut self) {
        let due: bool = self
            .last_report
            .is_none_or(|last| last.elapsed() >= PROGRESS_INTERVAL);
        if due {
            self.publish();
        }
    }

    fn publish(&mut self) {
        {
            self.last_report = Some(Instant::now());
            (self.progress)(ScanProgress {
                entries: self.entries,
                current_path: self.current.clone(),
                logical: self.logical,
                allocated: self.allocated,
                children: self.snapshot_children(),
                provisional: self.provisional.clone(),
            });
        }
    }
}

impl ScanObserver for ChildObserver<'_> {
    fn directory_opened(&mut self, path: &Path) {
        self.current = Some(path.to_path_buf());
        self.report();
    }

    fn entry_listed(&mut self, _path: &Path) {
        self.entries = self.entries.saturating_add(1);
        self.report();
    }

    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        if !entry.counted_in_totals {
            return;
        }
        let logical: u64 = entry.logical_bytes.map_or(0, Bytes::get);
        let allocated: u64 = entry.allocated_bytes.map_or(0, Bytes::get);
        self.logical = self.logical.saturating_add(logical);
        self.allocated = self.allocated.saturating_add(allocated);
        if entry.kind != EntryKind::Directory
            && let Some(key) = self.child_key(entry.path)
        {
            // A child with no size (a socket, a FIFO) is not a zero-byte
            // child: it is counted as a gap.
            if entry.logical_bytes.is_none() && entry.allocated_bytes.is_none() {
                self.unsized_children = self.unsized_children.saturating_add(1);
                self.report();
                return;
            }
            let child = ChildSize {
                name: key.to_string_lossy().into_owned(),
                path: entry.path.to_path_buf(),
                is_directory: false,
                logical,
                allocated,
                entries: None,
                modified: entry.modified.map(system_time),
                category: None,
                group: None,
            };
            self.record(key, child);
        }
        self.report();
    }

    fn directory_finished(&mut self, directory: &DirectoryRecord<'_>) {
        if let Some(key) = self.child_key(directory.path) {
            let child = ChildSize {
                name: key.to_string_lossy().into_owned(),
                path: directory.path.to_path_buf(),
                is_directory: true,
                logical: directory.logical_bytes.get(),
                allocated: directory.allocated_bytes.get(),
                entries: Some(directory.entries.get()),
                modified: None,
                category: None,
                group: None,
            };
            self.record(key, child);
        }
    }

    /// The first phase of a two-phase scan ended (`SCAN-06`). The folders
    /// above a deferred folder have no record until the end of the scan, so
    /// a direct child of the root among them takes its provisional figures
    /// from the list of the largest directories.
    fn provisional(&mut self, result: &ScanResult) {
        for directory in &result.largest_directories {
            let path: PathBuf = directory.path.to_path_buf();
            if let Some(key) = self.child_key(&path)
                && !self.children.contains_key(&key)
            {
                let child = ChildSize {
                    name: key.to_string_lossy().into_owned(),
                    path,
                    is_directory: true,
                    logical: directory.logical_bytes.get(),
                    allocated: directory.allocated_bytes.get(),
                    entries: Some(directory.entries.get()),
                    modified: directory.modified.map(system_time),
                    category: None,
                    group: None,
                };
                self.record(key, child);
            }
        }
        let open: Vec<PathBuf> = result
            .regions
            .iter()
            .filter(|region| region.cause == RegionCause::Deferred)
            .map(|region| region.path.to_path_buf())
            .collect();
        self.provisional = Some(ProvisionalNote {
            logical: result.totals.logical_bytes.get(),
            allocated: result.totals.allocated_bytes.get(),
            open_count: open.len(),
            open: open.into_iter().take(PROVISIONAL_OPEN_SHOWN).collect(),
        });
        self.publish();
    }
}

/// The directory index of `result` for the window, when the scan kept one.
fn folder_index(root: &Path, result: &ScanResult) -> Option<Arc<FolderIndex>> {
    let summary = result.directory_index?;
    let rows: Vec<FolderRow> = result
        .index
        .iter()
        .map(|directory| FolderRow {
            parent: directory.parent,
            name: directory.name.clone(),
            logical: directory.logical_bytes.get(),
            allocated: directory.allocated_bytes.get(),
            entries: directory.entries.get(),
            file_logical: directory.file_logical_bytes.get(),
            file_allocated: directory.file_allocated_bytes.get(),
            files: directory.files.get(),
            subdirectories: directory.subdirectories.get(),
            modified: directory.modified.map(system_time),
            category: directory.category,
            partial: directory.partial,
        })
        .collect();
    Some(Arc::new(FolderIndex::new(
        root.to_path_buf(),
        rows,
        summary.limit,
        summary.omitted.get(),
    )))
}

/// The directory index of a saved scan from the rows of the catalog store.
fn saved_folder_index(
    root: &Path,
    saved: &SavedScan,
    rows: Vec<DirectoryRow>,
) -> Option<Arc<FolderIndex>> {
    let summary = saved.result.directory_index?;
    // A record that the size limit of the store saved with no index.
    if rows.is_empty() {
        return None;
    }
    let rows: Vec<FolderRow> = rows
        .into_iter()
        .map(|row| FolderRow {
            parent: row.parent,
            name: row.name,
            logical: row.logical_bytes.get(),
            allocated: row.allocated_bytes.get(),
            entries: row.entries.get(),
            file_logical: row.file_logical_bytes.get(),
            file_allocated: row.file_allocated_bytes.get(),
            files: row.files.get(),
            subdirectories: row.subdirectories.get(),
            modified: row.modified.map(system_time),
            category: row.category.as_deref().and_then(|id| {
                StorageCategory::ALL
                    .into_iter()
                    .find(|category| category.id() == id)
            }),
            partial: row.partial,
        })
        .collect();
    Some(Arc::new(FolderIndex::new(
        root.to_path_buf(),
        rows,
        summary.limit,
        summary.omitted.get(),
    )))
}

/// Gives `summary` its index, and the entry count, the time, and the
/// category of each child folder that the index has.
pub(crate) fn attach_index(summary: &mut ScanSummary, index: Option<Arc<FolderIndex>>) {
    let Some(index) = index else {
        return;
    };
    let from_index: Vec<ChildSize> = index.children_of(0);
    let by_path: HashMap<&Path, &ChildSize> = from_index
        .iter()
        .filter(|indexed| indexed.group.is_none())
        .map(|indexed| (indexed.path.as_path(), indexed))
        .collect();
    for child in &mut summary.children {
        if let Some(indexed) = by_path.get(child.path.as_path()) {
            child.entries = indexed.entries;
            child.modified = indexed.modified;
            child.category = indexed.category;
        }
    }
    summary.index = Some(index);
    summary.index_position = Some(0);
}

const fn cause_text(cause: RegionCause) -> &'static str {
    match cause {
        RegionCause::PermissionDenied => "permission denied",
        RegionCause::ConsentRequired => "needs Full Disk Access",
        RegionCause::LeftOut => "left out by your choice of guarded folders",
        RegionCause::ReadFailed => "read failed",
        RegionCause::ResourceLimit => "resource limit",
        RegionCause::NotHydrated => "not downloaded",
        RegionCause::Disappeared => "disappeared",
        RegionCause::IdentityChanged => "replaced during the scan",
        RegionCause::InconsistentMetadata => "inconsistent metadata",
        RegionCause::DepthLimit => "below the depth limit",
        RegionCause::EntryLimit => "entry limit reached",
        RegionCause::Cancelled => "cancelled",
        RegionCause::Deadline => "time limit reached",
        RegionCause::HardLinkLimit => "hard-link limit",
        RegionCause::Overflow => "total too large",
        RegionCause::Deferred => "measured in the second phase",
    }
}

/// The summary of the saved scan `saved` of `root` as the result of the
/// folder chart, for a record with no index rows: the children are the
/// directories and the files of its lists of the largest items whose parent
/// is the root.
pub(super) fn indexed_summary(saved: &SavedScan, rows: Vec<DirectoryRow>) -> ScanSummary {
    let root = saved.root.to_path_buf();
    let mut summary = saved_summary(&root, saved);
    if let Some(index) = saved_folder_index(&root, saved, rows) {
        summary.children = index.children_of(0);
        summary.index = Some(index);
        summary.index_position = Some(0);
    }
    summary
}

fn saved_summary(root: &Path, saved: &SavedScan) -> ScanSummary {
    let child_of_root = |path: &LosslessPath| -> Option<PathBuf> {
        let path: PathBuf = path.to_path_buf();
        (path.parent() == Some(root)).then_some(path)
    };
    let name_of = |path: &Path| -> String {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    let directories = saved
        .result
        .largest_directories
        .iter()
        .filter_map(|directory| {
            let path: PathBuf = child_of_root(&directory.path)?;
            Some(ChildSize {
                name: name_of(&path),
                path,
                is_directory: true,
                logical: directory.logical_bytes.get(),
                allocated: directory.allocated_bytes.get(),
                entries: None,
                modified: None,
                category: None,
                group: None,
            })
        });
    let files = saved.result.largest_files.iter().filter_map(|file| {
        let path: PathBuf = child_of_root(&file.path)?;
        Some(ChildSize {
            name: name_of(&path),
            path,
            is_directory: false,
            logical: file.logical_bytes.get(),
            allocated: file.allocated_bytes.get(),
            entries: None,
            modified: None,
            category: None,
            group: None,
        })
    });
    let children: Vec<ChildSize> = directories.chain(files).collect();
    let mut summary: ScanSummary = summarize(root, &saved.result, children, 0);
    summary.finished_at = system_time(saved.finished_at);
    summary.elapsed = summary
        .finished_at
        .duration_since(system_time(saved.started_at))
        .ok();
    summary.scan_id = Some(saved.scan_id.to_string());
    summary.saved = true;
    summary
}

fn large_file(file: &LargeFile) -> LargeItem {
    LargeItem {
        label: file.label.map(ItemLabel::display_name),
        ..large_item(
            &file.path,
            (file.logical_bytes.get(), file.allocated_bytes.get()),
            file.modified,
            Some(file.kind.id()),
        )
    }
}

fn scan_elapsed(result: &ScanResult) -> Option<Duration> {
    match (result.started.wall, result.finished.wall) {
        (Some(start), Some(end)) => system_time(end).duration_since(system_time(start)).ok(),
        _ => result.elapsed.map(Duration::from),
    }
}

fn summarize(
    root: &Path,
    result: &ScanResult,
    children: Vec<ChildSize>,
    unsized_children: u64,
) -> ScanSummary {
    let mut counts: Vec<(RegionCause, usize)> = Vec::new();
    for region in &result.regions {
        match counts.iter_mut().find(|(cause, _)| *cause == region.cause) {
            Some((_, count)) => *count += 1,
            None => counts.push((region.cause, 1)),
        }
    }
    let mut gaps: Vec<GapRow> = counts
        .into_iter()
        .map(|(cause, count)| GapRow {
            cause_text: cause_text(cause).to_owned(),
            count,
            needs_full_disk_access: cause == RegionCause::ConsentRequired,
        })
        .collect();
    let omitted: u64 = result.regions_omitted.get();
    if omitted > 0 {
        gaps.push(GapRow {
            cause_text: "other regions not listed".to_owned(),
            count: usize::try_from(omitted).unwrap_or(usize::MAX),
            needs_full_disk_access: false,
        });
    }
    if unsized_children > 0 {
        gaps.push(GapRow {
            cause_text: "size not known".to_owned(),
            count: usize::try_from(unsized_children).unwrap_or(usize::MAX),
            needs_full_disk_access: false,
        });
    }
    let ended: ScanEnd = match result.completion {
        ScanCompletion::Finished => ScanEnd::Finished,
        ScanCompletion::Cancelled => ScanEnd::Cancelled,
        ScanCompletion::EntryLimitReached | ScanCompletion::DeadlineReached => {
            ScanEnd::LimitReached
        }
    };
    ScanSummary {
        root_identity: Some((
            result.volume.root_object,
            result
                .volume
                .identity
                .as_ref()
                .map(|volume| volume.volume_id.clone()),
        )),
        root: root.to_path_buf(),
        children,
        total_logical: result.totals.logical_bytes.get(),
        total_allocated: result.totals.allocated_bytes.get(),
        entries_examined: result.entries_examined.get(),
        complete: result.coverage == Coverage::Complete && ended == ScanEnd::Finished,
        ended,
        gaps,
        elapsed: scan_elapsed(result),
        finished_at: result
            .finished
            .wall
            .map_or_else(SystemTime::now, system_time),
        categories: category_state(&result.categories),
        largest_files: result.largest_files.iter().map(large_file).collect(),
        largest_directories: result
            .largest_directories
            .iter()
            .map(|directory| {
                large_item(
                    &directory.path,
                    (
                        directory.logical_bytes.get(),
                        directory.allocated_bytes.get(),
                    ),
                    directory.modified,
                    None,
                )
            })
            .collect(),
        kinds: result.kinds.totals().map(|totals| {
            totals
                .iter()
                .map(|total| KindRow {
                    kind: total.kind,
                    logical: total.logical_bytes.get(),
                    allocated: total.allocated_bytes.get(),
                    files: total.files.get(),
                    largest: total.largest.iter().map(large_file).collect(),
                    omitted: total.largest_omitted.get(),
                })
                .collect()
        }),
        scan_id: None,
        save_problem: None,
        saved: false,
        index: None,
        index_position: None,
        stale: std::collections::BTreeSet::new(),
        remeasured: std::collections::BTreeSet::new(),
    }
}

/// Three status intervals of the agent (the agent rewrites its status
/// record at least every 30 s: `status_interval` in `svalnir-agent`
/// `main.rs`).
pub const STATUS_FRESH: Duration = Duration::from_secs(90);

/// Reads the status record of the agent through the read-only journal. The
/// coordinator lock is not read: a lock probe can make a starting agent exit.
/// The agent state and the agent version of the status record.
fn agent_state(journal_file: &Path) -> (AgentState, Option<String>) {
    let journal = match observe::open_existing_journal_read_only(journal_file) {
        Ok(Some(journal)) => journal,
        Ok(None) => return (AgentState::NoJournal, None),
        Err(error) => {
            return (
                AgentState::Unknown(format!("the journal cannot be read: {error}")),
                None,
            );
        }
    };
    match journal.agent_record::<AgentStatus>(AgentRecord::Status) {
        Ok(None) => (AgentState::NoRecord, None),
        Ok(Some(stored)) => (
            agent_state_from_status(
                stored.record.state,
                system_time(stored.record.written_at),
                SystemTime::now(),
            ),
            Some(stored.record.agent_version),
        ),
        Err(error) => (
            AgentState::Unknown(format!("the status record cannot be read: {error}")),
            None,
        ),
    }
}

/// Classifies the status record. A record whose run state is `stopped` is
/// [`AgentState::Stopped`] at once, whatever its age. Any other record is
/// classified by its age: a record dated ahead of `now` by at most
/// `STATUS_FRESH` is clock skew and counts as fresh; a record dated further
/// ahead is not trusted.
fn agent_state_from_status(run: RunState, written: SystemTime, now: SystemTime) -> AgentState {
    if run == RunState::Stopped {
        return AgentState::Stopped { at: written };
    }
    match now.duration_since(written) {
        Ok(age) if age < STATUS_FRESH => AgentState::Reporting { since: written },
        Ok(_) => AgentState::Silent { last: written },
        Err(ahead) if ahead.duration() <= STATUS_FRESH => AgentState::Reporting { since: written },
        Err(_) => {
            AgentState::Unknown("the status record of the agent is dated in the future".to_owned())
        }
    }
}

fn guard_rows(state: &AuthorityState, now: WallTime) -> Vec<GuardRow> {
    observe::guard_standings(state, now)
        .into_iter()
        .map(|(policy, standing)| live_records::live_guard(state, policy, standing))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber};

    #[test]
    fn status_age_classification() {
        let now: SystemTime = UNIX_EPOCH + Duration::from_secs(10_000_000);
        let at = |back: u64| now - Duration::from_secs(back);
        let running = RunState::Running;
        assert!(matches!(
            agent_state_from_status(running, at(10), now),
            AgentState::Reporting { .. }
        ));
        assert!(matches!(
            agent_state_from_status(running, at(120), now),
            AgentState::Silent { .. }
        ));
        assert!(matches!(
            agent_state_from_status(running, now + Duration::from_secs(30), now),
            AgentState::Reporting { .. }
        ));
        assert!(matches!(
            agent_state_from_status(running, now + Duration::from_hours(24), now),
            AgentState::Unknown(_)
        ));
    }

    /// Regression for D-11: a fresh record of a clean stop showed "Agent
    /// reporting" for up to `STATUS_FRESH`.
    #[test]
    fn a_stopped_status_record_is_stopped_whatever_its_age() {
        let now: SystemTime = UNIX_EPOCH + Duration::from_secs(10_000_000);
        for written in [
            now - Duration::from_secs(1),
            now - Duration::from_secs(600),
            now + Duration::from_secs(30),
        ] {
            assert_eq!(
                agent_state_from_status(RunState::Stopped, written, now),
                AgentState::Stopped { at: written }
            );
        }
        for run in [RunState::Starting, RunState::Stopping] {
            assert!(matches!(
                agent_state_from_status(run, now - Duration::from_secs(1), now),
                AgentState::Reporting { .. }
            ));
        }
        let stopped = AgentState::Stopped { at: now };
        assert_eq!(stopped.label(), "stopped");
        assert!(stopped.is_absent());
    }

    fn record(
        path: &Path,
        kind: EntryKind,
        logical: Option<u64>,
        allocated: Option<u64>,
    ) -> EntryRecord<'_> {
        EntryRecord {
            path,
            kind,
            depth: 1,
            logical_bytes: logical.map(Bytes::new),
            allocated_bytes: allocated.map(Bytes::new),
            link_count: 1,
            object: FileObjectEvidence {
                device: DeviceNumber::new(1),
                inode: InodeNumber::new(1),
            },
            counted_in_totals: true,
            owner: svalnir_core::process::Uid::new(0),
            modified: None,
            changed: None,
        }
    }

    #[test]
    fn progress_keeps_the_largest_children_in_observation_order() {
        let root = Path::new("/r");
        let mut observer = ChildObserver::new(root, &|_| {});
        for n in (0..80).rev() {
            let path = root.join(n.to_string());
            observer.entry_measured(&record(&path, EntryKind::File, Some(n), Some(n)));
        }
        let sizes: Vec<u64> = observer
            .snapshot_children()
            .iter()
            .map(|row| row.allocated)
            .collect();
        assert_eq!(sizes, (48..80).rev().collect::<Vec<_>>());
    }

    #[test]
    fn a_child_with_no_size_is_a_gap_and_not_a_zero_byte_child() {
        let progress = |_: ScanProgress| {};
        let root = Path::new("/r");
        let mut observer = ChildObserver::new(root, &progress);
        let socket = PathBuf::from("/r/socket");
        let file = PathBuf::from("/r/file");
        observer.entry_measured(&record(&socket, EntryKind::Other, None, None));
        observer.entry_measured(&record(&file, EntryKind::File, Some(10), Some(4096)));
        let (children, unsized_children) = observer.into_children();
        assert_eq!(unsized_children, 1);
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name, "file");
    }
}

#[cfg(test)]
mod saved_scan_tests {
    //! `SCAN-09`: the newest saved scan of a root as the result of the
    //! folder chart, from a catalog store in a temporary state directory.

    use super::*;
    use svalnir_agent::scan::{
        CancellationToken, NoObserver, SCAN_RESULT_SCHEMA_VERSION, ScanLimits, ScanRequest,
    };
    use svalnir_agent::store::{ScanRecord, StoreOptions};
    use svalnir_core::id::ScanId;

    fn save(state: &Path, root: &Path, id: &str, finished: i64, version: u32) {
        save_scan(state, root, id, finished, version, false);
    }

    fn save_scan(state: &Path, root: &Path, id: &str, finished: i64, version: u32, index: bool) {
        let request = ScanRequest {
            scan_id: ScanId::new(id).unwrap(),
            root: LosslessPath::from_path(root).unwrap(),
            limits: ScanLimits {
                max_indexed_directories: if index { MAX_INDEXED_DIRECTORIES } else { 0 },
                ..ScanLimits::default()
            },
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        };
        let mut result: ScanResult = run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        result.schema_version = version;
        let finished_at: WallTime = WallTime::from_unix(finished, 0).unwrap();
        let mut record: ScanRecord =
            svalnir_agent::client::storage::scan_record(&result, finished_at).unwrap();
        record.started_at = WallTime::from_unix(finished - 1, 0).unwrap();
        record.finished_at = finished_at;
        let mut store: Store =
            Store::open(&state.join(CATALOG_FILE), &StoreOptions::default()).unwrap();
        if index {
            svalnir_agent::client::storage::insert_with_index(
                &mut store,
                &record,
                &svalnir_agent::client::storage::index_rows(&result),
            )
            .unwrap();
        } else {
            store.insert_scan(&record).unwrap();
        }
    }

    #[test]
    fn growth_windows_read_the_existing_catalog_and_need_two_measurements() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join(CATALOG_FILE);
        let source = LiveSource::new(Some(state.path().to_path_buf()));
        assert_eq!(source.rule_growth(7).unwrap().len(), 0);
        assert!(!path.exists());
        let mut store = Store::open(&path, &StoreOptions::default()).unwrap();
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        for (age, size) in [(15, 10), (3, 20), (0, 30)] {
            let total = svalnir_agent::store::RuleTotal {
                comparison_key: Some("fixture".to_owned()),
                rule_id: "a".to_owned(),
                unit_bytes: size,
                units: 1,
                complete: true,
            };
            assert!(
                store
                    .record_rule_totals(
                        now - age * 86_400,
                        svalnir_agent::store::InspectionSource::Manual,
                        &[total]
                    )
                    .unwrap()
            );
        }
        assert_eq!(source.rule_growth(1).unwrap().len(), 0);
        assert_eq!(source.rule_growth(7).unwrap()[0].growth_bytes, 10);
        assert_eq!(source.rule_growth(30).unwrap()[0].growth_bytes, 20);
    }

    fn tree() -> (tempfile::TempDir, PathBuf) {
        let tree = tempfile::tempdir().unwrap();
        let root: PathBuf = std::fs::canonicalize(tree.path()).unwrap();
        std::fs::create_dir_all(root.join("big/inner")).unwrap();
        std::fs::write(root.join("big/inner/data.bin"), vec![1_u8; 300_000]).unwrap();
        std::fs::create_dir(root.join("small")).unwrap();
        std::fs::write(root.join("small/note.txt"), b"note").unwrap();
        std::fs::write(root.join("file.bin"), vec![2_u8; 200_000]).unwrap();
        std::fs::write(root.join("tiny.txt"), b"tiny").unwrap();
        (tree, root)
    }

    #[gpui_kit::test]
    fn storage_compares_and_opens_two_real_saved_scans(cx: &mut gpui_kit::TestAppContext) {
        use crate::{
            app::open_main_window,
            data::fixture::{FixtureScenario, FixtureSource},
            shell::nav,
        };
        use gpui_kit::{AppContext as _, Bounds, Point, px, size, test::TestWindowExt as _};
        let state = tempfile::tempdir().unwrap();
        let (folder, root) = tree();
        save_scan(
            state.path(),
            &root,
            "early",
            1000,
            SCAN_RESULT_SCHEMA_VERSION,
            true,
        );
        std::fs::write(root.join("big/extra"), vec![7_u8; 600_000]).unwrap();
        save_scan(
            state.path(),
            &root,
            "later",
            2000,
            SCAN_RESULT_SCHEMA_VERSION,
            true,
        );
        drop(folder);
        let mut source = FixtureSource::new(FixtureScenario::Healthy);
        source.monitoring = Some(state.path().to_owned());
        cx.update(gpui_kit::init);
        cx.update(nav::bind_keys);
        let (handle, _view) = cx.update(|cx| {
            open_main_window(
                Bounds::new(Point::default(), size(px(1120.0), px(1800.0))),
                Arc::new(source),
                None,
                cx,
            )
            .unwrap()
        });
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
            .unwrap();
        cx.run_until_parked();
        let click = |id: &str, cx: &mut gpui_kit::TestAppContext| {
            cx.update_window(handle, |_, window, cx| {
                window.render_frame(cx);
                window.click(id.to_owned(), cx);
            })
            .unwrap();
            cx.run_until_parked();
        };
        click("snapshot-toggle", cx);
        click("snapshot-compare-0", cx);
        click("snapshot-compare-1", cx);
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            let change = window.try_find("snapshot-change-1".to_owned()).unwrap();
            assert!(change.label().unwrap().contains("Allocated space"));
            assert!(change.label().unwrap().contains('+'));
            let logical = window.try_find("snapshot-change-2".to_owned()).unwrap();
            assert!(logical.label().unwrap().starts_with("Logical size"));
            assert!(logical.label().unwrap().contains('→'));
        })
        .unwrap();
        click("snapshot-open-1", cx);
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            let label = window.try_find("storage-saved-scan".to_owned()).unwrap();
            assert!(label.label().unwrap().contains("Saved scan early"));
        })
        .unwrap();
    }

    #[test]
    fn history_opens_and_compares_indexed_scans_after_the_folder_is_gone() {
        use crate::data::store::archive;
        use svalnir_agent::client::scan_compare::{ChildChanges, ComparisonOutcome};
        let state = tempfile::tempdir().unwrap();
        let (folder, root) = tree();
        let key = LosslessPath::from_path(&root).unwrap();
        assert_eq!(archive::page(state.path(), None, 0).unwrap(), []);
        assert!(!state.path().join(CATALOG_FILE).exists());
        save_scan(
            state.path(),
            &root,
            "first",
            1000,
            SCAN_RESULT_SCHEMA_VERSION,
            true,
        );
        std::fs::write(root.join("big/new"), vec![3_u8; 120_000]).unwrap();
        save_scan(
            state.path(),
            &root,
            "last",
            2000,
            SCAN_RESULT_SCHEMA_VERSION,
            true,
        );
        drop(folder);
        let rows = archive::page(state.path(), Some(&key), 0).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            archive::page(state.path(), Some(&key), 1).unwrap(),
            rows[1..]
        );
        let shown = archive::open(state.path(), &rows[1].scan_id).unwrap();
        assert_eq!(shown.scan_id.as_deref(), Some("first"));
        assert!(shown.saved && shown.index.is_some());
        let result = archive::compare(state.path(), &rows[0], &rows[1]).unwrap();
        assert_eq!(result.before.unwrap().scan_id, rows[1].scan_id);
        let ComparisonOutcome::Comparable {
            totals, children, ..
        } = result.outcome
        else {
            panic!("scans must compare")
        };
        assert_eq!(totals.change.logical_bytes.get(), 120_000);
        let ChildChanges::Available { rows, .. } = *children else {
            panic!("missing child changes")
        };
        assert!(rows.iter().any(|row| row.name.as_bytes() == b"big"
            && row.change.as_ref().unwrap().logical_bytes.get() == 120_000));
        assert!(archive::open(state.path(), &ScanId::new("missing").unwrap()).is_err());
    }

    #[test]
    fn the_newest_saved_scan_with_an_index_gives_each_direct_child_of_the_root() {
        let state = tempfile::tempdir().unwrap();
        let (_tree, root) = tree();
        save_scan(
            state.path(),
            &root,
            "scan_indexed",
            1_800_000_000,
            SCAN_RESULT_SCHEMA_VERSION,
            true,
        );
        let source = LiveSource::new(Some(state.path().to_path_buf()));
        let summary: ScanSummary = source.newest_saved_scan(&root).unwrap().unwrap();
        assert!(summary.saved);
        assert_eq!(summary.index_position, Some(0));
        assert!(summary.index.is_some());
        let mut names: Vec<(&str, bool)> = summary
            .children
            .iter()
            .map(|child| (child.name.as_str(), child.is_directory))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                ("Files in this folder (2)", false),
                ("big", true),
                ("small", true)
            ]
        );
        let files = summary
            .children
            .iter()
            .find(|child| child.group.is_some())
            .unwrap();
        assert_eq!(files.logical, 200_004);
        let small = summary
            .children
            .iter()
            .find(|child| child.name == "small")
            .unwrap();
        assert_eq!(small.logical, 4);
        assert_eq!(small.entries, Some(1));
    }

    #[test]
    fn a_cancelled_scan_of_the_window_saves_nothing() {
        let state = tempfile::tempdir().unwrap();
        let (_tree, root) = tree();
        let source = LiveSource::new(Some(state.path().to_path_buf()));
        let cancel = CancellationToken::new();
        cancel.cancel();
        let summary: ScanSummary = source.scan(&root, &cancel, &|_| {}).unwrap();
        assert_eq!(summary.ended, ScanEnd::Cancelled);
        assert_eq!(summary.scan_id, None);
        assert_eq!(summary.save_problem, None);
        assert!(!state.path().join(CATALOG_FILE).exists());
        assert_eq!(source.newest_saved_scan(&root).unwrap(), None);
    }

    #[test]
    fn the_newest_saved_scan_with_no_index_gives_its_named_children() {
        let state = tempfile::tempdir().unwrap();
        let (_tree, root) = tree();
        let source = LiveSource::new(Some(state.path().to_path_buf()));

        // No store: no saved scan, and the source makes no store.
        assert_eq!(source.newest_saved_scan(&root).unwrap(), None);
        assert!(!state.path().join(CATALOG_FILE).exists());

        save(
            state.path(),
            &root,
            "scan_kept",
            1_800_000_000,
            SCAN_RESULT_SCHEMA_VERSION,
        );
        // A newer record of another schema version is not read.
        save(
            state.path(),
            &root,
            "scan_other_version",
            1_800_000_100,
            SCAN_RESULT_SCHEMA_VERSION - 1,
        );
        let summary: ScanSummary = source.newest_saved_scan(&root).unwrap().unwrap();
        assert!(summary.saved);
        assert_eq!(summary.scan_id.as_deref(), Some("scan_kept"));
        assert_eq!(
            summary.finished_at,
            SystemTime::UNIX_EPOCH + Duration::from_hours(500_000)
        );
        let mut names: Vec<(&str, bool)> = summary
            .children
            .iter()
            .map(|child| (child.name.as_str(), child.is_directory))
            .collect();
        names.sort_unstable();
        // `big/inner` is not a direct child, so it is not a segment.
        assert_eq!(
            names,
            vec![
                ("big", true),
                ("file.bin", false),
                ("small", true),
                ("tiny.txt", false)
            ]
        );
        let big = summary
            .children
            .iter()
            .find(|child| child.name == "big")
            .unwrap();
        assert!(big.allocated >= 300_000, "{big:?}");
        assert!(
            summary
                .children
                .iter()
                .map(|child| child.allocated)
                .sum::<u64>()
                <= summary.total_allocated
        );
    }
}
