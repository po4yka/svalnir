//! The data layer: snapshot types, the sources, and the model that polls them.

pub mod app_storage;
pub mod duplicates;
pub mod first_run;
pub mod fixture;
mod fixture_records;
pub mod folder_index;
pub mod live;
pub(crate) mod live_records;
pub mod model;
pub mod records;
pub mod sessions;
pub mod store;

use crate::actions::{
    ActionPort,
    fixture::{ActionScript, FixturePort},
};
use model::{
    AgentSnapshot, CategoryView, ChildSize, HostSnapshot, ScanProgress, ScanSummary,
    ServiceSnapshot, TrashSnapshot,
};
use records::{
    AutomationSnapshot, ControllerSnapshot, DiagnosticsSnapshot, HistorySnapshot, MemorySnapshot,
    ProcessesSnapshot,
};
use std::{
    fmt::Debug,
    path::{Path, PathBuf},
    sync::Arc,
};
use svalnir_agent::{client::storage::FolderChoice, scan::CancellationToken};

/// A source of snapshots. The methods can block; the model calls them only
/// from a background thread.
/// The most names that the new measurement of one child after an operation
/// examines (`STOR-14`). A larger child stays partial.
pub const REMEASURE_MAX_ENTRIES: u64 = 2_000_000;

pub trait DataSource: Send + Sync + Debug {
    /// Reads the host.
    ///
    /// # Errors
    ///
    /// Returns the reason when no reading is possible at all.
    fn host(&self) -> Result<HostSnapshot, String>;

    /// Reads the agent state.
    fn agent(&self) -> AgentSnapshot;

    /// Reads the guards and the latest operation from the journal.
    fn service(&self) -> ServiceSnapshot;

    /// Reads the memory quantities of the host.
    ///
    /// # Errors
    ///
    /// Returns the reason when no reading is possible at all.
    fn memory(&self) -> Result<MemorySnapshot, String>;

    /// Reads the processes of the current user and their application
    /// groups. The read examines each process of the host one time.
    ///
    /// # Errors
    ///
    /// Returns the reason when no reading is possible at all.
    fn processes(&self) -> Result<ProcessesSnapshot, String>;

    /// Reads the coding-agent sessions of the current user: one session
    /// snapshot with the marker names of each process, the attribution, and
    /// the session record of each open session (`SES-07`). The read keeps
    /// no environment string and no value.
    ///
    /// # Errors
    ///
    /// Returns the reason when no reading is possible at all.
    fn sessions(&self) -> Result<sessions::SessionsSnapshot, String> {
        Err("this source has no session reading".to_owned())
    }

    /// Reads the authority record of the journal: the revision, the guards
    /// with their grants, and the pause.
    fn automation(&self) -> AutomationSnapshot;

    /// Reads the controller record of the agent: the application budgets,
    /// the cooldowns, and the usage of each open incident, with the age of
    /// the status record.
    fn controller(&self) -> ControllerSnapshot;

    /// Reads the latest operations of the journal.
    fn history(&self) -> HistorySnapshot;

    /// Runs the capability probes of this process and reads the records of
    /// the service. The live source starts `csrutil status`, so the model
    /// calls this only when the Diagnostics screen asks for it.
    fn diagnostics(&self) -> DiagnosticsSnapshot;

    /// Scans the direct children of `root` and reads sizes only. `progress`
    /// is called while the scan runs.
    ///
    /// # Errors
    ///
    /// Returns the reason when the scan cannot run.
    fn scan(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String>;

    /// Measures one child of a shown scan again after an operation
    /// (`STOR-14`): a bounded scan of `path` alone, with at most
    /// [`REMEASURE_MAX_ENTRIES`] names. `Ok(None)` when the child is gone.
    ///
    /// # Errors
    ///
    /// Returns the reason when the measurement cannot run.
    fn measure_child(
        &self,
        path: &Path,
        cancel: &CancellationToken,
    ) -> Result<Option<ChildSize>, String> {
        let _ = (path, cancel);
        Err("not measured".to_owned())
    }

    /// Reads the Trash of the user with a bound (`docs/RESOURCE_MODEL.md`
    /// section 7, "Trash reading"). The read opens no consent-gated folder
    /// without Full Disk Access.
    ///
    /// # Errors
    ///
    /// Returns the reason when no reading is possible at all.
    fn trash(&self) -> Result<TrashSnapshot, String> {
        Err("not read".to_owned())
    }

    fn duplicates(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(duplicates::DuplicateProgress),
    ) -> Result<duplicates::DuplicateReview, String> {
        let _ = (root, cancel, progress);
        Err("this source finds no duplicates".to_owned())
    }

    fn warning_forecast(&self) -> Result<svalnir_agent::capacity::ThresholdForecast, String> {
        Err("No capacity history from this source.".to_owned())
    }

    fn rule_growth(&self, _days: u32) -> Result<Vec<svalnir_agent::store::RuleGrowth>, String> {
        Ok(Vec::new())
    }

    /// The root that the Storage screen offers first.
    fn default_scan_root(&self) -> Option<PathBuf>;

    /// The choice of the guarded folders of the configuration in effect
    /// (`[scan].guarded_folders`). The default is a choice that opens no
    /// guarded folder.
    ///
    /// # Errors
    ///
    /// Returns the reason when the configuration in effect cannot be read.
    fn folder_choice(&self) -> Result<FolderChoice, String> {
        Ok(FolderChoice::Chosen(Vec::new()))
    }

    /// The storage categories of the newest saved scan of `root` in the
    /// catalog store, with the time at which the scan finished. `None`
    /// when no saved scan of the root has categories. The source never
    /// creates the store.
    ///
    /// # Errors
    ///
    /// Returns the reason when the store exists and cannot be read.
    fn newest_saved_categories(&self, _root: &Path) -> Result<Option<CategoryView>, String> {
        Ok(None)
    }

    /// The newest saved scan of `root` in the catalog store, as the result
    /// of the folder chart ([`ScanSummary::saved`]). A saved scan of another
    /// schema version is not read. `None` when the store has no saved scan
    /// of the root. The source never creates the store.
    ///
    /// # Errors
    ///
    /// Returns the reason when the store exists and cannot be read.
    fn newest_saved_scan(&self, _root: &Path) -> Result<Option<ScanSummary>, String> {
        Ok(None)
    }

    fn trash_review_directory(&self) -> Option<&Path> {
        None
    }

    fn monitoring_directory(&self) -> Option<&Path> {
        None
    }

    fn application_storage(&self) -> Result<app_storage::AppStorageSnapshot, String> {
        Err("not read".to_owned())
    }

    /// The label of the source for the status line.
    fn label(&self) -> &'static str;

    /// The name of the fixture scenario, when the source is a fixture.
    fn fixture_name(&self) -> Option<&'static str> {
        None
    }

    /// The port of the first-run view. The default has each step done, so
    /// the view never replaces Overview.
    fn first_run(&self) -> Arc<dyn first_run::FirstRunPort> {
        Arc::new(first_run::DonePort)
    }

    /// The path of the state-changing actions for this source. The default
    /// path changes nothing and gives "no agent" for each action.
    fn actions(&self) -> Arc<dyn ActionPort> {
        Arc::new(FixturePort::new(
            fixture::FixtureScenario::Healthy,
            ActionScript::Unavailable,
        ))
    }
}
