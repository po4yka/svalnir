//! Immutable, presentation-neutral snapshots that the views read.
//!
//! The types hold no GPUI types. A failed query is never a zero: it is
//! [`Measured::Unavailable`] with a reason.

use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use svalnir_core::storage::{PersonalKind, StorageCategory};

pub use super::folder_index::FolderIndex;

use svalnir_core::{action::OperationState, grant::GuardStanding};

/// One measured value, or the reason that there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Measured<T> {
    /// The measurement succeeded. A zero is a measured zero.
    Value(T),
    /// The measurement has no value; the text is the reason.
    Unavailable(String),
}

impl<T> Measured<T> {
    /// The value, when there is one.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }
}

/// The most host samples that the model keeps.
pub const HISTORY_MAX: usize = 180;

/// The few values of one host reading that the Overview charts over time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSample {
    /// When the reading was taken.
    pub at: SystemTime,
    /// The memory pressure.
    pub pressure: Measured<PressureLevel>,
    /// The used swap.
    pub swap_used: Measured<u64>,
    /// The available capacity of the startup volume.
    pub disk_available: Measured<u64>,
    /// The used capacity of the startup volume: total minus available.
    pub disk_used: Measured<u64>,
    /// The offset of the local time from UTC at the reading, in seconds
    /// east. `None` when it is not known; the time then shows as UTC.
    pub utc_offset: Option<i32>,
}

impl HostSample {
    /// The sample of a host reading.
    #[must_use]
    pub fn of(host: &HostSnapshot) -> Self {
        Self {
            at: host.captured_at,
            pressure: host.pressure.clone(),
            swap_used: host.swap_used.clone(),
            disk_available: host.disk_available.clone(),
            disk_used: crate::ui::data_state::used_capacity(&host.disk_total, &host.disk_available),
            utc_offset: host.utc_offset,
        }
    }
}

/// Appends `sample` and drops the oldest ones beyond `max`.
pub fn push_bounded(
    history: &mut std::collections::VecDeque<HostSample>,
    sample: HostSample,
    max: usize,
) {
    history.push_back(sample);
    while history.len() > max {
        history.pop_front();
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;

    #[test]
    fn history_keeps_the_newest_samples_within_the_bound() {
        let mut history = std::collections::VecDeque::new();
        for n in 0..5_u64 {
            let sample = HostSample {
                at: SystemTime::UNIX_EPOCH,
                pressure: Measured::Value(PressureLevel::Normal),
                swap_used: Measured::Value(n),
                disk_available: Measured::Unavailable("x".into()),
                disk_used: Measured::Unavailable("x".into()),
                utc_offset: None,
            };
            push_bounded(&mut history, sample, 3);
        }
        assert_eq!(history.len(), 3);
        assert_eq!(
            history.front().map(|s| s.swap_used.clone()),
            Some(Measured::Value(2))
        );
    }
}

/// The memory pressure level of the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureLevel {
    /// No memory pressure.
    Normal,
    /// The system reports a warning.
    Warning,
    /// The system reports critical pressure.
    Critical,
}

impl PressureLevel {
    /// The label of the level.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

/// One reading of the host. Sizes are bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSnapshot {
    /// When the reading was taken.
    pub captured_at: SystemTime,
    /// The offset of the local time from UTC at the reading, in seconds
    /// east. `None` when it is not known.
    pub utc_offset: Option<i32>,
    /// The mount point of the startup data volume, when it is known.
    pub volume_name: Option<String>,
    /// The capacity of the volume.
    pub disk_total: Measured<u64>,
    /// The available capacity, the baseline policy input.
    pub disk_available: Measured<u64>,
    /// The free capacity.
    pub disk_free: Measured<u64>,
    /// The memory pressure.
    pub pressure: Measured<PressureLevel>,
    /// The physical memory.
    pub memory_total: Measured<u64>,
    /// The used swap.
    pub swap_used: Measured<u64>,
    /// The allocated swap.
    pub swap_total: Measured<u64>,
    /// The label of the source: "in-process collection" or "fixture".
    pub source: &'static str,
}

/// One Trash reading of the user (`docs/RESOURCE_MODEL.md` section 7,
/// "Trash reading"). Its figures are labeled "in Trash": allocated storage,
/// not reclaimed capacity and not a reclaim estimate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashSnapshot {
    /// When the reading finished.
    pub captured_at: SystemTime,
    /// The reading of each location.
    pub report: svalnir_agent::capacity::TrashReport,
}

impl TrashSnapshot {
    /// The value and the suffix of the "In Trash" stat: the allocated bytes
    /// of the measured locations. The suffix says "at least" when a
    /// location is partial or unavailable. `None` when no location was
    /// measured: an unavailable figure is not zero.
    #[must_use]
    pub fn stat(&self) -> Option<(String, String)> {
        let (total, complete) = self.report.allocated_total()?;
        let (text, unit) = crate::ui::data_state::format_bytes(total.get());
        let suffix: String = if complete {
            unit.to_owned()
        } else {
            format!("{unit}, at least")
        };
        Some((text, suffix))
    }

    /// The text of the Trash pill of the Storage screen: the bytes in the
    /// Trash, "at least" for a lower bound, or why there are none.
    #[must_use]
    pub fn pill_text(&self) -> String {
        use svalnir_agent::capacity::{TrashFigures, TrashUnavailable};
        if let Some((value, suffix)) = self.stat() {
            return match suffix.strip_suffix(", at least") {
                Some(unit) => format!("At least {value} {unit} in Trash"),
                None => format!("{value} {suffix} in Trash"),
            };
        }
        let consent: bool = self.report.readings.iter().any(|reading| {
            matches!(
                reading.figures,
                TrashFigures::Unavailable {
                    cause: TrashUnavailable::ConsentRequired,
                    ..
                }
            )
        });
        if consent {
            "In Trash: needs Full Disk Access".to_owned()
        } else {
            "In Trash: unavailable".to_owned()
        }
    }
}

/// What the journal records about the agent.
///
/// The GUI does not read the coordinator lock, because a lock probe can make
/// a starting agent exit. A recent status record is evidence of a recent
/// agent, not proof that one runs now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentState {
    /// The journal does not exist, so no agent ran on this state directory.
    NoJournal,
    /// A status record exists and its `written_at` is younger than three
    /// status intervals of the agent (3 x 30 s).
    Reporting {
        /// When the agent wrote the status record.
        since: SystemTime,
    },
    /// A status record exists and is older than three status intervals.
    Silent {
        /// When the agent wrote the last status record.
        last: SystemTime,
    },
    /// The status record says that the agent stopped, whatever its age.
    Stopped {
        /// When the agent wrote the status record.
        at: SystemTime,
    },
    /// The journal exists and has no status record.
    NoRecord,
    /// The records cannot be read; the text is the reason.
    Unknown(String),
}

impl AgentState {
    /// The value of the line "Agent: VALUE" of the menu bar item.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::NoJournal => "no journal",
            Self::Reporting { .. } => "reporting",
            Self::Silent { .. } => "silent",
            Self::Stopped { .. } => "stopped",
            Self::NoRecord => "no status",
            Self::Unknown(_) => "unknown",
        }
    }

    /// The predicate that follows the word "Agent" in a sentence, as in the
    /// footer of the sidebar and the status line: "Agent has no journal",
    /// not "Agent no journal".
    #[must_use]
    pub const fn predicate(&self) -> &'static str {
        match self {
            Self::NoJournal => "has no journal",
            Self::Reporting { .. } => "reporting",
            Self::Silent { .. } => "silent",
            Self::Stopped { .. } => "stopped",
            Self::NoRecord => "has no status record",
            Self::Unknown(_) => "state unknown",
        }
    }

    /// Whether the records give no sign of a recent agent.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        matches!(
            self,
            Self::NoJournal | Self::NoRecord | Self::Silent { .. } | Self::Stopped { .. }
        )
    }
}

/// The agent state at one time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSnapshot {
    /// The state.
    pub state: AgentState,
    /// The version of the agent from its status record. `None`: there is
    /// no status record that can be read.
    pub agent_version: Option<String>,
    /// When the state was read.
    pub captured_at: SystemTime,
}

/// A value that loads, may be old, or may fail.
#[derive(Debug, Clone)]
pub enum Loadable<T> {
    /// The first load is not done.
    Loading,
    /// A current value.
    Ready(Arc<T>),
    /// A value older than three poll intervals.
    Stale(Arc<T>),
    /// The load failed; the text is the reason.
    Unavailable(String),
}

impl<T> Loadable<T> {
    /// The value of a `Ready` or `Stale` state.
    #[must_use]
    pub fn value(&self) -> Option<&Arc<T>> {
        match self {
            Self::Ready(value) | Self::Stale(value) => Some(value),
            Self::Loading | Self::Unavailable(_) => None,
        }
    }
}

/// Whether a guard can act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardState {
    /// The guard has automatic authority.
    Active,
    /// The guard has none, for the reason in the detail.
    Inactive,
    Blocked,
}

/// The standing of one guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRow {
    /// The policy name.
    pub name: &'static str,
    /// Whether the guard can act.
    pub standing: GuardState,
    /// One short sentence that says why.
    pub detail: &'static str,
}

impl GuardRow {
    /// The row for a guard standing.
    #[must_use]
    pub fn new(name: &'static str, standing: GuardStanding) -> Self {
        Self {
            name,
            standing: if standing == GuardStanding::Active {
                GuardState::Active
            } else {
                GuardState::Inactive
            },
            detail: guard_detail(standing),
        }
    }
}

/// One plain sentence for a guard standing.
#[must_use]
pub const fn guard_detail(standing: GuardStanding) -> &'static str {
    match standing {
        GuardStanding::Active => "The guard can act within the scope of the revision.",
        GuardStanding::NoActiveRevision => "No policy revision is in effect.",
        GuardStanding::Inhibited => "This instance paused the guard after a restriction.",
        GuardStanding::NotRequested => "The configuration in effect does not request the guard.",
        GuardStanding::ObserveProfile => "The profile in effect only observes.",
        GuardStanding::Disabled => "The guard is not enabled.",
        GuardStanding::NoGrant => "The guard has no action grant.",
        GuardStanding::GrantRevoked => "The action grant was revoked.",
        GuardStanding::GrantExpired => "The action grant has expired.",
        GuardStanding::AcceptanceRequired => "The scope grew; a new acceptance is necessary.",
    }
}

/// The phase of an operation, as the interface shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationPhase {
    /// Admitted, no work yet.
    Pending,
    /// Work is in progress.
    Running,
    /// Each target condition is verified.
    Completed,
    /// Some effects are verified, or the work stopped early.
    Partial,
    /// Nothing was submitted.
    NoAction,
    /// A known failure prevented completion.
    Failed,
    /// The evidence cannot establish the effect.
    Unknown,
}

impl OperationPhase {
    /// The phase and the state name of an operation state, by the table
    /// "Operation states" of `DESIGN.md`.
    #[must_use]
    pub fn of(state: &OperationState) -> (Self, String) {
        let phase: Self = match state {
            OperationState::Admitted => Self::Pending,
            OperationState::Completed => Self::Completed,
            OperationState::Partial | OperationState::Incomplete => Self::Partial,
            OperationState::NoAction => Self::NoAction,
            OperationState::Failed => Self::Failed,
            OperationState::UnknownOutcome | OperationState::Unrecognized(_) => Self::Unknown,
        };
        (phase, state.as_str().to_owned())
    }
}

/// The latest operation of the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRow {
    /// The operation identity.
    pub operation_id: String,
    /// The phase.
    pub state: OperationPhase,
    /// The state name.
    pub state_text: String,
    /// When the operation was admitted.
    pub admitted_at: SystemTime,
    /// The trigger class.
    pub trigger: String,
}

/// What the journal says about the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSnapshot {
    /// Whether the journal file exists.
    pub journal_present: bool,
    /// The revision in effect.
    pub active_revision: Option<String>,
    /// The guards.
    pub guards: Vec<GuardRow>,
    /// The latest operation.
    pub latest_operation: Option<OperationRow>,
    /// A sentence for each read that failed.
    pub problems: Vec<String>,
    /// When the snapshot was read.
    pub captured_at: SystemTime,
}

/// Which size of an entry a chart shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeMetric {
    /// The allocated size on disk (`st_blocks * 512`).
    Allocated,
    /// The logical size (`st_size`).
    Logical,
}

impl SizeMetric {
    /// The caption that names the metric.
    #[must_use]
    pub const fn caption(self) -> &'static str {
        match self {
            Self::Allocated => "Allocated size on disk",
            Self::Logical => "Logical size",
        }
    }
}

/// The size of one direct child of the scan root. Of the sizes that the
/// scanner records, only the logical and the allocated size are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildSize {
    /// The name of the child, for display only. It is lossy for a name that
    /// is not valid UTF-8.
    pub name: String,
    /// The path of the child as the scanner reported it. Navigate with this.
    pub path: PathBuf,
    /// Whether the child is a directory.
    pub is_directory: bool,
    /// The logical size in bytes.
    pub logical: u64,
    /// The allocated size in bytes.
    pub allocated: u64,
    /// The names below a folder, or the names of a group, when the scan
    /// gives them.
    pub entries: Option<u64>,
    /// The modification time of the child object, when the scan gives it.
    pub modified: Option<SystemTime>,
    /// The storage category of the child object, when the scan gives it.
    pub category: Option<StorageCategory>,
    /// `None` for one child; a group of the index for a row that is not one
    /// child.
    pub group: Option<ChildGroup>,
}

/// A row of the children of a folder that is not one child
/// (`docs/RESOURCE_MODEL.md` section 8, "Directory index").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildGroup {
    /// The direct names of the folder that are not folders.
    DirectFiles,
    /// The folders that the index has no record of, with the folder object.
    NotIndexed,
}

impl ChildSize {
    /// The size in `metric`.
    #[must_use]
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated,
            SizeMetric::Logical => self.logical,
        }
    }
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEnd {
    /// The scan examined each directory that it could open.
    Finished,
    /// The caller cancelled the scan.
    Cancelled,
    /// The scan stopped at the entry limit.
    LimitReached,
}

/// One group of regions that the totals do not cover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapRow {
    /// The cause, as text.
    pub cause_text: String,
    /// The number of regions with this cause.
    pub count: usize,
    /// Whether the cause is `consent_required`: the scanning process has
    /// no Full Disk Access, so a consent-gated area was not opened.
    pub needs_full_disk_access: bool,
}

/// The result of one scan, as the views read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    pub root_identity: Option<(
        svalnir_core::file::FileObjectEvidence,
        Option<svalnir_core::id::VolumeId>,
    )>,
    /// The scan root.
    pub root: PathBuf,
    /// The direct children of the root, unsorted.
    pub children: Vec<ChildSize>,
    /// The logical total in bytes.
    pub total_logical: u64,
    /// The allocated total in bytes.
    pub total_allocated: u64,
    /// The number of names that the scan examined.
    pub entries_examined: u64,
    /// Whether the coverage is complete and the scan finished.
    pub complete: bool,
    /// How the scan ended.
    pub ended: ScanEnd,
    /// The regions that the totals do not cover, grouped by cause.
    pub gaps: Vec<GapRow>,
    /// The duration of the scan.
    pub elapsed: Option<Duration>,
    /// When the scan finished.
    pub finished_at: SystemTime,
    /// The totals of the storage categories, or why there are none.
    pub categories: CategoryState,
    /// The largest files of the scan, largest by allocated size first, as
    /// the scan bounded them.
    pub largest_files: Vec<LargeItem>,
    /// The largest directories below the root, largest by allocated size
    /// first, as the scan bounded them.
    pub largest_directories: Vec<LargeItem>,
    pub kinds: Option<Vec<KindRow>>,
    /// The identity of the scan record in the catalog store, when the
    /// window saved the scan. A Trash plan names it.
    pub scan_id: Option<String>,
    /// Why the window did not save the scan, when it did not.
    pub save_problem: Option<String>,
    /// `true` for the newest saved scan of the root that the window read
    /// from the catalog store at its start, not a scan of this window.
    /// `children` come from the directory index of the record; with no index
    /// rows, from the items that its lists of the largest items name directly
    /// below the root.
    pub saved: bool,
    /// The directory index of the scan, when it kept one
    /// (`docs/RESOURCE_MODEL.md` section 8, "Directory index").
    pub index: Option<Arc<FolderIndex>>,
    /// The position of the root of this summary in `index`: 0 for the scan
    /// root; another position for a folder that the window opened from the
    /// index with no new scan.
    pub index_position: Option<u32>,
    /// The children that contain a target of an operation that settled after
    /// the scan: their figures are stale until a new measurement
    /// (`STOR-14`).
    pub stale: BTreeSet<PathBuf>,
    /// The children that the window measured again after an operation.
    pub remeasured: BTreeSet<PathBuf>,
}

impl ScanSummary {
    /// Whether the summary is a folder that the window opened from the
    /// index of a scan of a folder above it, with no new scan.
    #[must_use]
    pub fn from_index(&self) -> bool {
        self.index_position.is_some_and(|position| position > 0)
    }
}

/// One entry of a list of the largest items of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LargeItem {
    /// The path as the scanner reported it.
    pub path: PathBuf,
    /// The last name, for display only.
    pub name: String,
    /// The path of the parent, for display only.
    pub parent: String,
    /// The logical size in bytes.
    pub logical: u64,
    /// The allocated size in bytes.
    pub allocated: u64,
    /// The modification time; `None` when the scan has none.
    pub modified: Option<SystemTime>,
    /// The kind of a file from its name extension (`FileKind`), as its
    /// stable identifier. `None` for a directory.
    pub kind: Option<&'static str>,
    pub label: Option<&'static str>,
}

impl LargeItem {
    /// The size in `metric`.
    #[must_use]
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated,
            SizeMetric::Logical => self.logical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindRow {
    pub kind: PersonalKind,
    pub logical: u64,
    pub allocated: u64,
    pub files: u64,
    pub largest: Vec<LargeItem>,
    pub omitted: u64,
}

/// The totals of one storage category of a scan
/// (`docs/RESOURCE_MODEL.md` section 8, "Storage categories").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CategoryRow {
    /// The category.
    pub category: StorageCategory,
    /// The logical size in bytes.
    pub logical: u64,
    /// The allocated size in bytes.
    pub allocated: u64,
}

impl CategoryRow {
    /// The size in `metric`.
    #[must_use]
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated,
            SizeMetric::Logical => self.logical,
        }
    }
}

/// The category totals of a scan, or why it has none. An unavailable
/// breakdown is not zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CategoryState {
    /// One row for each category of the list, in the order of the list.
    Available(Vec<CategoryRow>),
    /// The reason, as text.
    Unavailable(String),
}

/// Where the categories of the cell band come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CategoryOrigin {
    /// A scan of the Storage screen of this window.
    ThisWindow,
    /// A scan record of the catalog store.
    SavedScan {
        /// The identifier of the scan.
        scan_id: String,
    },
}

/// The categories of one scan of the default root, for the cell band of
/// Overview and the volume strip of Storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryView {
    /// One row for each category, in the order of the list.
    pub rows: Vec<CategoryRow>,
    /// The root of the scan.
    pub root: PathBuf,
    /// When the scan finished.
    pub finished_at: SystemTime,
    /// Where the scan comes from.
    pub origin: CategoryOrigin,
    /// Whether the coverage of the scan is complete.
    pub complete: bool,
}

impl ScanSummary {
    /// The total in `metric`.
    #[must_use]
    pub const fn total(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.total_allocated,
            SizeMetric::Logical => self.total_logical,
        }
    }
}

/// The running totals of a scan that has not ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanProgress {
    /// The number of entries that the scan listed.
    pub entries: u64,
    /// The path that the scan reads now.
    pub current_path: Option<PathBuf>,
    /// The logical bytes measured so far.
    pub logical: u64,
    /// The allocated bytes measured so far.
    pub allocated: u64,
    /// The direct children measured so far: at most 32, the largest by
    /// allocated size, in the order in which the scan first saw them.
    pub children: Vec<ChildSize>,
    /// The provisional result of the first phase of a two-phase scan, when
    /// the scan gave one (`SCAN-06`).
    pub provisional: Option<ProvisionalNote>,
}

/// The provisional result of the first phase of a two-phase scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvisionalNote {
    /// The logical total of the first phase.
    pub logical: u64,
    /// The allocated total of the first phase.
    pub allocated: u64,
    /// The open regions: the deferred folders that the second phase
    /// measures, at most [`PROVISIONAL_OPEN_SHOWN`].
    pub open: Vec<PathBuf>,
    /// The number of open regions.
    pub open_count: usize,
}

/// The most open regions that a provisional note keeps.
pub const PROVISIONAL_OPEN_SHOWN: usize = 8;

/// The state of the scan of the Storage screen.
#[derive(Debug, Clone)]
pub enum ScanState {
    /// No scan has started.
    Idle,
    /// A scan runs.
    Running {
        /// The scan root.
        root: PathBuf,
        /// The latest progress.
        progress: ScanProgress,
        /// When the scan started.
        started: Instant,
    },
    /// A scan ended.
    Done(Arc<ScanSummary>),
    /// The scan did not run or failed.
    Failed {
        /// The scan root.
        root: PathBuf,
        /// The reason.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_states_map_to_phases() {
        let cases = [
            ("Admitted", OperationPhase::Pending),
            ("Completed", OperationPhase::Completed),
            ("Partial", OperationPhase::Partial),
            ("Incomplete", OperationPhase::Partial),
            ("NoAction", OperationPhase::NoAction),
            ("Failed", OperationPhase::Failed),
            ("UnknownOutcome", OperationPhase::Unknown),
            ("SomethingNew", OperationPhase::Unknown),
        ];
        for (text, phase) in cases {
            let (got, name) = OperationPhase::of(&OperationState::from_wire(text));
            assert_eq!(got, phase, "{text}");
            assert_eq!(name, text);
        }
    }

    #[test]
    fn only_the_active_standing_is_active() {
        assert_eq!(
            GuardRow::new("x", GuardStanding::Active).standing,
            GuardState::Active
        );
        let others = [
            GuardStanding::NoActiveRevision,
            GuardStanding::Inhibited,
            GuardStanding::NotRequested,
            GuardStanding::ObserveProfile,
            GuardStanding::Disabled,
            GuardStanding::NoGrant,
            GuardStanding::GrantRevoked,
            GuardStanding::GrantExpired,
            GuardStanding::AcceptanceRequired,
        ];
        for standing in others {
            let row = GuardRow::new("x", standing);
            assert_eq!(row.standing, GuardState::Inactive);
            assert_ne!(row.detail, "");
        }
    }
}
