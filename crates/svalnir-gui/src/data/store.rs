//! The application model: the latest snapshots and the poll loop.

use super::{
    DataSource,
    model::{
        AgentSnapshot, CategoryOrigin, CategoryState, CategoryView, HostSnapshot, Loadable,
        Measured, PressureLevel, ScanEnd, ScanProgress, ScanState, ScanSummary, ServiceSnapshot,
        TrashSnapshot,
    },
    records::{
        AutomationSnapshot, Captured, ControllerSnapshot, DiagnosticsSnapshot, HistorySnapshot,
        MemorySnapshot, ProcessesSnapshot,
    },
};
use crate::actions::{
    Action, ActionBook, ActionPort, ActionState, Proposal, Slot,
    cleanup::{
        CleanupBook, CleanupDraft, CleanupOptions, CleanupRequest, CleanupSnapshot, PlanKind,
        Removal, TrashSelection, WorktreeSelection,
    },
};
use crate::ui::data_state::capture_age;

#[path = "store_archive.rs"]
pub(crate) mod archive;
#[path = "store_storage.rs"]
pub mod storage;
use gpui_kit::{AppContext as _, AsyncApp, Context, Task};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime},
};
use svalnir_agent::{
    client::{GroupMembership, storage::FolderChoice},
    scan::CancellationToken,
};

/// How often the model copies the scan progress.
// design-lint: allow(the interval of the progress copies of a scan, not motion)
pub(crate) const PROGRESS_TICK: Duration = Duration::from_millis(100);
/// The reason that a scan does not start under memory pressure.
const PRESSURE_REFUSAL: &str = "A scan does not start while memory pressure is not normal.";

/// The refusal while the pressure reading is stale.
const STALE_REFUSAL: &str = "The memory pressure reading is stale. Refresh, then scan again.";

/// The reason that an inspection of the cleanup rules does not start under
/// memory pressure.
const INSPECTION_PRESSURE_REFUSAL: &str =
    "An inspection of the cleanup rules does not start while memory pressure is not normal.";

/// The decision of the scan gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanGate {
    /// The scan may start now.
    Start,
    /// The first host reading is not here; the request waits for it.
    Wait,
    /// The scan is refused; the text is the sentence for the user.
    Refuse(&'static str),
}

/// Whether a scan may start. A scan does not start while the memory
/// pressure is Warning or Critical, or while the reading is `Stale`. While
/// the host is `Loading` the request waits. An `Unavailable` host and an
/// unavailable pressure value do not block: a failed query is not a refusal.
#[must_use]
pub fn scan_allowed(host: &Loadable<HostSnapshot>) -> ScanGate {
    match host {
        Loadable::Loading => ScanGate::Wait,
        Loadable::Unavailable(_) => ScanGate::Start,
        Loadable::Stale(_) => ScanGate::Refuse(STALE_REFUSAL),
        Loadable::Ready(snapshot) => match &snapshot.pressure {
            Measured::Value(PressureLevel::Warning | PressureLevel::Critical) => {
                ScanGate::Refuse(PRESSURE_REFUSAL)
            }
            _ => ScanGate::Start,
        },
    }
}

/// The longest wait for the final record of a stop operation. A manual stop
/// has a deadline below one minute; the limit leaves time for a busy agent.
pub const STOP_WAIT_LIMIT: Duration = Duration::from_secs(300);

/// The poll interval while the window is active.
pub const ACTIVE_INTERVAL: Duration = Duration::from_secs(2);
/// The poll interval while the window is not active.
pub const INACTIVE_INTERVAL: Duration = Duration::from_secs(30);
/// A value is stale when it is older than this many intervals.
pub const STALE_INTERVALS: u32 = 3;

/// The poll interval for the activity of the window.
#[must_use]
pub const fn next_interval(active: bool) -> Duration {
    if active {
        ACTIVE_INTERVAL
    } else {
        INACTIVE_INTERVAL
    }
}

/// Whether a value captured at `captured_at` is older than three intervals
/// at `now`. A value whose age is not known ([`capture_age`]: the wall
/// clock moved back) is also stale, so that the screens and the status line
/// agree.
#[must_use]
pub fn is_stale(captured_at: SystemTime, now: SystemTime, interval: Duration) -> bool {
    capture_age(captured_at, now).is_none_or(|age| age > interval * STALE_INTERVALS)
}

/// The reads that run now, one flag for each kind.
#[derive(Debug, Default, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent flag for each kind of read"
)]
struct InFlight {
    host: bool,
    agent: bool,
    service: bool,
    memory: bool,
    processes: bool,
    sessions: bool,
    automation: bool,
    controller: bool,
    history: bool,
    diagnostics: bool,
    trash: bool,
}

/// A kind of read that only some screens need. The model reads a topic only
/// while a screen that shows it is in front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// The memory quantities of the host.
    Memory,
    /// The processes and their application groups.
    Processes,
    /// The coding-agent sessions of the user (`SES-07`).
    Sessions,
    /// The authority record.
    Automation,
    /// The controller record of the agent.
    Controller,
    /// The latest operations.
    History,
    /// The capability probes and the service records. The model reads it
    /// when the topic is set, at an explicit refresh, and when the window
    /// becomes active again, not at each poll.
    Diagnostics,
    /// The Trash reading. It scans the Trash with a bound, so the model
    /// reads it at most once in [`TRASH_INTERVAL`], not at each poll.
    Trash,
    Storage,
}

/// The count in the confirmation of a deletion of the history
/// (`HIST-01`).
#[derive(Debug, Clone)]
pub enum PruneDraft {
    /// The count runs on a background thread.
    Counting,
    /// What the deletion removes.
    Ready(svalnir_agent::client::history::HistoryPrune),
    /// No count was made; the state says why.
    Failed(ActionState),
}

/// The shortest time between two Trash readings.
pub const TRASH_INTERVAL: Duration = Duration::from_secs(60);

/// Whether a Trash reading is due: none was started, or the last one
/// started at least [`TRASH_INTERVAL`] before `now`.
#[must_use]
pub fn trash_read_due(last: Option<SystemTime>, now: SystemTime) -> bool {
    last.is_none_or(|last| {
        now.duration_since(last)
            .map_or(true, |age| age >= TRASH_INTERVAL)
    })
}

fn monitoring_due(last: Option<SystemTime>, now: SystemTime) -> bool {
    last.is_none_or(|at| {
        now.duration_since(at)
            .map_or(true, |age| age >= Duration::from_secs(60))
    })
}

#[test]
fn monitoring_rechecks_on_a_clock_change_and_at_one_minute() {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(20);
    assert!(monitoring_due(None, at));
    assert!(!monitoring_due(Some(at), at + Duration::from_secs(59)));
    assert!(monitoring_due(Some(at), at + Duration::from_secs(60)));
    assert!(monitoring_due(Some(at), SystemTime::UNIX_EPOCH));
}

/// The value of a read that can fail as a whole.
fn loaded<T>(result: Result<T, String>) -> Loadable<T> {
    match result {
        Ok(snapshot) => Loadable::Ready(Arc::new(snapshot)),
        Err(reason) => Loadable::Unavailable(reason),
    }
}

/// Turns a `Ready` value that is older than three intervals into `Stale`.
fn age<T: Captured>(value: &mut Loadable<T>, now: SystemTime, interval: Duration) {
    if let Loadable::Ready(snapshot) = value
        && is_stale(snapshot.captured_at(), now, interval)
    {
        *value = Loadable::Stale(Arc::clone(snapshot));
    }
}

/// Starts one background read of a kind, unless one is in flight, and
/// stores its result on the foreground.
macro_rules! start_read {
    ($model:ident, $cx:ident, $flag:ident, $read:expr, $store:expr) => {
        if !$model.in_flight.$flag {
            $model.in_flight.$flag = true;
            let source: Arc<dyn DataSource> = Arc::clone(&$model.source);
            $cx.spawn(async move |this, cx: &mut AsyncApp| {
                let result = cx
                    .background_spawn(async move { ($read)(source.as_ref()) })
                    .await;
                if this
                    .update(cx, |model, cx| {
                        model.in_flight.$flag = false;
                        ($store)(model, result);
                        model.check_operations(cx);
                        // A reading can be old when it arrives.
                        model.mark_stale();
                        cx.notify();
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
    };
}

/// The process detail dialog that is open (`GUI-01`, `GUI-09`).
#[derive(Debug, Default)]
pub struct DetailDialog {
    /// The subject of the dialog and its detail, read on request.
    pub detail: Option<(crate::actions::detail::DetailSubject, DetailState)>,
    /// The command line of the process of the dialog, read on request
    /// (`GUI-09`). It is kept only while the dialog is open.
    pub command_line: Option<crate::actions::detail::CommandLineState>,
    /// The number of the latest read of the detail: a result of an earlier
    /// read is not kept.
    detail_request: u64,
    /// The number of the latest read of the command line, apart from the
    /// reads of the detail, so that one does not drop the other.
    command_line_request: u64,
}

/// The detail of the open detail dialog.
#[derive(Debug, Clone)]
pub enum DetailState {
    /// The detail is read on a background thread.
    Reading,
    /// The detail.
    Ready(Arc<crate::actions::detail::ProcessDetail>),
    /// No detail: the state says why.
    Failed(ActionState),
}

/// The state of the inspection of the cleanup rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inspection {
    /// No inspection runs.
    Idle,
    /// An inspection waits for the first host reading.
    Waiting,
    /// An inspection runs on a background thread.
    Running,
}

/// The most scan roots that keep an earlier result.
pub const SCAN_ROOTS_MAX: usize = 8;

/// The latest finished scan of one root and the one before it.
#[derive(Debug, Clone)]
struct ScanRecord {
    latest: Arc<ScanSummary>,
    earlier: Option<Arc<ScanSummary>>,
}

/// Records the finished scan `summary` in `records`: the earlier latest scan
/// of the same root becomes the earlier result. A cancelled scan changes
/// nothing. At most [`SCAN_ROOTS_MAX`] roots stay; the oldest goes first.
fn record_scan(records: &mut Vec<ScanRecord>, summary: &Arc<ScanSummary>) {
    if summary.ended == ScanEnd::Cancelled {
        return;
    }
    let earlier: Option<Arc<ScanSummary>> = records
        .iter()
        .position(|r| r.latest.root == summary.root)
        .map(|index| records.remove(index).latest);
    records.push(ScanRecord {
        latest: Arc::clone(summary),
        earlier,
    });
    while records.len() > SCAN_ROOTS_MAX {
        records.remove(0);
    }
}

/// A read that can fail as the views read it.
fn loadable<T>(read: Result<T, String>) -> Loadable<T> {
    match read {
        Ok(value) => Loadable::Ready(Arc::new(value)),
        Err(reason) => Loadable::Unavailable(reason),
    }
}

/// The categories of a finished scan of this window, when it has them.
fn category_view(summary: &ScanSummary) -> Option<CategoryView> {
    match &summary.categories {
        CategoryState::Available(rows) => Some(CategoryView {
            rows: rows.clone(),
            root: summary.root.clone(),
            finished_at: summary.finished_at,
            origin: CategoryOrigin::ThisWindow,
            complete: summary.complete,
        }),
        CategoryState::Unavailable(_) => None,
    }
}

/// The latest host and agent snapshots of one source.
#[derive(Debug)]
pub struct AppModel {
    source: Arc<dyn DataSource>,
    /// The host reading.
    pub host: Loadable<HostSnapshot>,
    /// The recent host readings, oldest first, at most `HISTORY_MAX`.
    pub history: std::collections::VecDeque<crate::data::model::HostSample>,
    /// The agent state.
    pub agent: Loadable<AgentSnapshot>,
    /// The guards and the latest operation.
    pub service: Loadable<ServiceSnapshot>,
    /// The memory quantities of the host. `Loading` until a screen asks.
    pub memory: Loadable<MemorySnapshot>,
    /// The processes and their groups. `Loading` until a screen asks.
    pub processes: Loadable<ProcessesSnapshot>,
    /// The coding-agent sessions. `Loading` until a screen asks.
    pub sessions: Loadable<crate::data::sessions::SessionsSnapshot>,
    /// The process detail dialog that is open (`GUI-01`, `GUI-09`).
    pub detail_dialog: DetailDialog,
    /// The authority record. `Loading` until a screen asks.
    pub automation: Loadable<AutomationSnapshot>,
    /// The controller record of the agent. `Loading` until a screen asks.
    pub controller: Loadable<ControllerSnapshot>,
    /// The latest operations. `Loading` until a screen asks.
    pub history_records: Loadable<HistorySnapshot>,
    /// The capability probes and the service records. `Loading` until a
    /// screen asks. The model does not mark it stale: the screen shows the
    /// time of the probes.
    pub diagnostics: Loadable<DiagnosticsSnapshot>,
    /// The Trash reading, labeled "in Trash". `Loading` until a screen
    /// asks.
    pub trash: Loadable<TrashSnapshot>,
    /// When the last Trash reading started.
    trash_read_at: Option<SystemTime>,
    /// The confirmation of a deletion of the history that is open: the time
    /// before which the records go, and its count.
    pub prune_dialog: Option<(svalnir_core::time::WallTime, PruneDraft)>,
    /// The number of the latest count: a result of an earlier one is not
    /// kept.
    prune_request: u64,
    /// The topics that the screen in front shows.
    topics: Vec<Topic>,
    /// The topics that a view outside the window, the menu bar item, reads
    /// at each poll, also while no window is open.
    standing: Vec<Topic>,
    /// The path of the state-changing actions.
    port: Arc<dyn ActionPort>,
    /// The state of each control after its last action, and the stop plans
    /// of the open dialog.
    pub actions: ActionBook,
    /// The inspections of the cleanup rules. `Loading` until the Storage
    /// screen asks for them.
    pub cleanup: Loadable<CleanupSnapshot>,
    pub warning_forecast: Loadable<svalnir_agent::capacity::ThresholdForecast>,
    pub(crate) archive: archive::Archive,
    pub growth_days: u32,
    pub growth: Loadable<Vec<svalnir_agent::store::RuleGrowth>>,
    growth_run: u64,
    growth_pending: bool,
    pub growth_checked_at: Option<SystemTime>,
    /// The options of each cleanup rule, and the plan dialog that is open.
    pub cleanup_book: CleanupBook,
    /// The path exclusions of the configuration in effect, with their
    /// measured sizes. `Loading` until the Storage screen asks for them.
    pub exclusions: Loadable<Vec<svalnir_agent::client::cleanup::exclusions::ExclusionRow>>,
    /// The inspection of the cleanup rules that runs or waits.
    inspection: Inspection,
    /// The cancellation of the inspection that runs.
    inspection_cancel: Option<CancellationToken>,
    /// The number of the latest inspection start or cancel: a result of an
    /// earlier number is dropped.
    inspection_run: u64,
    /// The state of the scan of the Storage screen.
    pub scan: ScanState,
    /// A refusal that does not replace a finished result.
    pub scan_notice: Option<String>,
    /// The summary of the scan root whose directory index the Storage
    /// screen opens folders from with no new scan (`SCAN-07`).
    pub index_base: Option<Arc<ScanSummary>>,
    /// Why the last folder did not open from the index; the screen shows it
    /// while the scan of the folder runs.
    pub index_notice: Option<String>,
    /// The operations whose targets took stale marks, for each shown folder
    /// (`STOR-14`): each operation counts one time in a folder.
    pub(super) handled_operations: std::collections::HashMap<PathBuf, HashSet<String>>,
    /// The folders that the window opened from the index of `index_base`,
    /// with their marks and new measurements.
    pub(super) folder_views: std::collections::HashMap<PathBuf, Arc<ScanSummary>>,
    /// The history that the last stale check read.
    pub(super) checked_history: Option<Arc<HistorySnapshot>>,
    pub(super) remeasure_cancel: Option<CancellationToken>,
    pub(super) remeasure_task: Option<Task<()>>,
    remeasure_pending: std::collections::VecDeque<PathBuf>,
    /// The categories of the newest saved scan of the default root, read
    /// once after the default root is known. `Ready(None)`: no saved scan of
    /// the root has categories.
    pub saved_categories: Loadable<Option<CategoryView>>,
    /// The entries of a saved scan for the next Trash plan of the window.
    pub trash_selection: Option<TrashSelection>,
    /// The choice of the guarded folders of the configuration in effect,
    /// read at the start and after a write of the choice.
    pub folder_choice: Loadable<FolderChoice>,
    /// The root that the Storage screen offers first. A background probe
    /// fills it once, so that `render` never touches the file system.
    default_root: Option<PathBuf>,
    window_generation: u64,
    pending_scan: Option<PathBuf>,
    scan_records: Vec<ScanRecord>,
    rescan_once: bool,
    scan_cancel: Option<CancellationToken>,
    scan_task: Option<Task<()>>,
    scan_ticker: Option<Task<()>>,
    source_label: &'static str,
    fixture_name: Option<&'static str>,
    last_refresh: Option<SystemTime>,
    active: bool,
    in_flight: InFlight,
    /// The stop slots with a read of their request or operation in flight.
    /// A slot has at most one read, so an older answer cannot replace a
    /// newer one.
    stop_reads: HashSet<Slot>,
    _poll: Task<()>,
}

impl AppModel {
    /// Starts the poll loop. The loop reads the interval of the activity at
    /// each pass; a change of the activity starts a new loop, so that a
    /// window that becomes active does not wait for the end of the long
    /// inactive interval.
    fn start_poll(cx: &mut Context<Self>) -> Task<()> {
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            loop {
                let interval: Option<Duration> =
                    this.update(cx, |model, _| next_interval(model.active)).ok();
                let Some(interval) = interval else { break };
                cx.background_executor().timer(interval).await;
                let alive: bool = this
                    .update(cx, |model, cx| {
                        model.mark_stale();
                        model.refresh_kinds(true, false, cx);
                        model.read_waiting_stops(cx);
                        cx.notify();
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
    }

    pub fn source(&self) -> Arc<dyn DataSource> {
        Arc::clone(&self.source)
    }

    /// Creates the model, starts the first load, and starts the poll loop.
    pub fn new(source: Arc<dyn DataSource>, cx: &mut Context<Self>) -> Self {
        Self::new_seeded(source, 0, cx)
    }

    /// Like [`Self::new`], but takes `readings` host readings at once, through
    /// the same path as a refresh, so the history has that many samples
    /// before the first paint. With 0 it is the same as `new`.
    pub fn new_seeded(
        source: Arc<dyn DataSource>,
        readings: usize,
        cx: &mut Context<Self>,
    ) -> Self {
        let poll: Task<()> = Self::start_poll(cx);
        let mut model = Self {
            source_label: source.label(),
            fixture_name: source.fixture_name(),
            port: source.actions(),
            actions: ActionBook::default(),
            source,
            host: Loadable::Loading,
            history: std::collections::VecDeque::new(),
            agent: Loadable::Loading,
            service: Loadable::Loading,
            memory: Loadable::Loading,
            processes: Loadable::Loading,
            sessions: Loadable::Loading,
            detail_dialog: DetailDialog::default(),
            automation: Loadable::Loading,
            controller: Loadable::Loading,
            history_records: Loadable::Loading,
            diagnostics: Loadable::Loading,
            topics: Vec::new(),
            standing: Vec::new(),
            cleanup: Loadable::Loading,
            warning_forecast: Loadable::Loading,
            archive: archive::Archive::default(),
            growth_days: 7,
            growth: Loadable::Loading,
            growth_run: 0,
            growth_pending: false,
            growth_checked_at: None,
            cleanup_book: CleanupBook::default(),
            exclusions: Loadable::Loading,
            inspection: Inspection::Idle,
            inspection_cancel: None,
            inspection_run: 0,
            scan: ScanState::Idle,
            scan_notice: None,
            index_base: None,
            index_notice: None,
            handled_operations: std::collections::HashMap::new(),
            folder_views: std::collections::HashMap::new(),
            checked_history: None,
            remeasure_cancel: None,
            remeasure_task: None,
            remeasure_pending: std::collections::VecDeque::new(),
            saved_categories: Loadable::Loading,
            trash: Loadable::Loading,
            trash_read_at: None,
            prune_dialog: None,
            prune_request: 0,
            folder_choice: Loadable::Loading,
            trash_selection: None,
            default_root: None,
            window_generation: 0,
            pending_scan: None,
            scan_records: Vec::new(),
            rescan_once: false,
            scan_cancel: None,
            scan_task: None,
            scan_ticker: None,
            last_refresh: None,
            active: true,
            in_flight: InFlight::default(),
            stop_reads: HashSet::new(),
            _poll: poll,
        };
        if readings == 0 {
            model.refresh(cx);
        } else {
            for _ in 0..readings {
                let result: Result<HostSnapshot, String> = model.source.host();
                model.apply_host(result);
            }
            model.mark_stale();
            model.refresh_kinds(false, false, cx);
        }
        model.load_saved_scan(cx);
        model
    }

    fn load_saved_scan(&self, cx: &mut Context<Self>) {
        let probe = self.source();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            // The default root, then the categories and the folder sizes of its
            // newest saved scan; the reads are on a background thread.
            let (root, saved, saved_scan, choice) = cx
                .background_executor()
                .spawn(async move {
                    let root: Option<PathBuf> = probe.default_scan_root();
                    let saved: Result<Option<CategoryView>, String> = root
                        .as_deref()
                        .map_or(Ok(None), |root| probe.newest_saved_categories(root));
                    let saved_scan: Result<Option<ScanSummary>, String> = root
                        .as_deref()
                        .map_or(Ok(None), |root| probe.newest_saved_scan(root));
                    (root, saved, saved_scan, probe.folder_choice())
                })
                .await;
            // The model can be gone before the probe ends; nothing to do then.
            let _alive: bool = this
                .update(cx, |model, cx| {
                    model.default_root = root;
                    model.saved_categories = match saved {
                        Ok(view) => Loadable::Ready(Arc::new(view)),
                        Err(reason) => Loadable::Unavailable(reason),
                    };
                    model.folder_choice = loadable(choice);
                    // The newest saved scan is the result of the folder chart
                    // until the window scans: a scan that started meanwhile
                    // keeps its state. A store that cannot be read gives no
                    // saved result; the categories report the reason.
                    if let (ScanState::Idle, Ok(Some(summary))) = (&model.scan, saved_scan) {
                        let summary: Arc<ScanSummary> = Arc::new(summary);
                        record_scan(&mut model.scan_records, &summary);
                        model.keep_index(&summary);
                        model.scan = ScanState::Done(summary);
                        model.check_operations(cx);
                    }
                    cx.notify();
                })
                .is_ok();
        })
        .detach();
    }

    /// The root that the Storage screen offers first.
    #[must_use]
    pub fn default_scan_root(&self) -> Option<PathBuf> {
        self.default_root.clone()
    }

    /// The categories that the cell band of Overview and the volume strip of
    /// Storage show: those of the latest scan of the default root in this
    /// window when it has them, else those of the newest saved scan of the
    /// default root. `None` when neither has categories.
    #[must_use]
    pub fn storage_categories(&self) -> Option<CategoryView> {
        let root: &Path = self.default_root.as_deref()?;
        let latest = self
            .scan_records
            .iter()
            .rev()
            .find(|record| record.latest.root == root)
            .map(|record| &record.latest);
        if latest.is_some_and(|summary| !summary.stale.is_empty() || !summary.remeasured.is_empty())
        {
            return None;
        }
        let window = latest
            .filter(|summary| !summary.saved)
            .and_then(|summary| category_view(summary));
        window.or_else(|| match &self.saved_categories {
            Loadable::Ready(view) | Loadable::Stale(view) => view.as_ref().clone(),
            Loadable::Loading | Loadable::Unavailable(_) => None,
        })
    }

    /// Reads the choice of the guarded folders again on a background thread.
    /// With `then_scan`, a scan of the default root starts after the read.
    pub fn read_folder_choice(&mut self, then_scan: bool, cx: &mut Context<Self>) {
        let generation = self.window_generation;
        let source: Arc<dyn DataSource> = Arc::clone(&self.source);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let choice = cx
                .background_executor()
                .spawn(async move { source.folder_choice() })
                .await;
            let _alive: bool = this
                .update(cx, |model, cx| {
                    model.folder_choice = loadable(choice);
                    if then_scan
                        && generation == model.window_generation
                        && let Some(root) = model.default_root.clone()
                    {
                        model.start_scan(&root, cx);
                    }
                    cx.notify();
                })
                .is_ok();
        })
        .detach();
    }

    /// The result that `summary` is compared with: the scan of the same root
    /// before it. `None` when `summary` is not the latest finished scan of
    /// its root (a cancelled scan) or when there is no earlier scan.
    #[must_use]
    pub fn earlier_scan(&self, summary: &Arc<ScanSummary>) -> Option<Arc<ScanSummary>> {
        self.scan_records
            .iter()
            .find(|r| Arc::ptr_eq(&r.latest, summary))
            .and_then(|r| r.earlier.clone())
    }

    /// Asks for one more scan of the same root when the next scan ends with
    /// a result. The launch option `--rescan` sets it.
    pub fn set_rescan_once(&mut self, on: bool) {
        self.rescan_once = on;
    }

    fn prepare_scan(&mut self, cancel: &CancellationToken) {
        self.pending_scan = None;
        self.scan_notice = None;
        self.stop_remeasure();
        self.scan_cancel = Some(cancel.clone());
        self.archive.pending.opening = false;
        self.archive.historical = false;
        self.archive.open_request = self.archive.open_request.wrapping_add(1);
        self.index_base = None;
        self.folder_views.clear();
    }

    /// Starts a scan of `root`. A request while a scan runs is ignored. A
    /// scan under memory pressure is refused.
    pub fn start_scan(&mut self, root: &Path, cx: &mut Context<Self>) {
        if matches!(self.scan, ScanState::Running { .. }) {
            return;
        }
        match scan_allowed(&self.host) {
            ScanGate::Start => {}
            ScanGate::Wait => {
                self.pending_scan = Some(root.to_path_buf());
                return;
            }
            ScanGate::Refuse(reason) => {
                if matches!(self.scan, ScanState::Done(_)) {
                    self.scan_notice = Some(reason.to_owned());
                } else {
                    self.scan = ScanState::Failed {
                        root: root.to_path_buf(),
                        reason: reason.to_owned(),
                    };
                }
                cx.notify();
                return;
            }
        }
        let cancel = CancellationToken::new();
        self.prepare_scan(&cancel);
        self.scan = ScanState::Running {
            root: root.to_path_buf(),
            progress: ScanProgress::default(),
            started: Instant::now(),
        };
        let slot: Arc<Mutex<Option<ScanProgress>>> = Arc::new(Mutex::new(None));
        let source: Arc<dyn DataSource> = Arc::clone(&self.source);
        let scan_root: PathBuf = root.to_path_buf();
        let worker_slot: Arc<Mutex<Option<ScanProgress>>> = Arc::clone(&slot);
        let job = cx.background_spawn(async move {
            let publish = |progress: ScanProgress| {
                *worker_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(progress);
            };
            source.scan(&scan_root, &cancel, &publish)
        });
        let failed_root: PathBuf = root.to_path_buf();
        self.scan_task = Some(cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = job.await;
            if this
                .update(cx, |model, cx| {
                    model.scan_cancel = None;
                    model.scan_ticker = None;
                    model.scan = match result {
                        Ok(summary) => {
                            let summary: Arc<ScanSummary> = Arc::new(summary);
                            record_scan(&mut model.scan_records, &summary);
                            model.keep_index(&summary);
                            ScanState::Done(summary)
                        }
                        Err(reason) => ScanState::Failed {
                            root: failed_root.clone(),
                            reason,
                        },
                    };
                    model.refresh_archive(true, cx);
                    model.check_operations(cx);
                    // The model observes its own scan state: a requested
                    // second scan starts when the first one has a result.
                    // A scan that the user cancelled does not start it.
                    let finished: bool = matches!(
                        &model.scan,
                        ScanState::Done(summary) if summary.ended != ScanEnd::Cancelled
                    );
                    if model.rescan_once && finished {
                        model.rescan_once = false;
                        model.start_scan(&failed_root, cx);
                    }
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the model closed before the scan finished");
            }
        }));
        // The latest value wins: the ticker copies the slot into the model.
        self.scan_ticker = Some(cx.spawn(async move |this, cx: &mut AsyncApp| {
            loop {
                cx.background_executor().timer(PROGRESS_TICK).await;
                let latest: Option<ScanProgress> =
                    slot.lock().unwrap_or_else(PoisonError::into_inner).take();
                let alive: bool = this
                    .update(cx, |model, cx| {
                        if let ScanState::Running { progress, .. } = &mut model.scan {
                            if let Some(latest) = latest {
                                *progress = latest;
                            }
                            // The elapsed time changes at every tick.
                            cx.notify();
                        }
                        matches!(model.scan, ScanState::Running { .. })
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        }));
        cx.notify();
    }

    /// Asks the running scan to stop. The scan returns the part that it read.
    pub fn cancel_scan(&mut self) {
        if let Some(cancel) = &self.scan_cancel {
            cancel.cancel();
        }
    }

    /// The port of the first-run view of the source.
    #[must_use]
    pub fn first_run_port(&self) -> Arc<dyn crate::data::first_run::FirstRunPort> {
        self.source.first_run()
    }

    #[must_use]
    pub fn data_source(&self) -> Arc<dyn DataSource> {
        Arc::clone(&self.source)
    }

    /// The label of the source.
    #[must_use]
    pub fn source_label(&self) -> &'static str {
        self.source_label
    }

    /// The fixture scenario name, when the source is a fixture.
    #[must_use]
    pub fn fixture_name(&self) -> Option<&'static str> {
        self.fixture_name
    }

    /// When the last refresh finished.
    #[must_use]
    pub fn last_refresh(&self) -> Option<SystemTime> {
        self.last_refresh
    }

    /// Whether the window is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Sets the activity of the window; it selects the poll interval.
    #[expect(
        clippy::used_underscore_binding,
        reason = "the field only keeps the poll task alive; a new task replaces it"
    )]
    pub fn set_active(&mut self, active: bool, cx: &mut Context<Self>) {
        if self.active != active {
            self.active = active;
            self._poll = Self::start_poll(cx);
            if active {
                // The new loop reads first after one interval; the stops
                // and the staleness are read now, as at a poll. The user
                // can have changed a permission in System Settings while
                // the window was not active, so the capability probes of
                // the window and the status record of the agent are read
                // again when Diagnostics is in front, on a background
                // thread.
                self.mark_stale();
                self.read_waiting_stops(cx);
                self.refresh_kinds(true, true, cx);
            }
        }
    }

    pub(crate) fn refresh_after_trash(&mut self, cx: &mut Context<Self>) {
        self.trash_read_at = None;
        self.trash = Loadable::Loading;
        self.refresh(cx);
        cx.notify();
    }

    /// Starts one background read of each kind that the screen in front
    /// shows, with the capability probes when it shows them. A request for a
    /// kind that is in flight is dropped.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        self.refresh_kinds(true, true, cx);
        self.read_waiting_stops(cx);
    }

    /// Sends `action` on a background thread and records its state. A
    /// control that waits for an answer takes no second request. After the
    /// answer, the model reads the topics again.
    pub fn run_action(&mut self, action: Action, cx: &mut Context<Self>) {
        let window_generation = self.window_generation;
        let slot: Slot = action.slot();
        // A stop comes from the stop dialog, which closes with it, also when
        // the slot is busy and no request is sent: a dialog that stays
        // recorded as open would turn off each stop control.
        if matches!(action, Action::Stop { .. }) {
            self.actions.close_stop();
        }
        // A cleanup comes from its plan dialog, which closes with it.
        if matches!(action, Action::Clean { .. }) {
            self.cleanup_book.close();
        }
        // A deletion of the history comes from its confirmation, which
        // closes with it.
        if matches!(action, Action::PruneHistory { .. }) {
            self.prune_dialog = None;
        }
        if self.actions.is_busy(&slot) {
            return;
        }
        self.actions.start(&action, ActionState::Pending);
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let state: ActionState = cx
                .background_spawn(async move { port.submit(&action) })
                .await;
            if this
                .update(cx, |model, cx| {
                    let protection: bool = matches!(slot, Slot::Protection(_));
                    let excluded: bool = matches!(slot, Slot::Exclusion(_));
                    let folders: bool = slot == Slot::GuardedFolders;
                    let accepted: bool = matches!(state, ActionState::Accepted { .. });
                    model.actions.set(slot, state);
                    // A new choice of the guarded folders is read again, and
                    // the scan that waited for it starts with it.
                    if folders {
                        model.read_folder_choice(
                            accepted && model.window_generation == window_generation,
                            cx,
                        );
                    }
                    model.refresh_kinds(false, false, cx);
                    // A change of an exclusion makes a new revision: the
                    // list is read again.
                    if excluded {
                        model.read_exclusions(cx);
                    }
                    // A change of a protection makes a new revision: the
                    // detail of the open dialog is read again.
                    if protection {
                        model.read_detail(cx);
                    }
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the model closed before the action finished");
            }
        })
        .detach();
    }

    /// Opens the stop dialog of the group `instance` and makes its plans on
    /// a background thread. Nothing is recorded until a confirmation.
    /// Returns `false` and does nothing while a stop dialog is open, so the
    /// window has at most one stop confirmation.
    pub fn prepare_stop(&mut self, instance: &str, name: &str, cx: &mut Context<Self>) -> bool {
        let Some(request) = self.actions.open_stop(instance) else {
            return false;
        };
        self.make_stop_plans(request, instance, name, cx);
        true
    }

    /// Makes new plans in the open stop dialog of the group `instance`,
    /// with the membership of the dialog. Does nothing when no stop dialog
    /// of `instance` is open.
    pub fn renew_stop(&mut self, instance: &str, name: &str, cx: &mut Context<Self>) {
        if let Some(request) = self.actions.renew_stop(instance) {
            self.make_stop_plans(request, instance, name, cx);
        }
    }

    /// Changes the membership of the open stop dialog of the group
    /// `instance` and makes its plans again from a new reading of the
    /// processes, on a background thread. The plans that the dialog showed
    /// are not kept, so the dialog sends only the plans that it shows. Does
    /// nothing when no stop dialog of `instance` is open or when the
    /// membership does not change.
    pub fn set_stop_membership(
        &mut self,
        instance: &str,
        name: &str,
        membership: GroupMembership,
        cx: &mut Context<Self>,
    ) {
        if let Some(request) = self.actions.set_stop_membership(instance, membership) {
            self.make_stop_plans(request, instance, name, cx);
        }
    }

    /// Makes the plans of the preparation `request` on a background thread,
    /// with the membership of the open dialog.
    fn make_stop_plans(&self, request: u64, instance: &str, name: &str, cx: &mut Context<Self>) {
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        let (instance, name): (String, String) = (instance.to_owned(), name.to_owned());
        let membership: GroupMembership = self.actions.stop_membership;
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.prepare_stop(&instance, &name, membership) })
                .await;
            if this
                .update(cx, |model, cx| {
                    // Only the result of the latest preparation of the open
                    // dialog is kept: a dialog that closed, opened again,
                    // or asked for new plans keeps no earlier result.
                    let proposal: Proposal = match result {
                        Ok(proposal) => Proposal::Ready(Arc::new(proposal)),
                        Err(state) => Proposal::Failed(state),
                    };
                    if model.actions.finish_stop(request, proposal) {
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the plans were made");
            }
        })
        .detach();
    }

    /// Opens the stop dialog of a stop of coding-agent session processes
    /// (`SES-08`, `SES-09`) and makes its plans on a background thread.
    /// Nothing is recorded until a confirmation. Returns `false` and does
    /// nothing while a stop dialog is open.
    pub fn prepare_session_stop(
        &mut self,
        stop: &crate::actions::SessionStop,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(request) = self.actions.open_stop(&stop.key()) else {
            return false;
        };
        self.make_session_stop_plans(request, stop.clone(), cx);
        true
    }

    /// Makes new plans in the open stop dialog of `stop`.
    pub fn renew_session_stop(
        &mut self,
        stop: &crate::actions::SessionStop,
        cx: &mut Context<Self>,
    ) {
        if let Some(request) = self.actions.renew_stop(&stop.key()) {
            self.make_session_stop_plans(request, stop.clone(), cx);
        }
    }

    /// Records the consent of the user to end a session that can have work
    /// in progress, in the open stop dialog.
    pub fn set_busy_consent(&mut self, consent: bool, cx: &mut Context<Self>) {
        self.actions.busy_consent = consent;
        cx.notify();
    }

    fn make_session_stop_plans(
        &self,
        request: u64,
        stop: crate::actions::SessionStop,
        cx: &mut Context<Self>,
    ) {
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.prepare_session_stop(&stop) })
                .await;
            if this
                .update(cx, |model, cx| {
                    let proposal: Proposal = match result {
                        Ok(proposal) => Proposal::Ready(Arc::new(proposal)),
                        Err(state) => Proposal::Failed(state),
                    };
                    if model.actions.finish_stop(request, proposal) {
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the plans were made");
            }
        })
        .detach();
    }

    /// Opens the detail dialog of `subject` and reads its detail on a
    /// background thread.
    pub fn open_detail(
        &mut self,
        subject: crate::actions::detail::DetailSubject,
        cx: &mut Context<Self>,
    ) {
        self.detail_dialog.detail = Some((subject, DetailState::Reading));
        self.detail_dialog.command_line = None;
        self.detail_dialog.command_line_request =
            self.detail_dialog.command_line_request.wrapping_add(1);
        self.read_detail(cx);
    }

    /// Reads the detail of the open dialog again, for example after a
    /// change of a protection.
    fn read_detail(&mut self, cx: &mut Context<Self>) {
        let Some((subject, _)) = &self.detail_dialog.detail else {
            return;
        };
        let subject = subject.clone();
        self.detail_dialog.detail_request = self.detail_dialog.detail_request.wrapping_add(1);
        let request: u64 = self.detail_dialog.detail_request;
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.notify();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.process_detail(&subject) })
                .await;
            if this
                .update(cx, |model, cx| {
                    if model.detail_dialog.detail_request != request {
                        return;
                    }
                    if let Some((_, state)) = &mut model.detail_dialog.detail {
                        *state = match result {
                            Ok(detail) => DetailState::Ready(Arc::new(detail)),
                            Err(state) => DetailState::Failed(state),
                        };
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the detail was read");
            }
        })
        .detach();
    }

    /// Reads the command line of the process of the open detail now
    /// (`GUI-09`). The value is shown in the dialog only.
    pub fn read_command_line(&mut self, cx: &mut Context<Self>) {
        let Some((_, DetailState::Ready(detail))) = &self.detail_dialog.detail else {
            return;
        };
        let Some((pid, start)) = detail.generation else {
            return;
        };
        self.detail_dialog.command_line = Some(crate::actions::detail::CommandLineState::Reading);
        self.detail_dialog.command_line_request =
            self.detail_dialog.command_line_request.wrapping_add(1);
        let request: u64 = self.detail_dialog.command_line_request;
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.notify();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let line = cx
                .background_spawn(async move { port.command_line(pid, start) })
                .await;
            if this
                .update(cx, |model, cx| {
                    if model.detail_dialog.command_line_request == request
                        && model.detail_dialog.detail.is_some()
                    {
                        model.detail_dialog.command_line = Some(line);
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the command line was read");
            }
        })
        .detach();
    }

    /// Closes the detail dialog. The command line goes with it.
    pub fn close_detail(&mut self, cx: &mut Context<Self>) {
        self.detail_dialog.detail = None;
        self.detail_dialog.command_line = None;
        self.detail_dialog.detail_request = self.detail_dialog.detail_request.wrapping_add(1);
        self.detail_dialog.command_line_request =
            self.detail_dialog.command_line_request.wrapping_add(1);
        cx.notify();
    }

    /// Closes the stop dialog. Its plans are not recorded.
    pub fn close_stop(&mut self, cx: &mut Context<Self>) {
        self.actions.close_stop();
        cx.notify();
    }

    /// The work that only an open window needs ends: the preparation of a
    /// cleanup plan and the folder-size scan are cancelled, and so is the
    /// inspection of the cleanup rules, which keeps no result.
    pub fn cancel_window_work(&mut self, cx: &mut Context<Self>) {
        self.window_generation = self.window_generation.wrapping_add(1);
        self.pending_scan = None;
        self.rescan_once = false;
        self.stop_remeasure();
        self.close_detail(cx);
        self.close_cleanup(cx);
        self.close_queue(cx);
        self.cancel_scan();
        self.cancel_inspection(cx);
    }

    pub fn read_growth(&mut self, days: u32, cx: &mut Context<Self>) {
        if self.growth_days != days {
            self.growth = Loadable::Loading;
            self.growth_days = days;
        } else if self.growth_pending {
            return;
        }
        self.growth_pending = true;
        self.growth_run = self.growth_run.wrapping_add(1);
        let run = self.growth_run;
        let source = Arc::clone(&self.source);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let (result, forecast) = cx
                .background_spawn(
                    async move { (source.rule_growth(days), source.warning_forecast()) },
                )
                .await;
            let _alive = this
                .update(cx, |model, cx| {
                    if model.growth_run == run {
                        model.growth_pending = false;
                        model.growth_checked_at = Some(SystemTime::now());
                        model.growth = loaded(result);
                        model.warning_forecast = loaded(forecast);
                        cx.notify();
                    }
                })
                .is_ok();
        })
        .detach();
        cx.notify();
    }

    /// Inspects the cleanup rules on a background thread, unless an
    /// inspection runs. The inspection is read-only and bounded. It does
    /// not start while memory pressure is not normal, and it waits for the
    /// first host reading.
    pub fn inspect_cleanup(&mut self, cx: &mut Context<Self>) {
        if self.inspection == Inspection::Running {
            return;
        }
        self.read_growth(self.growth_days, cx);
        match scan_allowed(&self.host) {
            ScanGate::Start => {}
            ScanGate::Wait => {
                self.inspection = Inspection::Waiting;
                return;
            }
            ScanGate::Refuse(_) => {
                if !matches!(self.cleanup, Loadable::Ready(_) | Loadable::Stale(_)) {
                    self.cleanup = Loadable::Unavailable(INSPECTION_PRESSURE_REFUSAL.to_owned());
                }
                cx.notify();
                return;
            }
        }
        self.inspection = Inspection::Running;
        let cancel: CancellationToken = CancellationToken::new();
        self.inspection_cancel = Some(cancel.clone());
        self.inspection_run = self.inspection_run.wrapping_add(1);
        let run: u64 = self.inspection_run;
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.inspect_rules(&cancel) })
                .await;
            if this
                .update(cx, |model, cx| {
                    // A cancelled inspection, and one that a later start
                    // replaced, record nothing.
                    if model.inspection_run != run {
                        return;
                    }
                    model.inspection = Inspection::Idle;
                    model.inspection_cancel = None;
                    // A later inspection lays out the reclaim chart again,
                    // so the removal of each tile ends with it.
                    if result.is_ok() {
                        model.cleanup_book.inspection_shown();
                    }
                    model.cleanup = loaded(result);
                    model.checked_history = None;
                    model.check_operations(cx);
                    model.read_exclusions(cx);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the model closed before the inspection finished");
            }
        })
        .detach();
    }

    /// Reads the path exclusions of the configuration in effect, with their
    /// measured sizes, on a background thread.
    pub fn read_exclusions(&mut self, cx: &mut Context<Self>) {
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        let cancel: CancellationToken = CancellationToken::new();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.exclusions(&cancel) })
                .await;
            if this
                .update(cx, |model, cx| {
                    model.exclusions = loaded(result);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the model closed before the read finished");
            }
        })
        .detach();
    }

    /// Cancels the inspection of the cleanup rules that runs or waits. The
    /// inspection stops at its next check; its result is dropped, the
    /// earlier result stays, and a later call of [`Self::inspect_cleanup`]
    /// starts a new inspection.
    pub fn cancel_inspection(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.inspection_cancel.take() {
            cancel.cancel();
        }
        if self.inspection != Inspection::Idle {
            self.inspection = Inspection::Idle;
            cx.notify();
        }
        self.inspection_run = self.inspection_run.wrapping_add(1);
    }

    /// Whether an inspection of the cleanup rules runs or waits for the
    /// first host reading.
    #[must_use]
    pub fn is_inspecting(&self) -> bool {
        self.inspection != Inspection::Idle
    }

    /// Inspects the cleanup rules when no inspection result is here.
    pub fn ensure_cleanup(&mut self, cx: &mut Context<Self>) {
        if matches!(self.cleanup, Loadable::Loading) {
            self.inspect_cleanup(cx);
        }
    }

    /// Sets the options of the plan of `rule`.
    pub fn set_cleanup_options(
        &mut self,
        rule: &str,
        options: CleanupOptions,
        cx: &mut Context<Self>,
    ) {
        self.cleanup_book.set_options(rule, options);
        cx.notify();
    }

    /// Opens the plan dialog of `rule` and makes its plan on a background
    /// thread with the options of the rule. Nothing is recorded until a
    /// confirmation. Returns `false` and does nothing while a plan dialog
    /// is open.
    pub fn prepare_cleanup(&mut self, rule: &str, kind: PlanKind, cx: &mut Context<Self>) -> bool {
        // The window has at most one dialog: the queue takes its place.
        if self.cleanup_book.queue.is_open() {
            return false;
        }
        let Some((request, cancel)) = self.cleanup_book.open(rule) else {
            return false;
        };
        self.make_cleanup_plan(request, cancel, rule, kind, cx);
        true
    }

    /// Sets the entries of a saved scan that the next Trash plan of the
    /// window binds (`STOR-13`). The plan dialog of the key [`TRASH_PLAN`](crate::actions::cleanup::TRASH_PLAN)
    /// reads it when it makes the plan.
    pub fn set_trash_selection(&mut self, selection: TrashSelection) {
        self.trash_selection = Some(selection);
    }

    /// Sets the worktree that the next worktree plan of the window binds
    /// (`WT-03`). The plan dialog of the worktree rule reads it when it
    /// makes the plan.
    pub fn set_worktree_selection(&mut self, selection: WorktreeSelection) {
        self.cleanup_book.worktree = Some(selection);
    }

    /// Sets the second confirmation of a worktree plan with work: the user
    /// checked that the listed work goes to the Trash.
    pub fn set_work_confirmed(&mut self, confirmed: bool, cx: &mut Context<Self>) {
        self.cleanup_book.work_confirmed = confirmed;
        cx.notify();
    }

    /// Makes a new plan in the open plan dialog of `rule`.
    pub fn renew_cleanup(&mut self, rule: &str, kind: PlanKind, cx: &mut Context<Self>) {
        if let Some((request, cancel)) = self.cleanup_book.renew(rule) {
            self.make_cleanup_plan(request, cancel, rule, kind, cx);
        }
    }

    fn make_cleanup_plan(
        &self,
        request: u64,
        cancel: CancellationToken,
        rule: &str,
        kind: PlanKind,
        cx: &mut Context<Self>,
    ) {
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        let plan_request = CleanupRequest {
            rule: rule.to_owned(),
            kind,
            options: self.cleanup_book.options(rule),
            cancel,
            selection: (kind == PlanKind::Trash)
                .then(|| self.trash_selection.clone())
                .flatten(),
            worktree: (kind == PlanKind::Worktree)
                .then(|| self.cleanup_book.worktree.clone())
                .flatten(),
        };
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.prepare_cleanup(&plan_request) })
                .await;
            if this
                .update(cx, |model, cx| {
                    let draft: CleanupDraft = match result {
                        Ok(proposal) => CleanupDraft::Ready(Arc::new(proposal)),
                        Err(state) => CleanupDraft::Failed(state),
                    };
                    if model.cleanup_book.finish(request, draft) {
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the plan was made");
            }
        })
        .detach();
    }

    /// Opens the approval queue of the selected rules that have a plan, and
    /// makes their plans one after the other on a background thread.
    /// Returns `false` and does nothing while a dialog is open or when no
    /// selected rule has a plan.
    pub fn review_queue(&mut self, cx: &mut Context<Self>) -> bool {
        if self.cleanup_book.queue.is_open() || self.cleanup_book.dialog.is_some() {
            return false;
        }
        let rules: Vec<(String, PlanKind)> = match &self.cleanup {
            Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => snapshot
                .rules
                .iter()
                .filter(|rule| self.cleanup_book.queue.selection.contains(&rule.rule))
                // A worktree plan needs one worktree: it has its own dialog.
                .filter_map(|rule| rule.plan.map(|kind| (rule.rule.clone(), kind)))
                .filter(|(_, kind)| *kind != PlanKind::Worktree)
                .collect(),
            _ => Vec::new(),
        };
        self.review_rules(rules, cx)
    }

    /// Opens the approval queue of `rules` and makes their plans. Returns
    /// `false` and does nothing while a dialog is open or with no rule.
    pub fn review_rules(&mut self, rules: Vec<(String, PlanKind)>, cx: &mut Context<Self>) -> bool {
        if rules.is_empty()
            || self.cleanup_book.queue.is_open()
            || self.cleanup_book.dialog.is_some()
        {
            return false;
        }
        for (rule, _) in &rules {
            self.cleanup_book.queue.selection.insert(rule.clone());
        }
        let run: u64 = self.cleanup_book.queue.open(rules);
        self.continue_queue(run, cx);
        true
    }

    /// Makes the waiting plans of queue `run`, one after the other, on one
    /// background task. A closed or replaced queue ends the task.
    fn continue_queue(&mut self, run: u64, cx: &mut Context<Self>) {
        if !self.cleanup_book.queue.start_preparing(run) {
            return;
        }
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            loop {
                let next = this
                    .update(cx, |model, cx| {
                        let next = model.cleanup_book.queue.next(run);
                        cx.notify();
                        next.map(|(index, rule, kind, cancel)| {
                            let request = CleanupRequest {
                                options: model.cleanup_book.options(&rule),
                                rule,
                                kind,
                                cancel,
                                selection: None,
                                worktree: None,
                            };
                            (index, request)
                        })
                    })
                    .ok()
                    .flatten();
                let Some((index, request)) = next else {
                    break;
                };
                let port: Arc<dyn ActionPort> = Arc::clone(&port);
                let result = cx
                    .background_spawn(async move { port.prepare_cleanup(&request) })
                    .await;
                if this
                    .update(cx, |model, cx| {
                        model.cleanup_book.queue.finish(run, index, result);
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    /// Applies the plan of row `index` of the queue: one request of the
    /// queue of the journal. An expired plan is refused and stays.
    pub fn apply_queue_row(&mut self, index: usize, cx: &mut Context<Self>) {
        // A rule whose last request still waits takes no second one: the row
        // stays, so that it can be applied later.
        let busy: bool = self
            .cleanup_book
            .queue
            .rule(index)
            .is_some_and(|rule| self.actions.is_busy(&Slot::Cleanup(rule.to_owned())));
        if !busy && let Some(proposal) = self.cleanup_book.queue.apply(index, SystemTime::now()) {
            self.run_action(Action::Clean { proposal }, cx);
        }
        cx.notify();
    }

    /// Dismisses the plan of row `index`. It is not recorded.
    pub fn dismiss_queue_row(&mut self, index: usize, cx: &mut Context<Self>) {
        self.cleanup_book.queue.dismiss(index);
        cx.notify();
    }

    /// Makes the plan of row `index` again.
    pub fn renew_queue_row(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(run) = self.cleanup_book.queue.renew(index, SystemTime::now()) {
            self.continue_queue(run, cx);
        }
        cx.notify();
    }

    /// Closes the queue: the preparation that runs is cancelled, and no
    /// plan is recorded.
    pub fn close_queue(&mut self, cx: &mut Context<Self>) {
        self.cleanup_book.queue.close();
        cx.notify();
    }

    /// Closes the plan dialog. Its plan is not recorded.
    pub fn close_cleanup(&mut self, cx: &mut Context<Self>) {
        self.cleanup_book.close();
        cx.notify();
    }

    /// Opens the confirmation of a deletion of the history before
    /// `before` and counts the records on a background thread, as
    /// `history prune` does first. Nothing is deleted.
    pub fn prepare_prune(&mut self, before: svalnir_core::time::WallTime, cx: &mut Context<Self>) {
        self.prune_request = self.prune_request.wrapping_add(1);
        let request: u64 = self.prune_request;
        self.prune_dialog = Some((before, PruneDraft::Counting));
        cx.notify();
        let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { port.prune_count(before) })
                .await;
            if this
                .update(cx, |model, cx| {
                    if model.prune_request == request && model.prune_dialog.is_some() {
                        let draft: PruneDraft = match result {
                            Ok(count) => PruneDraft::Ready(count),
                            Err(state) => PruneDraft::Failed(state),
                        };
                        model.prune_dialog = Some((before, draft));
                        cx.notify();
                    }
                })
                .is_err()
            {
                tracing::debug!("the model closed before the count finished");
            }
        })
        .detach();
    }

    /// Closes the confirmation of a deletion of the history.
    pub fn close_prune(&mut self, cx: &mut Context<Self>) {
        self.prune_dialog = None;
        cx.notify();
    }

    /// Reads the outcome of each cleanup operation with a final record whose
    /// outcome the window did not read yet.
    fn read_cleanup_outcomes(&mut self, cx: &mut Context<Self>) {
        // The outcome line of a cleanup operation with a final record: the
        // removal that the executor verified and the observed capacity
        // change.
        for (slot, operation) in self.actions.outcomes_to_read() {
            if !self.stop_reads.insert(slot.clone()) {
                continue;
            }
            let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let id: String = operation.clone();
                let read = cx
                    .background_spawn(async move { port.cleanup_outcome(&id) })
                    .await;
                if this
                    .update(cx, |model, cx| {
                        model.stop_reads.remove(&slot);
                        match read {
                            Some(outcome) => {
                                // A command of the producer can leave most of
                                // its cache: its tile shows no removal.
                                if let Slot::Cleanup(rule) = &slot
                                    && !outcome.to_trash
                                    && outcome.scope.is_none()
                                {
                                    model.cleanup_book.set_removal(
                                        rule,
                                        Removal {
                                            verified: outcome.verified_targets,
                                            targets: outcome.targets,
                                        },
                                    );
                                }
                                model.actions.record_outcome(&slot, &operation, outcome);
                            }
                            None => model.actions.outcome_not_read(&slot, &operation),
                        }
                        cx.notify();
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
    }

    /// Reads the request of each stop that waits for admission, and the
    /// operation of each stop that waits for the exit, and records their
    /// answers. A wait longer than [`STOP_WAIT_LIMIT`] for the exit ends as
    /// "exit not confirmed", and a wait for admission after the expiry of
    /// its plan ends as "not answered", so that the control takes a new
    /// request.
    fn read_waiting_stops(&mut self, cx: &mut Context<Self>) {
        // The reads start before the waits end, so that a wait for
        // admission whose time ends now has one last read of its request.
        for (slot, request) in self.actions.admissions() {
            if !self.stop_reads.insert(slot.clone()) {
                continue;
            }
            let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let id: String = request.clone();
                let state = cx
                    .background_spawn(async move { port.admission_state(&id) })
                    .await;
                if this
                    .update(cx, |model, cx| {
                        model.stop_reads.remove(&slot);
                        if let Some(state) = state {
                            model.actions.admit(&slot, &request, state);
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
        for (slot, operation) in self.actions.waiting() {
            if !self.stop_reads.insert(slot.clone()) {
                continue;
            }
            let port: Arc<dyn ActionPort> = Arc::clone(&self.port);
            // A cleanup operation that runs: its target results so far, for
            // the removal of its tile (`DESIGN.md` §6, "Removal").
            let cleanup: bool = matches!(slot, Slot::Cleanup(_));
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let id: String = operation.clone();
                let (read, progress) = cx
                    .background_spawn(async move {
                        let progress = if cleanup {
                            port.cleanup_progress(&id)
                        } else {
                            None
                        };
                        (port.operation_state(&id), progress)
                    })
                    .await;
                if this
                    .update(cx, |model, cx| {
                        model.stop_reads.remove(&slot);
                        if let (Slot::Cleanup(rule), Some((verified, targets))) = (&slot, progress)
                        {
                            model
                                .cleanup_book
                                .set_removal(rule, Removal { verified, targets });
                            cx.notify();
                        }
                        if let Some((phase, state)) = read {
                            model.actions.settle(&slot, &operation, phase, &state);
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
        self.read_cleanup_outcomes(cx);
        if self.actions.end_long_waits(Instant::now(), STOP_WAIT_LIMIT) {
            cx.notify();
        }
    }

    /// Sets the topics that the screen in front shows and reads them now.
    pub fn set_topics(&mut self, topics: &[Topic], cx: &mut Context<Self>) {
        self.topics = topics.to_vec();
        self.refresh_topics(true, cx);
    }

    /// The topics that the screen in front shows.
    #[must_use]
    pub fn topics(&self) -> &[Topic] {
        &self.topics
    }

    /// Sets the topics that the model reads at each poll whatever screen is
    /// in front, and reads them now.
    pub fn set_standing_topics(&mut self, topics: &[Topic], cx: &mut Context<Self>) {
        self.standing = topics.to_vec();
        self.refresh_topics(false, cx);
    }

    /// The topics that the model reads at each poll whatever screen is in
    /// front.
    #[must_use]
    pub fn standing_topics(&self) -> &[Topic] {
        &self.standing
    }

    /// Starts the reads of the topics. The capability probes start a
    /// process, so they run only when `probes` is true.
    fn refresh_topics(&mut self, probes: bool, cx: &mut Context<Self>) {
        let mut topics: Vec<Topic> = self.topics.clone();
        for topic in &self.standing {
            if !topics.contains(topic) {
                topics.push(*topic);
            }
        }
        for topic in topics {
            match topic {
                Topic::Memory => start_read!(
                    self,
                    cx,
                    memory,
                    |source: &dyn DataSource| source.memory(),
                    |model: &mut Self, result| model.memory = loaded(result)
                ),
                Topic::Processes => start_read!(
                    self,
                    cx,
                    processes,
                    |source: &dyn DataSource| source.processes(),
                    |model: &mut Self, result| model.processes = loaded(result)
                ),
                Topic::Sessions => start_read!(
                    self,
                    cx,
                    sessions,
                    |source: &dyn DataSource| source.sessions(),
                    |model: &mut Self, result| model.sessions = loaded(result)
                ),
                Topic::Automation => start_read!(
                    self,
                    cx,
                    automation,
                    |source: &dyn DataSource| source.automation(),
                    |model: &mut Self, result| model.automation = Loadable::Ready(Arc::new(result))
                ),
                Topic::Controller => start_read!(
                    self,
                    cx,
                    controller,
                    |source: &dyn DataSource| source.controller(),
                    |model: &mut Self, result| model.controller = Loadable::Ready(Arc::new(result))
                ),
                Topic::History => start_read!(
                    self,
                    cx,
                    history,
                    |source: &dyn DataSource| source.history(),
                    |model: &mut Self, result| {
                        model.history_records = Loadable::Ready(Arc::new(result));
                    }
                ),
                Topic::Storage => {
                    self.refresh_archive(probes, cx);
                    if probes || monitoring_due(self.growth_checked_at, SystemTime::now()) {
                        self.read_growth(self.growth_days, cx);
                    }
                }
                Topic::Trash => {
                    let now: SystemTime = SystemTime::now();
                    if !self.in_flight.trash && trash_read_due(self.trash_read_at, now) {
                        self.trash_read_at = Some(now);
                        start_read!(
                            self,
                            cx,
                            trash,
                            |source: &dyn DataSource| source.trash(),
                            |model: &mut Self, result| model.trash = loaded(result)
                        );
                    }
                }
                Topic::Diagnostics => {
                    if probes {
                        start_read!(
                            self,
                            cx,
                            diagnostics,
                            |source: &dyn DataSource| source.diagnostics(),
                            |model: &mut Self, result| {
                                model.diagnostics = Loadable::Ready(Arc::new(result));
                            }
                        );
                    }
                }
            }
        }
    }

    /// Stores one host reading: the latest value and the history sample.
    fn apply_host(&mut self, result: Result<HostSnapshot, String>) {
        self.host = match result {
            Ok(snapshot) => {
                crate::data::model::push_bounded(
                    &mut self.history,
                    crate::data::model::HostSample::of(&snapshot),
                    crate::data::model::HISTORY_MAX,
                );
                Loadable::Ready(Arc::new(snapshot))
            }
            Err(reason) => Loadable::Unavailable(reason),
        };
        self.last_refresh = Some(SystemTime::now());
    }

    /// Starts the reads; the host read only when `host` is true, and the
    /// capability probes only when `probes` is true.
    fn refresh_kinds(&mut self, host: bool, probes: bool, cx: &mut Context<Self>) {
        self.refresh_topics(probes, cx);
        if host && !self.in_flight.host {
            self.in_flight.host = true;
            let source: Arc<dyn DataSource> = Arc::clone(&self.source);
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let result = cx.background_spawn(async move { source.host() }).await;
                if this
                    .update(cx, |model, cx| {
                        model.in_flight.host = false;
                        model.apply_host(result);
                        model.mark_stale();
                        if let Some(root) = model.pending_scan.take() {
                            model.start_scan(&root, cx);
                        }
                        model.start_remeasure(cx);
                        if model.inspection == Inspection::Waiting {
                            model.inspection = Inspection::Idle;
                            model.inspect_cleanup(cx);
                        }
                        cx.notify();
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
        if !self.in_flight.agent {
            self.in_flight.agent = true;
            let source: Arc<dyn DataSource> = Arc::clone(&self.source);
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let snapshot = cx.background_spawn(async move { source.agent() }).await;
                if this
                    .update(cx, |model, cx| {
                        model.in_flight.agent = false;
                        model.agent = Loadable::Ready(Arc::new(snapshot));
                        cx.notify();
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
        if !self.in_flight.service {
            self.in_flight.service = true;
            let source: Arc<dyn DataSource> = Arc::clone(&self.source);
            cx.spawn(async move |this, cx: &mut AsyncApp| {
                let snapshot = cx.background_spawn(async move { source.service() }).await;
                if this
                    .update(cx, |model, cx| {
                        model.in_flight.service = false;
                        model.service = Loadable::Ready(Arc::new(snapshot));
                        cx.notify();
                    })
                    .is_err()
                {
                    tracing::debug!("the model closed before the read finished");
                }
            })
            .detach();
        }
    }

    /// Turns a `Ready` value that is stale into `Stale`.
    fn mark_stale(&mut self) {
        let now: SystemTime = SystemTime::now();
        let interval: Duration = next_interval(self.active);
        age(&mut self.host, now, interval);
        age(&mut self.agent, now, interval);
        age(&mut self.service, now, interval);
        age(&mut self.memory, now, interval);
        age(&mut self.processes, now, interval);
        age(&mut self.sessions, now, interval);
        age(&mut self.automation, now, interval);
        age(&mut self.controller, now, interval);
        age(&mut self.history_records, now, interval);
        if let Loadable::Ready(snapshot) = &self.cleanup
            && !now
                .duration_since(snapshot.captured_at)
                .is_ok_and(|age| age < Duration::from_mins(15))
        {
            self.cleanup = Loadable::Stale(Arc::clone(snapshot));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(root: &str, ended: ScanEnd) -> Arc<ScanSummary> {
        Arc::new(ScanSummary {
            root_identity: None,
            root: PathBuf::from(root),
            children: Vec::new(),
            total_logical: 0,
            total_allocated: 0,
            entries_examined: 0,
            complete: true,
            ended,
            gaps: Vec::new(),
            elapsed: None,
            finished_at: SystemTime::UNIX_EPOCH,
            categories: CategoryState::Unavailable("not requested".to_owned()),
            largest_files: Vec::new(),
            kinds: None,
            largest_directories: Vec::new(),
            scan_id: None,
            save_problem: None,
            saved: false,
            index: None,
            index_position: None,
            stale: std::collections::BTreeSet::new(),
            remeasured: std::collections::BTreeSet::new(),
        })
    }

    #[test]
    fn a_scan_keeps_one_earlier_result_for_each_root() {
        let mut records: Vec<ScanRecord> = Vec::new();
        let first = summary("/a", ScanEnd::Finished);
        record_scan(&mut records, &first);
        assert!(records[0].earlier.is_none());
        let second = summary("/a", ScanEnd::Finished);
        record_scan(&mut records, &second);
        assert_eq!(records.len(), 1);
        assert!(
            records[0]
                .earlier
                .as_ref()
                .is_some_and(|e| Arc::ptr_eq(e, &first))
        );
        // A cancelled scan replaces nothing.
        record_scan(&mut records, &summary("/a", ScanEnd::Cancelled));
        assert!(Arc::ptr_eq(&records[0].latest, &second));
    }

    #[test]
    fn at_most_eight_roots_stay() {
        let mut records: Vec<ScanRecord> = Vec::new();
        for index in 0..12 {
            record_scan(
                &mut records,
                &summary(&format!("/r{index}"), ScanEnd::Finished),
            );
        }
        assert_eq!(records.len(), SCAN_ROOTS_MAX);
        assert_eq!(records[0].latest.root, PathBuf::from("/r4"));
    }

    #[test]
    fn scan_allowed_by_pressure() {
        let snapshot = |pressure: Measured<PressureLevel>| -> Loadable<HostSnapshot> {
            Loadable::Ready(Arc::new(HostSnapshot {
                captured_at: SystemTime::UNIX_EPOCH,
                utc_offset: None,
                volume_name: None,
                disk_total: Measured::Unavailable(String::new()),
                disk_available: Measured::Unavailable(String::new()),
                disk_free: Measured::Unavailable(String::new()),
                pressure,
                memory_total: Measured::Unavailable(String::new()),
                swap_used: Measured::Unavailable(String::new()),
                swap_total: Measured::Unavailable(String::new()),
                source: "test",
            }))
        };
        let start = |host: &Loadable<HostSnapshot>| scan_allowed(host) == ScanGate::Start;
        let refused =
            |host: &Loadable<HostSnapshot>| matches!(scan_allowed(host), ScanGate::Refuse(_));
        assert!(start(&snapshot(Measured::Value(PressureLevel::Normal))));
        assert!(start(&snapshot(Measured::Unavailable("x".into()))));
        assert!(refused(&snapshot(Measured::Value(PressureLevel::Warning))));
        assert!(refused(&snapshot(Measured::Value(PressureLevel::Critical))));
        assert_eq!(scan_allowed(&Loadable::Loading), ScanGate::Wait);
        assert!(start(&Loadable::Unavailable("x".into())));
        let Loadable::Ready(stale) = snapshot(Measured::Value(PressureLevel::Normal)) else {
            return;
        };
        assert_eq!(
            scan_allowed(&Loadable::Stale(stale)),
            ScanGate::Refuse(STALE_REFUSAL)
        );
    }

    #[test]
    fn interval_follows_activity() {
        assert_eq!(next_interval(true), Duration::from_secs(2));
        assert_eq!(next_interval(false), Duration::from_secs(30));
    }

    #[test]
    fn stale_after_three_intervals() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let interval: Duration = Duration::from_secs(2);
        assert!(!is_stale(now - Duration::from_secs(6), now, interval));
        assert!(is_stale(now - Duration::from_secs(7), now, interval));
        // A small step of the clock back is not stale; a larger one is,
        // because the age is then not known.
        assert!(!is_stale(now + Duration::from_secs(1), now, interval));
        assert!(is_stale(now + Duration::from_secs(4), now, interval));
        assert!(is_stale(now + Duration::from_secs(60), now, interval));
    }
}
