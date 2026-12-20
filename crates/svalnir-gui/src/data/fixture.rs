//! Fixed data for screenshots and tests. Values are not measurements.

use super::folder_index::FolderRow;
use super::{
    DataSource,
    model::{
        AgentSnapshot, AgentState, CategoryOrigin, CategoryRow, CategoryState, CategoryView,
        ChildSize, FolderIndex, GapRow, GuardRow, HostSnapshot, KindRow, LargeItem, Measured,
        OperationPhase, OperationRow, PressureLevel, ProvisionalNote, ScanEnd, ScanProgress,
        ScanSummary, ServiceSnapshot,
    },
};
use super::{
    fixture_records,
    records::{
        AutomationSnapshot, ControllerSnapshot, DiagnosticsSnapshot, HistorySnapshot,
        MemorySnapshot, ProcessesSnapshot,
    },
};
use crate::actions::{
    ActionPort,
    fixture::{ActionScript, FixturePort},
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use svalnir_agent::{client::storage::FolderChoice, scan::CancellationToken};
use svalnir_core::{
    grant::GuardStanding,
    policy::PolicyId,
    storage::{PersonalKind, StorageCategory},
};

const GB: u64 = 1_000_000_000;

/// The share of each storage category of a fixture scan, in thousandths, in
/// the order of the list (`docs/RESOURCE_MODEL.md` section 8). The sum is
/// 1000, so the rows of a fixture split its total exactly.
const CATEGORY_SHARES: [u64; 12] = [92, 168, 104, 86, 61, 97, 188, 121, 31, 44, 0, 8];

/// The category rows that split `allocated` and `logical` by
/// `CATEGORY_SHARES`; the last row takes the remainder, so each sum is
/// the total.
#[must_use]
pub fn fixture_categories(allocated: u64, logical: u64) -> Vec<CategoryRow> {
    let mut rows: Vec<CategoryRow> = StorageCategory::ALL
        .iter()
        .zip(CATEGORY_SHARES)
        .map(|(category, share)| CategoryRow {
            category: *category,
            allocated: allocated / 1000 * share,
            logical: logical / 1000 * share,
        })
        .collect();
    let allocated_sum: u64 = rows.iter().map(|row| row.allocated).sum();
    let logical_sum: u64 = rows.iter().map(|row| row.logical).sum();
    if let Some(last) = rows.last_mut() {
        last.allocated += allocated - allocated_sum;
        last.logical += logical - logical_sum;
    }
    rows
}

/// The largest files of a fixture scan: name, parent below the root, size
/// in tenths of a GB, age in days, and kind.
const LARGE_FILES: [(&str, &str, u64, u64, &str); 6] = [
    (
        "Ventura.vmwarevm",
        "Virtual Machines.localized",
        412,
        40,
        "virtual_machine",
    ),
    ("talk-2026.mov", "Movies/Conference", 187, 12, "video"),
    ("llama-7b.gguf", "Developer/models", 136, 3, "model"),
    ("Xcode_17.xip", "Downloads", 121, 60, "archive"),
    ("photos-2025.zip", "Pictures/Archive", 84, 200, "archive"),
    ("dataset.parquet", "Developer/data/project", 52, 1, "other"),
];

/// The largest directories of a fixture scan: path below the root, size in
/// tenths of a GB, and age in days.
const LARGE_DIRECTORIES: [(&str, u64, u64); 6] = [
    ("Library/Developer/CoreSimulator", 214, 2),
    ("Library/Caches", 96, 0),
    ("Developer/github/app/node_modules", 71, 5),
    ("Library/Containers/com.docker.docker", 64, 1),
    ("Developer/github/app-repo", 48, 0),
    ("Pictures/Photos Library.photoslibrary", 46, 30),
];

const DAY: Duration = Duration::from_hours(24);

/// The largest files of the fixture scan of `root`.
fn fixture_large_files(root: &Path) -> Vec<LargeItem> {
    LARGE_FILES
        .iter()
        .map(|(name, parent, tenth_gb, days, kind)| {
            let parent: PathBuf = root.join(parent);
            LargeItem {
                path: parent.join(name),
                name: (*name).to_owned(),
                parent: parent.display().to_string(),
                logical: tenth_gb * GB / 10,
                allocated: tenth_gb * GB / 10 + GB / 1000,
                modified: SystemTime::now().checked_sub(DAY * u32::try_from(*days).unwrap_or(0)),
                kind: Some(kind),
                label: svalnir_core::storage::ItemLabel::of_file(name.as_bytes())
                    .or_else(|| svalnir_core::storage::ItemLabel::of_directory(name.as_bytes()))
                    .map(svalnir_core::storage::ItemLabel::display_name),
            }
        })
        .collect()
}

const KIND_FILES: [(&str, &str, u64, u64); 16] = [
    ("talk-2026.mov", "Movies/Conference", 1870, 12),
    ("trip-iceland.mp4", "Movies", 640, 400),
    ("screen-recording.mov", "Desktop", 210, 2),
    ("IMG_4810.heic", "Pictures/Photos", 9, 30),
    ("panorama.tiff", "Pictures", 48, 700),
    ("poster.psd", "Documents/Design", 132, 90),
    ("album-master.flac", "Music/Masters", 112, 1_200),
    ("interview.m4a", "Documents/Audio", 31, 45),
    ("photos-2025.zip", "Pictures/Archive", 840, 200),
    ("project-backup.tar", "Documents", 260, 520),
    ("Xcode_17.xip", "Downloads", 1210, 60),
    ("Docker.dmg", "Downloads", 61, 15),
    ("ubuntu-26.04.iso", "Downloads", 590, 300),
    ("thesis.pdf", "Documents/University", 22, 900),
    ("budget-2026.xlsx", "Documents", 3, 4),
    ("manual.pdf", "Downloads", 15, 120),
];

fn fixture_kinds(root: &Path) -> Vec<KindRow> {
    PersonalKind::ALL
        .iter()
        .enumerate()
        .map(|(position, kind)| {
            let largest: Vec<LargeItem> = KIND_FILES
                .iter()
                .filter(|(name, ..)| PersonalKind::from_name(name.as_bytes()) == Some(*kind))
                .map(|(name, parent, hundredth_gb, days)| {
                    let parent: PathBuf = root.join(parent);
                    LargeItem {
                        path: parent.join(name),
                        name: (*name).to_owned(),
                        parent: parent.display().to_string(),
                        logical: hundredth_gb * GB / 100,
                        allocated: hundredth_gb * GB / 100 + GB / 1000,
                        modified: SystemTime::now()
                            .checked_sub(DAY * u32::try_from(*days).unwrap_or(0)),
                        kind: Some(
                            svalnir_core::storage::FileKind::from_name(name.as_bytes()).id(),
                        ),
                        label: svalnir_core::storage::ItemLabel::of_file(name.as_bytes())
                            .map(svalnir_core::storage::ItemLabel::display_name),
                    }
                })
                .collect();
            let omitted: u64 = [412, 2_840, 96, 7, 3, 1_310][position];
            let rest: u64 = omitted * GB / 400;
            KindRow {
                kind: *kind,
                logical: largest.iter().map(|item| item.logical).sum::<u64>() + rest,
                allocated: largest.iter().map(|item| item.allocated).sum::<u64>()
                    + rest
                    + rest / 20,
                files: largest.len() as u64 + omitted,
                largest,
                omitted,
            }
        })
        .collect()
}

/// The largest directories of the fixture scan of `root`.
fn fixture_large_directories(root: &Path) -> Vec<LargeItem> {
    LARGE_DIRECTORIES
        .iter()
        .map(|(relative, tenth_gb, days)| {
            let path: PathBuf = root.join(relative);
            LargeItem {
                name: path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                parent: path
                    .parent()
                    .map_or_else(String::new, |parent| parent.display().to_string()),
                logical: tenth_gb * GB / 10 * 9 / 10,
                allocated: tenth_gb * GB / 10,
                modified: SystemTime::now().checked_sub(DAY * u32::try_from(*days).unwrap_or(0)),
                kind: None,
                label: None,
                path,
            }
        })
        .collect()
}

/// The age of the saved scan of a fixture.
const SAVED_SCAN_AGE: Duration = Duration::from_hours(51);

/// The folders of the scan fixture: the name, the size in tenths of a GB, and
/// the density (allocated over logical) in percent.
/// The category of a fixture folder.
fn fixture_category(name: &str) -> StorageCategory {
    match name {
        "Library" => StorageCategory::Applications,
        "Developer" => StorageCategory::DeveloperData,
        "Pictures" => StorageCategory::Pictures,
        "Documents" => StorageCategory::Documents,
        "Movies" | "Music" => StorageCategory::Media,
        ".Trash" => StorageCategory::Trash,
        _ => StorageCategory::Other,
    }
}

/// The provisional note of the fixture scan: the folders of
/// `Library/Containers` are open regions.
fn fixture_provisional(root: &Path) -> ProvisionalNote {
    let containers: PathBuf = root.join("Library/Containers");
    let open: Vec<PathBuf> = [
        "com.example.mail",
        "com.example.notes",
        "com.example.photos",
        "com.example.music",
        "com.example.maps",
        "com.example.weather",
        "com.example.books",
        "com.example.news",
    ]
    .iter()
    .map(|name| containers.join(name))
    .collect();
    ProvisionalNote {
        logical: 180 * GB,
        allocated: 190 * GB,
        open_count: 37,
        open,
    }
}

/// The names of the subfolders of each fixture folder in the index, with
/// their part of the folder in percent.
const SUBFOLDERS: [(&str, u64); 4] = [
    ("Containers", 46),
    ("Caches", 24),
    ("Application Support", 18),
    ("Logs", 4),
];

/// The directory index of a fixture scan: the root, each folder child, and
/// four subfolders of each, with the rest of a folder as its direct files.
fn fixture_index(root: &Path, summary: &ScanSummary) -> Arc<FolderIndex> {
    let folders: Vec<&ChildSize> = summary
        .children
        .iter()
        .filter(|child| child.is_directory)
        .collect();
    let files: Vec<&ChildSize> = summary
        .children
        .iter()
        .filter(|child| !child.is_directory)
        .collect();
    let mut rows: Vec<FolderRow> = vec![FolderRow {
        parent: None,
        name: Vec::new(),
        logical: summary.total_logical,
        allocated: summary.total_allocated,
        entries: summary.entries_examined,
        file_logical: files.iter().map(|child| child.logical).sum(),
        file_allocated: files.iter().map(|child| child.allocated).sum(),
        files: u64::try_from(files.len()).unwrap_or(0),
        subdirectories: u64::try_from(folders.len()).unwrap_or(0),
        modified: None,
        category: Some(StorageCategory::Other),
        partial: !summary.complete,
    }];
    for folder in &folders {
        rows.push(FolderRow {
            parent: Some(0),
            name: folder.name.as_bytes().to_vec(),
            logical: folder.logical,
            allocated: folder.allocated,
            entries: folder.entries.unwrap_or(0),
            file_logical: folder.logical / 12,
            file_allocated: folder.allocated / 12,
            files: 9,
            // One subfolder more than the index has: the screen says that
            // the index has no record of it.
            subdirectories: u64::try_from(SUBFOLDERS.len()).unwrap_or(0) + 1,
            modified: folder.modified,
            category: folder.category,
            partial: false,
        });
    }
    for (position, folder) in folders.iter().enumerate() {
        let parent: u32 = u32::try_from(position + 1).unwrap_or(0);
        for (rank, (name, percent)) in SUBFOLDERS.iter().enumerate() {
            rows.push(FolderRow {
                parent: Some(parent),
                name: name.as_bytes().to_vec(),
                logical: folder.logical / 100 * percent,
                allocated: folder.allocated / 100 * percent,
                entries: folder.entries.unwrap_or(0) / 100 * percent,
                file_logical: folder.logical / 100 * percent,
                file_allocated: folder.allocated / 100 * percent,
                files: 20 + u64::try_from(rank).unwrap_or(0),
                subdirectories: 0,
                modified: folder.modified,
                category: folder.category,
                partial: false,
            });
        }
    }
    Arc::new(FolderIndex::new(root.to_path_buf(), rows, 200_000, 0))
}

const FOLDERS: [(&str, u64, u64); 7] = [
    ("Library", 614, 80),
    ("Developer", 482, 55),
    ("Pictures", 729, 100),
    ("Documents", 273, 95),
    ("Movies", 316, 100),
    ("Music", 98, 100),
    (".Trash", 141, 70),
];

/// A named fixture scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureScenario {
    /// Normal pressure, free space, agent running.
    Healthy,
    /// Warning pressure and high swap use.
    Pressure,
    /// Every measured value is unavailable.
    Unavailable,
    /// A snapshot that is 12 minutes old.
    Stale,
    /// The agent has no journal.
    AgentAbsent,
    /// A fixed sequence: each host reading is the next step. Available space
    /// falls with small steps up and down, swap rises in steps, and the
    /// pressure runs Normal, Warning, Critical, Normal, with three readings
    /// unavailable. See [`drift_step`].
    Drift,
}

impl FixtureScenario {
    /// Every scenario.
    pub const ALL: [Self; 6] = [
        Self::Healthy,
        Self::Pressure,
        Self::Unavailable,
        Self::Stale,
        Self::AgentAbsent,
        Self::Drift,
    ];

    /// The name on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Pressure => "pressure",
            Self::Unavailable => "unavailable",
            Self::Stale => "stale",
            Self::AgentAbsent => "agent-absent",
            Self::Drift => "drift",
        }
    }

    /// The scenario with `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.name() == name)
    }
}

/// A [`DataSource`] with fixed values.
#[derive(Debug, Clone)]
pub struct FixtureSource {
    scenario: FixtureScenario,
    pacing: Duration,
    /// Whether a reading has the offset of the local time zone.
    local_time: bool,
    /// The readings that the origin of the `drift` times lies in the past.
    lead: u32,
    /// The number of host readings taken, for the `drift` sequence.
    step: Arc<AtomicUsize>,
    /// The time of the first call, the origin of the `drift` times.
    base: Arc<OnceLock<SystemTime>>,
    /// The number of scans that started, for the changed sizes of a later scan.
    scans: Arc<AtomicUsize>,
    #[cfg(test)]
    pub(crate) monitoring: Option<PathBuf>,
    /// The answer of each state-changing action.
    actions: ActionScript,
    /// The first-run state, which keeps the writes of the view in memory.
    first_run: Arc<super::first_run::FixtureFirstRunPort>,
    /// The choice of the guarded folders, which an accepted choice of the
    /// window changes in memory.
    folders: Arc<Mutex<FolderChoice>>,
    /// Whether a scan has regions that need Full Disk Access.
    consent_denied: bool,
    complete_scans: bool,
    /// The age of the newest saved scan of the default root, when the
    /// fixture has one (`SCAN-09`).
    saved_scan_age: Option<Duration>,
    /// The paths that `measure_child` measured, in order (`STOR-14`).
    measured: Arc<Mutex<Vec<PathBuf>>>,
}

/// The time between two readings of the `drift` sequence.
pub const DRIFT_SPACING: Duration = Duration::from_secs(10);
/// The number of steps after which the `drift` sequence repeats.
pub const DRIFT_PERIOD: usize = 360;

/// The step of the `drift` sequence at which its operation is admitted.
pub const DRIFT_OPERATION_STEP: u32 = 50;

/// What a step of the `drift` sequence reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriftReading {
    /// No value can be read.
    Unavailable,
    /// The values: available bytes, used swap bytes, and the pressure.
    Values {
        /// The available space of the volume.
        available: u64,
        /// The used swap.
        swap_used: u64,
        /// The memory pressure.
        pressure: PressureLevel,
    },
}

/// The reading at `step` of the `drift` sequence. It has no randomness and
/// no clock. Pressure is Normal for steps 0 to 39, Warning for 40 to 54,
/// Critical for 55 to 59, and Normal again. Steps 20, 21, and 70 are
/// unavailable. The sequence repeats after [`DRIFT_PERIOD`] steps. Available space falls by 0.4 GB a step with a wobble of up to
/// 0.5 GB, so single steps go up too. Swap rises by 0.25 GB every 12 steps.
#[must_use]
pub fn drift_step(step: usize) -> DriftReading {
    // The sequence repeats, so a window that stays open keeps valid values:
    // the swap stays below its total and the available space above zero.
    let step: usize = step % DRIFT_PERIOD;
    if matches!(step, 20 | 21 | 70) {
        return DriftReading::Unavailable;
    }
    let wobble: [i64; 5] = [0, 5, -2, 4, -3];
    let fall: i64 = i64::try_from(step).unwrap_or(0) * 4;
    let tenths: i64 = 3000 - fall + wobble[step % 5];
    let available: u64 = u64::try_from(tenths).unwrap_or(0) * GB / 10;
    let swap_used: u64 = u64::try_from(step / 12).unwrap_or(0) * GB / 4;
    let pressure: PressureLevel = match step {
        40..=54 => PressureLevel::Warning,
        55..=59 => PressureLevel::Critical,
        _ => PressureLevel::Normal,
    };
    DriftReading::Values {
        available,
        swap_used,
        pressure,
    }
}

impl FixtureSource {
    /// Creates the source of `scenario`.
    #[must_use]
    pub fn new(scenario: FixtureScenario) -> Self {
        Self {
            scenario,
            pacing: Duration::ZERO,
            local_time: false,
            lead: 0,
            step: Arc::new(AtomicUsize::new(0)),
            base: Arc::new(OnceLock::new()),
            scans: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            monitoring: None,
            actions: ActionScript::of(scenario),
            first_run: Arc::new(super::first_run::FixtureFirstRunPort::new(
                super::first_run::FixtureFirstRun::Complete,
                fixture_records::diagnostics(scenario).capabilities,
            )),
            folders: Arc::new(Mutex::new(FolderChoice::Chosen(Vec::new()))),
            consent_denied: false,
            complete_scans: false,
            saved_scan_age: None,
            measured: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[must_use]
    pub const fn with_complete_scans(mut self) -> Self {
        self.complete_scans = true;
        self
    }

    /// The regions of a fixture scan that the totals do not cover.
    fn gaps(&self) -> Vec<GapRow> {
        let mut gaps: Vec<GapRow> = vec![GapRow {
            cause_text: "permission denied".to_owned(),
            count: 3,
            needs_full_disk_access: false,
        }];
        if self.consent_denied {
            gaps.push(GapRow {
                cause_text: "needs Full Disk Access".to_owned(),
                count: 2,
                needs_full_disk_access: true,
            });
        }
        gaps
    }

    /// Gives each scan two regions that need Full Disk Access.
    #[must_use]
    pub const fn with_consent_denied(mut self, denied: bool) -> Self {
        self.consent_denied = denied;
        self
    }

    /// The paths that the new measurements after an operation measured, in
    /// order (`STOR-14`).
    #[must_use]
    pub fn measured_children(&self) -> Vec<PathBuf> {
        self.measured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Gives the default root a newest saved scan of the age `age`, which
    /// the Storage screen shows until the window scans (`SCAN-09`). `None`
    /// gives no saved scan, as by default.
    #[must_use]
    pub const fn with_saved_scan(mut self, age: Option<Duration>) -> Self {
        self.saved_scan_age = age;
        self
    }

    /// Sets the choice of the guarded folders. Without it, the fixture has
    /// a choice that opens no guarded folder.
    #[must_use]
    pub fn with_folder_choice(self, choice: FolderChoice) -> Self {
        *self.folders.lock().unwrap_or_else(PoisonError::into_inner) = choice;
        self
    }

    /// Sets the first-run state. Without it, the first run is complete, so
    /// Overview shows.
    #[must_use]
    pub fn with_first_run(mut self, state: super::first_run::FixtureFirstRun) -> Self {
        self.first_run = Arc::new(super::first_run::FixtureFirstRunPort::new(
            state,
            fixture_records::diagnostics(self.scenario).capabilities,
        ));
        self
    }

    /// Sets the answer of each state-changing action. Without it, the
    /// scenario gives the answer ([`ActionScript::of`]).
    #[must_use]
    pub const fn with_actions(mut self, script: ActionScript) -> Self {
        self.actions = script;
        self
    }

    /// The origin of the `drift` times: the span of the seeded readings
    /// before the first call.
    fn origin(&self) -> SystemTime {
        *self.base.get_or_init(|| {
            let now: SystemTime = SystemTime::now();
            now.checked_sub(DRIFT_SPACING * self.lead).unwrap_or(now)
        })
    }

    /// Puts the origin of the `drift` times `readings` readings in the past,
    /// so that the last of the readings taken at launch has the time of the
    /// launch and none has a time in the future.
    #[must_use]
    pub fn with_seeded_readings(mut self, readings: usize) -> Self {
        self.lead = u32::try_from(readings.saturating_sub(1)).unwrap_or(u32::MAX);
        self
    }

    /// Gives each reading the offset of the local time zone, so that the
    /// times on screen are local. Without it the times are UTC, which keeps
    /// a test independent of the zone of the host.
    #[must_use]
    pub const fn with_local_time(mut self) -> Self {
        self.local_time = true;
        self
    }

    /// Sleeps `pacing` between the progress steps of a scan. The default is
    /// zero, so that a test does not wait.
    #[must_use]
    pub fn with_pacing(mut self, pacing: Duration) -> Self {
        self.pacing = pacing;
        self
    }
}

impl DataSource for FixtureSource {
    #[cfg(test)]
    fn monitoring_directory(&self) -> Option<&Path> {
        self.monitoring.as_deref()
    }

    fn host(&self) -> Result<HostSnapshot, String> {
        let mut now: SystemTime = SystemTime::now();
        let drift: Option<DriftReading> = (self.scenario == FixtureScenario::Drift).then(|| {
            let step: usize = self.step.fetch_add(1, Ordering::Relaxed);
            let spacing: u32 = u32::try_from(step).unwrap_or(u32::MAX);
            // A reading never has a time in the future.
            now = now.min(self.origin() + DRIFT_SPACING * spacing);
            drift_step(step)
        });
        let mut snapshot = HostSnapshot {
            captured_at: now,
            // A test has no local zone; the launch asks for it.
            utc_offset: self
                .local_time
                .then(|| crate::platform::utc_offset_seconds(now))
                .flatten(),
            volume_name: Some("/System/Volumes/Data".to_owned()),
            disk_total: Measured::Value(512 * GB),
            disk_available: Measured::Value(185 * GB + GB / 2),
            disk_free: Measured::Value(170 * GB),
            pressure: Measured::Value(PressureLevel::Normal),
            memory_total: Measured::Value(32 * GB),
            swap_used: Measured::Value(GB / 2),
            swap_total: Measured::Value(2 * GB),
            source: "fixture",
        };
        match self.scenario {
            FixtureScenario::Healthy | FixtureScenario::AgentAbsent => {}
            FixtureScenario::Drift => {
                if let Some(DriftReading::Values {
                    available,
                    swap_used,
                    pressure,
                }) = drift
                {
                    snapshot.disk_available = Measured::Value(available);
                    snapshot.disk_free = Measured::Value(available.saturating_sub(3 * GB));
                    snapshot.swap_used = Measured::Value(swap_used);
                    snapshot.swap_total = Measured::Value(8 * GB);
                    snapshot.pressure = Measured::Value(pressure);
                } else {
                    let no = |what: &str| -> String {
                        format!("{what} is not available in this reading")
                    };
                    snapshot.disk_total = Measured::Unavailable(no("disk total"));
                    snapshot.disk_available = Measured::Unavailable(no("disk available"));
                    snapshot.disk_free = Measured::Unavailable(no("disk free"));
                    snapshot.pressure = Measured::Unavailable(no("pressure"));
                    snapshot.memory_total = Measured::Unavailable(no("physical memory"));
                    snapshot.swap_used = Measured::Unavailable(no("swap used"));
                    snapshot.swap_total = Measured::Unavailable(no("swap total"));
                }
            }
            FixtureScenario::Pressure => {
                snapshot.pressure = Measured::Value(PressureLevel::Warning);
                snapshot.swap_used = Measured::Value(9 * GB);
                snapshot.swap_total = Measured::Value(10 * GB);
                snapshot.disk_available = Measured::Value(24 * GB);
                snapshot.disk_free = Measured::Value(20 * GB);
            }
            FixtureScenario::Unavailable => {
                let no =
                    |what: &str| -> String { format!("{what} is not available in this fixture") };
                snapshot.volume_name = None;
                snapshot.disk_total = Measured::Unavailable(no("disk total"));
                snapshot.disk_available = Measured::Unavailable(no("disk available"));
                snapshot.disk_free = Measured::Unavailable(no("disk free"));
                snapshot.pressure = Measured::Unavailable(no("pressure"));
                snapshot.memory_total = Measured::Unavailable(no("physical memory"));
                snapshot.swap_used = Measured::Unavailable(no("swap used"));
                snapshot.swap_total = Measured::Unavailable(no("swap total"));
            }
            FixtureScenario::Stale => {
                snapshot.captured_at = now.checked_sub(Duration::from_mins(12)).unwrap_or(now);
            }
        }
        Ok(snapshot)
    }

    fn agent(&self) -> AgentSnapshot {
        let state: AgentState = match self.scenario {
            FixtureScenario::AgentAbsent => AgentState::NoJournal,
            FixtureScenario::Unavailable => {
                AgentState::Unknown("The status record cannot be read in this fixture.".to_owned())
            }
            _ => AgentState::Reporting {
                since: SystemTime::now(),
            },
        };
        AgentSnapshot {
            state,
            agent_version: fixture_agent_version(self.scenario),
            captured_at: SystemTime::now(),
        }
    }

    fn service(&self) -> ServiceSnapshot {
        let now: SystemTime = SystemTime::now();
        let present: bool = self.scenario != FixtureScenario::AgentAbsent;
        let standing = |policy: PolicyId| -> GuardStanding {
            let active: bool = match self.scenario {
                FixtureScenario::Healthy | FixtureScenario::Stale | FixtureScenario::Drift => {
                    policy == PolicyId::DiskGuard
                }
                FixtureScenario::Pressure => true,
                FixtureScenario::Unavailable | FixtureScenario::AgentAbsent => false,
            };
            if active {
                GuardStanding::Active
            } else if present {
                GuardStanding::Disabled
            } else {
                GuardStanding::NoActiveRevision
            }
        };
        let mut snapshot = ServiceSnapshot {
            journal_present: present,
            active_revision: present.then(|| "rev-fixture-1".to_owned()),
            guards: PolicyId::ALL
                .iter()
                .map(|policy| GuardRow::new(policy.as_str(), standing(*policy)))
                .collect(),
            latest_operation: None,
            problems: Vec::new(),
            captured_at: now,
        };
        match self.scenario {
            FixtureScenario::Healthy | FixtureScenario::Stale => {
                snapshot.latest_operation = Some(OperationRow {
                    operation_id: "op_fixture_0001".to_owned(),
                    state: OperationPhase::Completed,
                    state_text: "Completed".to_owned(),
                    admitted_at: now.checked_sub(Duration::from_mins(5)).unwrap_or(now),
                    trigger: "automatic".to_owned(),
                });
            }
            FixtureScenario::Pressure => {
                snapshot.latest_operation = Some(OperationRow {
                    operation_id: "op_fixture_0002".to_owned(),
                    state: OperationPhase::Running,
                    state_text: "Running".to_owned(),
                    admitted_at: now.checked_sub(Duration::from_secs(40)).unwrap_or(now),
                    trigger: "automatic".to_owned(),
                });
            }
            FixtureScenario::Unavailable => {
                snapshot.active_revision = None;
                snapshot.guards.clear();
                snapshot
                    .problems
                    .push("The authority record cannot be read in this fixture.".to_owned());
                snapshot
                    .problems
                    .push("The latest operation cannot be read in this fixture.".to_owned());
            }
            FixtureScenario::Drift => {
                // Admitted inside the span of the readings, relative to the
                // first call.
                snapshot.latest_operation = Some(OperationRow {
                    operation_id: "op_fixture_0003".to_owned(),
                    state: OperationPhase::Completed,
                    state_text: "Completed".to_owned(),
                    admitted_at: SystemTime::now().min(
                        self.origin() + DRIFT_SPACING * DRIFT_OPERATION_STEP + DRIFT_SPACING / 2,
                    ),
                    trigger: "automatic".to_owned(),
                });
            }
            FixtureScenario::AgentAbsent => {}
        }
        snapshot
    }

    fn memory(&self) -> Result<MemorySnapshot, String> {
        fixture_records::memory(self.scenario)
    }

    fn processes(&self) -> Result<ProcessesSnapshot, String> {
        fixture_records::processes(self.scenario)
    }

    fn sessions(&self) -> Result<super::sessions::SessionsSnapshot, String> {
        super::sessions::fixture(self.scenario, SystemTime::now())
    }

    fn automation(&self) -> AutomationSnapshot {
        fixture_records::automation(self.scenario)
    }

    fn controller(&self) -> ControllerSnapshot {
        fixture_records::controller(self.scenario)
    }

    fn history(&self) -> HistorySnapshot {
        fixture_records::history(self.scenario)
    }

    fn diagnostics(&self) -> DiagnosticsSnapshot {
        fixture_records::diagnostics(self.scenario)
    }

    fn measure_child(
        &self,
        path: &Path,
        _cancel: &CancellationToken,
    ) -> Result<Option<ChildSize>, String> {
        self.measured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path.to_path_buf());
        let name: String = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        // After the fixture operation, a folder has a third of its size, and
        // an item is gone.
        if name.starts_with("item-") {
            return Ok(None);
        }
        let Some((_, tenth_gb, percent)) = FOLDERS.iter().find(|(folder, _, _)| *folder == name)
        else {
            return Ok(None);
        };
        let allocated: u64 = (tenth_gb * GB / 10 + GB / 100) / 3;
        Ok(Some(ChildSize {
            name: name.clone(),
            path: path.to_path_buf(),
            is_directory: true,
            logical: allocated * 100 / percent,
            allocated,
            entries: Some(allocated / 400_000),
            modified: Some(SystemTime::now()),
            category: Some(fixture_category(&name)),
            group: None,
        }))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one fixture scan with its progress, its index, and its note"
    )]
    fn scan(
        &self,
        root: &Path,
        _cancel: &CancellationToken,
        progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String> {
        if self.scenario == FixtureScenario::Unavailable {
            return Err("the scan root is not readable in this fixture".to_owned());
        }
        // The first scan, and then each later scan with changed sizes: a
        // larger folder, a smaller one, a new one, and one that is gone.
        let later: bool = self.scans.fetch_add(1, Ordering::Relaxed) > 0;
        let mut big: Vec<(&str, u64, u64)> = FOLDERS
            .iter()
            .map(|(name, tenth_gb, percent)| (*name, *tenth_gb, *percent))
            .collect();
        if later {
            big.retain(|(name, _, _)| *name != ".Trash");
            for (name, tenth_gb, _) in &mut big {
                match *name {
                    "Developer" => *tenth_gb += 21,
                    "Movies" => *tenth_gb -= 8,
                    _ => {}
                }
            }
            big.push(("Downloads", 12, 100));
        }
        let mut children: Vec<ChildSize> = big
            .iter()
            .map(|(name, tenth_gb, percent)| {
                let allocated: u64 = tenth_gb * GB / 10 + GB / 100;
                ChildSize {
                    name: (*name).to_owned(),
                    path: root.join(name),
                    is_directory: true,
                    // The density of the folder is allocated over logical.
                    logical: allocated * 100 / percent,
                    allocated,
                    entries: None,
                    modified: None,
                    category: None,
                    group: None,
                }
            })
            .collect();
        for index in 0..12_u64 {
            children.push(ChildSize {
                name: format!("item-{index:02}"),
                path: root.join(format!("item-{index:02}")),
                is_directory: index % 2 == 0,
                logical: 50_000_000 + index * 1_000_000,
                allocated: 52_000_000 + index * 1_000_000,
                entries: None,
                modified: None,
                category: None,
                group: None,
            });
        }
        // One time for each scan of the source, so that two scans compare.
        let now: SystemTime = *self.base.get_or_init(SystemTime::now);
        for (rank, child) in children.iter_mut().enumerate() {
            let days: u64 = u64::try_from(rank).unwrap_or(0) * 3 + 1;
            child.modified = now.checked_sub(Duration::from_secs(days * 86_400));
            child.entries = Some(child.allocated / 400_000);
            child.category = Some(fixture_category(&child.name));
        }
        let steps: u64 = 12;
        for step in 1..=steps {
            let shown: usize = usize::try_from(step)
                .unwrap_or(1)
                .saturating_mul(children.len())
                .div_ceil(usize::try_from(steps).unwrap_or(1))
                .max(1);
            let grown: Vec<ChildSize> = children
                .iter()
                .take(shown)
                .map(|child| ChildSize {
                    logical: child.logical / steps * step,
                    allocated: child.allocated / steps * step,
                    ..child.clone()
                })
                .collect();
            progress(ScanProgress {
                entries: step * 40_000,
                current_path: grown.last().map(|child| child.path.clone()),
                logical: grown.iter().map(|child| child.logical).sum(),
                allocated: grown.iter().map(|child| child.allocated).sum(),
                children: grown,
                // From the middle of the scan, the first phase is over: the
                // fixture gives the note of a two-phase scan (`SCAN-06`).
                provisional: (step >= 2).then(|| fixture_provisional(root)),
            });
            if !self.pacing.is_zero() {
                std::thread::sleep(self.pacing);
            }
        }
        let total_logical: u64 = children.iter().map(|child| child.logical).sum();
        let total_allocated: u64 = children.iter().map(|child| child.allocated).sum();
        let mut summary = ScanSummary {
            root_identity: Some((
                svalnir_core::file::FileObjectEvidence {
                    device: svalnir_core::file::DeviceNumber::new(1),
                    inode: svalnir_core::file::InodeNumber::new(2),
                },
                None,
            )),
            root: root.to_path_buf(),
            children,
            total_logical,
            total_allocated,
            entries_examined: 120_000,
            complete: self.complete_scans,
            ended: ScanEnd::Finished,
            gaps: if self.complete_scans {
                Vec::new()
            } else {
                self.gaps()
            },
            elapsed: Some(Duration::from_secs(41)),
            finished_at: SystemTime::now(),
            categories: CategoryState::Available(fixture_categories(
                total_allocated,
                total_logical,
            )),
            largest_files: fixture_large_files(root),
            largest_directories: fixture_large_directories(root),
            kinds: Some(fixture_kinds(root)),
            scan_id: Some(format!(
                "scan_fixture_{}",
                self.scans.load(Ordering::Relaxed)
            )),
            save_problem: None,
            saved: false,
            index: None,
            index_position: None,
            stale: std::collections::BTreeSet::new(),
            remeasured: std::collections::BTreeSet::new(),
        };
        let index: Arc<FolderIndex> = fixture_index(root, &summary);
        summary.index = Some(index);
        summary.index_position = Some(0);
        Ok(summary)
    }

    fn newest_saved_scan(&self, root: &Path) -> Result<Option<ScanSummary>, String> {
        let Some(age) = self.saved_scan_age else {
            return Ok(None);
        };
        let mut children: Vec<ChildSize> = FOLDERS
            .iter()
            .map(|(name, tenth_gb, percent)| {
                let allocated: u64 = tenth_gb * GB / 10 + GB / 100;
                ChildSize {
                    name: (*name).to_owned(),
                    path: root.join(name),
                    is_directory: true,
                    logical: allocated * 100 / percent,
                    allocated,
                    entries: None,
                    modified: None,
                    category: None,
                    group: None,
                }
            })
            .collect();
        for (rank, name) in ["notes.txt", "backup.zip", "disk.img"].iter().enumerate() {
            let tenths: u64 = u64::try_from(rank).unwrap_or(0) + 1;
            children.push(ChildSize {
                name: (*name).to_owned(),
                path: root.join(name),
                is_directory: false,
                logical: tenths * GB,
                allocated: tenths * GB + GB / 6,
                entries: None,
                modified: None,
                category: None,
                group: None,
            });
        }
        let total_logical: u64 = children.iter().map(|child| child.logical).sum();
        let total_allocated: u64 = children.iter().map(|child| child.allocated).sum();
        let mut summary = ScanSummary {
            root_identity: Some((
                svalnir_core::file::FileObjectEvidence {
                    device: svalnir_core::file::DeviceNumber::new(1),
                    inode: svalnir_core::file::InodeNumber::new(2),
                },
                None,
            )),
            root: root.to_path_buf(),
            children,
            total_logical,
            total_allocated,
            entries_examined: 118_000,
            complete: true,
            ended: ScanEnd::Finished,
            gaps: Vec::new(),
            elapsed: Some(Duration::from_secs(39)),
            finished_at: SystemTime::now()
                .checked_sub(age)
                .unwrap_or(SystemTime::UNIX_EPOCH),
            categories: CategoryState::Available(fixture_categories(
                total_allocated,
                total_logical,
            )),
            largest_files: fixture_large_files(root),
            largest_directories: fixture_large_directories(root),
            kinds: Some(fixture_kinds(root)),
            scan_id: Some("scan_fixture_saved".to_owned()),
            save_problem: None,
            saved: true,
            index: None,
            index_position: None,
            stale: std::collections::BTreeSet::new(),
            remeasured: std::collections::BTreeSet::new(),
        };
        let index: Arc<FolderIndex> = fixture_index(root, &summary);
        summary.children = index.children_of(0);
        summary.index = Some(index);
        summary.index_position = Some(0);
        Ok(Some(summary))
    }

    fn newest_saved_categories(&self, root: &Path) -> Result<Option<CategoryView>, String> {
        match self.scenario {
            FixtureScenario::Unavailable => {
                Err("the catalog store is not readable in this fixture".to_owned())
            }
            FixtureScenario::AgentAbsent => Ok(None),
            _ => Ok(Some(CategoryView {
                rows: fixture_categories(248 * GB, 263 * GB),
                root: root.to_path_buf(),
                finished_at: SystemTime::now()
                    .checked_sub(SAVED_SCAN_AGE)
                    .unwrap_or(SystemTime::UNIX_EPOCH),
                origin: CategoryOrigin::SavedScan {
                    scan_id: "scan_fixture_saved".to_owned(),
                },
                complete: true,
            })),
        }
    }

    fn default_scan_root(&self) -> Option<PathBuf> {
        Some(PathBuf::from("/Users/fixture"))
    }

    fn duplicates(
        &self,
        root: &Path,
        _cancel: &CancellationToken,
        progress: &dyn Fn(super::duplicates::DuplicateProgress),
    ) -> Result<super::duplicates::DuplicateReview, String> {
        if self.scenario == FixtureScenario::Unavailable {
            return Err("the folder is not readable in this fixture".to_owned());
        }
        progress(super::duplicates::DuplicateProgress::start(
            svalnir_agent::duplicates::DetectionStage::Content,
            Some(14),
        ));
        Ok(super::duplicates::fixture_review(root, root))
    }

    fn application_storage(&self) -> Result<super::app_storage::AppStorageSnapshot, String> {
        Ok(super::app_storage::fixture(SystemTime::now()))
    }

    fn trash(&self) -> Result<super::model::TrashSnapshot, String> {
        use svalnir_agent::capacity::{
            TRASH_LABEL, TRASH_NOTE, TrashFigures, TrashLocation, TrashReading, TrashReport,
            TrashUnavailable,
        };
        use svalnir_agent::scan::{PrivateBytes, ScanCompletion};
        use svalnir_core::observation::Coverage;
        use svalnir_core::quantity::{Bytes, EntryCount};
        let measured = |bytes: u64, entries: u64| TrashFigures::Measured {
            coverage: Coverage::Complete,
            completion: ScanCompletion::Finished,
            time_limit_reached: false,
            top_level_entries: EntryCount::new(entries),
            allocated_bytes: Bytes::new(bytes),
            private_allocated_bytes: PrivateBytes::Available {
                bytes: Bytes::new(bytes / 10 * 9),
            },
            entries_examined: EntryCount::new(entries * 40),
        };
        let reading = |location: TrashLocation, path: &str, figures: TrashFigures| TrashReading {
            location,
            path: path.to_owned(),
            label: TRASH_LABEL,
            sampled_at: None,
            figures,
        };
        let home: TrashFigures = match self.scenario {
            FixtureScenario::Unavailable => {
                return Err("the Trash is not readable in this fixture".to_owned());
            }
            // The fixture of a window with no agent has no Full Disk Access.
            FixtureScenario::AgentAbsent => TrashFigures::Unavailable {
                cause: TrashUnavailable::ConsentRequired,
                detail: None,
            },
            _ => measured(3_400_000_000, 27),
        };
        let mut readings: Vec<TrashReading> =
            vec![reading(TrashLocation::Home, "/Users/fixture/.Trash", home)];
        if self.scenario == FixtureScenario::Healthy {
            readings.push(reading(
                TrashLocation::IcloudDrive,
                "/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/.Trash",
                measured(640_000_000, 4),
            ));
        }
        Ok(super::model::TrashSnapshot {
            captured_at: SystemTime::now(),
            report: TrashReport {
                label: TRASH_LABEL,
                note: TRASH_NOTE,
                readings,
            },
        })
    }

    fn label(&self) -> &'static str {
        "fixture"
    }

    fn fixture_name(&self) -> Option<&'static str> {
        Some(self.scenario.name())
    }

    fn actions(&self) -> Arc<dyn ActionPort> {
        Arc::new(
            FixturePort::new(self.scenario, self.actions).with_folders(Arc::clone(&self.folders)),
        )
    }

    fn folder_choice(&self) -> Result<FolderChoice, String> {
        if self.scenario == FixtureScenario::Unavailable {
            return Err("the configuration is not readable in this fixture".to_owned());
        }
        Ok(self
            .folders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone())
    }

    fn first_run(&self) -> Arc<dyn super::first_run::FirstRunPort> {
        self.first_run.clone()
    }
}

/// The agent version of the status record of `scenario`. The stale
/// fixture has an older agent, so the About view shows a mismatch.
fn fixture_agent_version(scenario: FixtureScenario) -> Option<String> {
    match scenario {
        FixtureScenario::AgentAbsent => None,
        FixtureScenario::Stale => Some("0.0.0-previous".to_owned()),
        _ => Some(env!("CARGO_PKG_VERSION").to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_of(source: &FixtureSource) -> ScanSummary {
        let cancel = CancellationToken::new();
        let Ok(summary) = source.scan(Path::new("/r"), &cancel, &|_| {}) else {
            panic!("the fixture scan must end");
        };
        summary
    }

    #[test]
    fn the_trash_figure_is_labeled_and_an_unavailable_one_is_not_zero() {
        let healthy = FixtureSource::new(FixtureScenario::Healthy)
            .trash()
            .unwrap();
        let (value, suffix) = healthy.stat().unwrap();
        assert_eq!((value.as_str(), suffix.as_str()), ("4.0", "GB"));
        assert_eq!(healthy.pill_text(), "4.0 GB in Trash");
        // A partial reading is a lower bound.
        let mut partial = healthy.clone();
        if let svalnir_agent::capacity::TrashFigures::Measured { coverage, .. } =
            &mut partial.report.readings[1].figures
        {
            *coverage = svalnir_core::observation::Coverage::Partial;
        }
        assert_eq!(partial.stat().unwrap().1, "GB, at least");
        assert_eq!(partial.pill_text(), "At least 4.0 GB in Trash");
        // No Full Disk Access: no figure, and the pill says why.
        let absent = FixtureSource::new(FixtureScenario::AgentAbsent)
            .trash()
            .unwrap();
        assert_eq!(absent.stat(), None);
        assert_eq!(absent.pill_text(), "In Trash: needs Full Disk Access");
        assert!(
            FixtureSource::new(FixtureScenario::Unavailable)
                .trash()
                .is_err()
        );
    }

    #[test]
    fn a_trash_reading_is_due_once_in_its_interval() {
        use crate::data::store::{TRASH_INTERVAL, trash_read_due};
        let now = SystemTime::now();
        assert!(trash_read_due(None, now));
        assert!(!trash_read_due(Some(now), now));
        assert!(!trash_read_due(Some(now), now + Duration::from_secs(59)));
        assert!(trash_read_due(Some(now), now + TRASH_INTERVAL));
        // A clock that went back does not stop the reading.
        assert!(trash_read_due(Some(now + Duration::from_secs(5)), now));
    }

    #[test]
    fn folders_differ_in_density_and_later_scans_change() {
        let source = FixtureSource::new(FixtureScenario::Healthy);
        let first = scan_of(&source);
        let named = |s: &ScanSummary, n: &str| s.children.iter().find(|c| c.name == n).cloned();
        let library = named(&first, "Library").expect("library");
        assert!(library.logical > library.allocated, "density below 1");
        let pictures = named(&first, "Pictures").expect("pictures");
        assert!(pictures.logical <= pictures.allocated);
        assert!(named(&first, ".Trash").is_some());
        let second = scan_of(&source);
        assert!(named(&second, ".Trash").is_none());
        assert!(named(&second, "Downloads").is_some());
        let before = named(&first, "Developer").expect("developer").allocated;
        let after = named(&second, "Developer").expect("developer").allocated;
        assert_eq!(after - before, 21 * GB / 10);
        let movies_before = named(&first, "Movies").expect("movies").allocated;
        let movies_after = named(&second, "Movies").expect("movies").allocated;
        assert_eq!(movies_before - movies_after, 8 * GB / 10);
        assert_eq!(scan_of(&source).children, second.children, "stable later");
    }

    #[test]
    fn names_round_trip() {
        for scenario in FixtureScenario::ALL {
            assert_eq!(FixtureScenario::from_name(scenario.name()), Some(scenario));
        }
        assert_eq!(FixtureScenario::from_name("nope"), None);
        assert_eq!(FixtureScenario::from_name("Healthy"), None);
    }

    #[test]
    fn unavailable_has_no_value() {
        let snapshot = FixtureSource::new(FixtureScenario::Unavailable)
            .host()
            .map_err(|error| error.len());
        let Ok(snapshot) = snapshot else {
            panic!("the unavailable scenario must read");
        };
        assert!(snapshot.disk_total.value().is_none());
        assert!(snapshot.pressure.value().is_none());
        assert!(snapshot.swap_used.value().is_none());
    }

    #[test]
    fn stale_is_twelve_minutes_old() {
        let Ok(snapshot) = FixtureSource::new(FixtureScenario::Stale).host() else {
            panic!("the stale scenario must read");
        };
        let age = SystemTime::now()
            .duration_since(snapshot.captured_at)
            .unwrap_or_default();
        assert!(age >= Duration::from_mins(12));
    }

    #[test]
    fn agent_absent_has_no_journal() {
        let source = FixtureSource::new(FixtureScenario::AgentAbsent);
        assert_eq!(source.agent().state, AgentState::NoJournal);
    }
}

#[cfg(test)]
mod drift_tests {
    use super::*;

    #[test]
    fn the_drift_sequence_is_fixed() {
        let pressure = |step: usize| match drift_step(step) {
            DriftReading::Values { pressure, .. } => Some(pressure),
            DriftReading::Unavailable => None,
        };
        assert_eq!(pressure(0), Some(PressureLevel::Normal));
        assert_eq!(pressure(39), Some(PressureLevel::Normal));
        assert_eq!(pressure(40), Some(PressureLevel::Warning));
        assert_eq!(pressure(54), Some(PressureLevel::Warning));
        assert_eq!(pressure(55), Some(PressureLevel::Critical));
        assert_eq!(pressure(59), Some(PressureLevel::Critical));
        assert_eq!(pressure(60), Some(PressureLevel::Normal));
        let unavailable: Vec<usize> = (0..180)
            .filter(|s| drift_step(*s) == DriftReading::Unavailable)
            .collect();
        assert_eq!(unavailable, [20, 21, 70]);
        assert_eq!(drift_step(33), drift_step(33), "no randomness");
        assert_eq!(drift_step(DRIFT_PERIOD + 33), drift_step(33), "it repeats");
        assert_eq!(
            drift_step(usize::MAX),
            drift_step(usize::MAX % DRIFT_PERIOD)
        );
        for step in 0..DRIFT_PERIOD {
            if let DriftReading::Values {
                available,
                swap_used,
                ..
            } = drift_step(step)
            {
                assert!(available > 0 && swap_used < 8 * GB, "step {step}");
            }
        }
    }

    #[test]
    fn available_space_falls_with_small_steps_up_and_down() {
        let available = |step: usize| match drift_step(step) {
            DriftReading::Values { available, .. } => available,
            DriftReading::Unavailable => 0,
        };
        assert!(available(0) > available(19));
        assert!(available(60) > available(100));
        let ups: usize = (1..19)
            .filter(|s| available(*s) > available(*s - 1))
            .count();
        let downs: usize = (1..19)
            .filter(|s| available(*s) < available(*s - 1))
            .count();
        assert!(ups > 0 && downs > 0, "{ups} {downs}");
    }

    #[test]
    fn each_call_is_the_next_step_with_spaced_times() {
        // Seeded readings are spaced in the past, and none is in the future.
        let source = FixtureSource::new(FixtureScenario::Drift).with_seeded_readings(100);
        let first = source.host().map(|h| h.captured_at);
        let second = source.host().map(|h| h.captured_at);
        let (Ok(first), Ok(second)) = (first, second) else {
            panic!("the fixture always reads")
        };
        assert_eq!(second.duration_since(first).ok(), Some(DRIFT_SPACING));
        assert!(second <= SystemTime::now());
        let operation = source.service().latest_operation;
        assert!(
            operation
                .is_some_and(|op| op.admitted_at > first && op.admitted_at <= SystemTime::now())
        );
        // With no seed, a reading has the time of its call.
        let live = FixtureSource::new(FixtureScenario::Drift);
        assert!(live.host().is_ok());
        let later = live.host().map(|h| h.captured_at);
        assert!(later.is_ok_and(|at| at <= SystemTime::now()));
    }
}
