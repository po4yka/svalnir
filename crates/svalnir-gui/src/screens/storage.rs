//! The read-only Storage screen: the volume and the folder sizes of a scan.

use crate::{
    actions::{
        Action, ActionState, Slot,
        cleanup::{TRASH_PLAN, TrashSelection, TrashSource},
    },
    data::{
        model::{
            CategoryState, HostSnapshot, LargeItem, Loadable, Measured, ProvisionalNote, ScanEnd,
            ScanProgress, ScanState, ScanSummary, SizeMetric, TrashSnapshot,
        },
        store::AppModel,
    },
    platform::{SettingsPane, open_settings, recent_scan_roots, set_recent_scan_roots},
    shell::nav::{NavLayout, Section},
    theme::{
        motion, palette,
        tokens::{self, Tokens, to_hsla},
    },
    ui::chart_tip::TipContent,
    ui::row_actions::{
        ExcludeHandler, PathSource, listed_menu, path_keys, path_menu_with_exclude, preview_keys,
    },
    ui::{
        action_button::{ActionButton, ButtonSize, ButtonVariant},
        action_status::action_status,
        data_state::{UNAVAILABLE_TEXT, date_text, format_age, format_bytes, used_capacity},
        entry::card_entry,
        legend::{Legend, LegendRow},
        pill::{StatusPill, Tone},
        provenance::ProvenanceLine,
        rolling::RollingNumber,
        segmented::SegmentedControl,
        stat_row::{StatItem, StatRow},
        surface::{Panel, Shell, ShellHeader},
        value::DisplayValue,
    },
    viz::hover::{FocusTarget, free_tip, path_note, segment_tip, volume_tips},
    viz::{
        breakdown::{DEFAULT_SEGMENTS, Segment, breakdown, open_areas, open_other},
        capacity_grid::CapacityGrid,
        categories::category_items,
        cell_ring::{CellRing, STEPS},
        dial::sweep_total,
        ghost::{ScanDelta, change_text, gone_text, scan_delta},
        led::{FillAxis, LedChart, LedField, LedHead, LedSegment, TileLabel, density_swatch},
        session::clock_text,
        storage_layouts::{
            BAND_ROWS, CHART_ROWS, ChartItem, STRIP_ROWS, StorageLayout, bytes_per_cell,
            chart_label, density_of, layout_field, scale_caption,
        },
        treemap::CellRect,
    },
};
use gpui_kit::component::input::InputState;
use gpui_kit::{
    AnyElement, Context, Entity, FocusHandle, FontWeight, Hsla, IntoElement, ParentElement, Render,
    Role, SharedString, Styled, TestSupportExt as _, Window,
    component::{
        ActiveTheme as _, Disableable as _, IconName, Sizable as _,
        button::{Button, ButtonVariants as _},
        checkbox::Checkbox,
        h_flex,
        menu::{DropdownMenu as _, PopupMenuItem},
        skeleton::Skeleton,
        v_flex,
    },
    div,
    prelude::*,
    px,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use svalnir_agent::client::storage::FolderChoice;
use svalnir_core::config::{ExclusionScope, GuardedFolder};

#[path = "storage_archive.rs"]
mod archive;
#[path = "storage_duplicates.rs"]
pub mod duplicates;
#[path = "storage_kinds.rs"]
pub mod kinds;
#[path = "storage_schedule.rs"]
mod storage_schedule;
#[path = "storage_trash.rs"]
mod storage_trash;
#[path = "storage_table.rs"]
pub mod table;
use table::TableState;

/// The time source of the animations; a test replaces it.
#[derive(Clone)]
pub struct Clock(Rc<dyn Fn() -> Instant>);

impl Clock {
    /// The wall clock.
    #[must_use]
    pub fn system() -> Self {
        Self(Rc::new(Instant::now))
    }

    /// A clock that reads `now`.
    pub fn new(now: impl Fn() -> Instant + 'static) -> Self {
        Self(Rc::new(now))
    }

    fn now(&self) -> Instant {
        (self.0)()
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock")
    }
}

/// What a fill-in belongs to: a new result, layout, or metric restarts it.
#[derive(Debug, Clone, PartialEq)]
struct FillKey {
    finished_at: SystemTime,
    root: PathBuf,
    layout: StorageLayout,
    metric: SizeMetric,
    /// Whether "Other" is open in the tiles layout (`STOR-15`).
    other_open: bool,
}

/// How the folder chart groups the bytes of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouping {
    /// One segment for each direct child of the root.
    Folders,
    /// One segment for each storage category of `docs/RESOURCE_MODEL.md`
    /// section 8, in the order of the list.
    Categories,
}

/// The cells of the head of the scan front.
const HEAD_COLUMNS: u16 = 3;

/// Opens the folder of a chart item.
type OpenFn = Rc<dyn Fn(usize, &mut gpui_kit::App)>;

/// The longest path text before the middle is cut.
const MAX_PATH_CHARS: usize = 56;

/// The bytes of the "Not scanned" segment: the used space of the volume
/// less the scan total `scanned` in `metric`. The used space is allocated
/// space, so with the logical metric there is no segment.
fn unscanned_bytes(total: u64, available: u64, scanned: u64, metric: SizeMetric) -> u64 {
    match metric {
        SizeMetric::Allocated => total.saturating_sub(available).saturating_sub(scanned),
        SizeMetric::Logical => 0,
    }
}

/// The note of the "Not scanned" segment. The used space of an APFS volume
/// is the used space of its container, so the segment is not only folders
/// that the scan did not read.
const NOT_SCANNED_NOTE: &str = "Used space of the volume container that the scan did not count: folders outside the scan, other volumes, snapshots, and purgeable data";

/// Cuts the middle of a long text: `start…end`.
#[must_use]
pub fn middle_ellipsis(text: &str, max: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max || max < 3 {
        return text.to_owned();
    }
    let head: usize = (max - 1).div_ceil(2);
    let tail: usize = max - 1 - head;
    let start: String = chars[..head].iter().collect();
    let end: String = chars[chars.len() - tail..].iter().collect();
    format!("{start}…{end}")
}

/// The name that the scan button shows for `root`.
fn last_component(root: &Path) -> String {
    root.file_name().map_or_else(
        || root.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// The Storage screen entity.
#[derive(Debug)]
pub struct StorageScreen {
    nav: NavLayout,
    model: Entity<AppModel>,
    metric: SizeMetric,
    layout: StorageLayout,
    grouping: Grouping,
    /// The focus stops of the two lists of "Largest items": files, then
    /// directories.
    list_focus: [FocusHandle; 2],
    /// The row that the keyboard marks in each list.
    list_mark: [usize; 2],
    /// The focus and blur listeners of the two lists, which render the
    /// screen again, because the mark shows only while a list has focus.
    list_watch: Vec<gpui_kit::Subscription>,
    /// The text filter of the cleanup browser, made at the first render,
    /// and its watch.
    cleanup_filter: Option<(Entity<InputState>, gpui_kit::Subscription)>,
    /// The guarded folders that the step of the choice includes now.
    folder_picks: Vec<GuardedFolder>,
    /// Whether the user opened the step again to change a choice.
    folders_open: bool,
    /// The entries of "Largest items" that the user selected for a Trash
    /// plan, as the paths of the scan record, and the scan that they belong
    /// to. A new scan clears them.
    selected: (Option<String>, BTreeSet<PathBuf>),
    /// The reason that the last "Open System Settings" of a scan did not
    /// open the pane. `None` after a pane opened, and before a press.
    settings_problem: Option<String>,
    /// The path of the last "Exclude" of the row menu of the chart or of
    /// its legend, whose state line shows below the chart.
    chart_exclusion: Option<String>,
    focused: Option<usize>,
    /// The folder that the user chose with "Choose folder…": the base of
    /// the path stack in place of the default root. `None`: the default
    /// root.
    chosen_root: Option<PathBuf>,
    /// The recent chosen roots, the newest first, from the preferences of
    /// the client; `None` before the first render reads them.
    recent: Option<Vec<PathBuf>>,
    /// Why the last chosen folder was not scanned, or why the window could
    /// not keep it in its recent list.
    choice_problem: Option<String>,
    path_stack: Vec<PathBuf>,
    /// The size of the folder in the scan, as the parent level measured it.
    scale: Option<u64>,
    clock: Clock,
    fill_key: Option<FillKey>,
    fill_start: Instant,
    last_fill: f32,
    front_from: u64,
    front_target: u64,
    front_at: Instant,
    roll_total: Entity<RollingNumber>,
    roll_used: Entity<RollingNumber>,
    activation: u64,
    phase: f32,
    twinkle: Option<gpui_kit::Task<()>>,
    last_render: Instant,
    /// Whether the segment "Other" is open in the tiles layout (`STOR-15`).
    other_open: bool,
    /// The folder table (`STOR-09`).
    table: TableState,
    kinds: kinds::KindsState,
    /// The subscription of the filter field of the table.
    table_watch: Vec<gpui_kit::Subscription>,
    pub duplicates: Entity<duplicates::DuplicatesCard>,
}

impl StorageScreen {
    /// Creates the screen and observes the model.
    pub fn new(model: Entity<AppModel>, cx: &mut Context<Self>) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        Self {
            model: model.clone(),
            metric: SizeMetric::Allocated,
            layout: StorageLayout::Tiles,
            grouping: Grouping::Folders,
            list_focus: [
                cx.focus_handle().tab_stop(true),
                cx.focus_handle().tab_stop(true),
            ],
            list_mark: [0, 0],
            list_watch: Vec::new(),
            cleanup_filter: None,
            folder_picks: Vec::new(),
            folders_open: false,
            settings_problem: None,
            chart_exclusion: None,
            selected: (None, BTreeSet::new()),
            focused: None,
            chosen_root: None,
            recent: None,
            choice_problem: None,
            path_stack: Vec::new(),
            scale: None,
            clock: Clock::system(),
            fill_key: None,
            fill_start: Instant::now(),
            last_fill: 1.0,
            front_from: 0,
            front_target: 0,
            front_at: Instant::now(),
            roll_total: RollingNumber::new("scan-total-roll", cx),
            roll_used: RollingNumber::new("volume-value-roll", cx),
            activation: 1,
            phase: 0.0,
            twinkle: None,
            last_render: Instant::now(),
            nav: NavLayout::default(),
            other_open: false,
            table: TableState {
                focus: Some(cx.focus_handle().tab_stop(true)),
                ..TableState::default()
            },
            table_watch: Vec::new(),
            duplicates: cx.new(|cx| duplicates::DuplicatesCard::new(model, cx)),
            kinds: kinds::KindsState::default(),
        }
    }

    /// Shares the layout state of the window: the section tops and the
    /// sidebar width.
    pub fn set_nav(&mut self, nav: NavLayout) {
        self.nav = nav;
    }

    /// Wraps a card so that the window knows the top of its section.
    fn anchored(&self, section: Section, card: AnyElement) -> AnyElement {
        div()
            .id(section.id())
            .test_support()
            .relative()
            .flex()
            .flex_col()
            .child(self.nav.marker(section))
            .child(card)
            .into_any_element()
    }

    /// Marks a new activation of the screen: the cards enter again.
    pub fn activate(&mut self, cx: &mut Context<Self>) {
        self.activation += 1;
        // The first view of the screen inspects the cleanup rules once, on a
        // background thread; "Inspect again" reads them again.
        self.model.update(cx, AppModel::ensure_cleanup);
        cx.notify();
    }

    /// Runs the twinkle timer at about 12 Hz while the screen renders; the
    /// timer ends when the screen stops rendering.
    fn start_twinkle(&mut self, cx: &mut Context<Self>) {
        if self.twinkle.is_some() {
            return;
        }
        self.twinkle = Some(cx.spawn(async move |this, cx: &mut gpui_kit::AsyncApp| {
            loop {
                cx.background_executor().timer(motion::TWINKLE_TICK).await;
                let alive: bool = this
                    .update(cx, |screen, cx| {
                        if screen.last_render.elapsed() > motion::TWINKLE_TICK * 6 {
                            screen.twinkle = None;
                            return false;
                        }
                        screen.phase = (screen.phase + motion::TWINKLE_TICK.as_secs_f32()) % 600.0;
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        }));
    }

    /// Replaces the time source of the animations.
    pub fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    /// The fill of the last segment of the Done chart at the latest render.
    #[must_use]
    pub const fn chart_fill(&self) -> f32 {
        self.last_fill
    }

    fn gate(&self, window: &Window, cx: &Context<Self>) -> motion::Gate {
        super::common::motion_gate(
            self.model.read(cx),
            cx.reduce_motion(),
            window.is_window_active(),
        )
    }

    /// The root of the next scan: the top of the path stack, else the
    /// chosen folder, else the default.
    fn root(&self, cx: &Context<Self>) -> Option<PathBuf> {
        self.path_stack
            .last()
            .cloned()
            .or_else(|| self.base_root(cx))
    }

    /// The base of the path stack: the chosen folder, else the default.
    fn base_root(&self, cx: &Context<Self>) -> Option<PathBuf> {
        self.chosen_root
            .clone()
            .or_else(|| self.model.read(cx).default_scan_root())
    }

    /// Opens the system folder dialog through the path prompt of GPUI and
    /// scans the folder that the user selects. A cancel changes nothing.
    pub fn choose_folder(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(gpui_kit::PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Scan".into()),
        });
        cx.spawn(async move |this, cx: &mut gpui_kit::AsyncApp| {
            let chosen: Result<Option<PathBuf>, String> = match answer.await {
                Ok(Ok(paths)) => Ok(paths.and_then(|paths| paths.into_iter().next())),
                Ok(Err(error)) => Err(format!("The folder dialog failed: {error}.")),
                Err(_) => Ok(None),
            };
            // A screen that is gone takes no answer.
            let _gone = this.update(cx, |screen, cx| match chosen {
                Ok(Some(path)) => screen.scan_folder(path, cx),
                Ok(None) => {}
                Err(problem) => {
                    screen.choice_problem = Some(problem);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Scans `path` as the new base of the path stack: the folder that the
    /// folder dialog or the recent list gives. A folder in a guarded folder
    /// that the choice of `[scan].guarded_folders` leaves out is not
    /// scanned, and the screen says why (`ACC-04`).
    pub fn scan_folder(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let model: &AppModel = self.model.read(cx);
        if matches!(model.scan, ScanState::Running { .. }) {
            self.choice_problem = Some(
                "A scan runs. Choose the folder again when it ends or after you cancel it."
                    .to_owned(),
            );
            cx.notify();
            return;
        }
        let default: Option<PathBuf> = model.default_scan_root();
        let left_out: Vec<GuardedFolder> = match &model.folder_choice {
            Loadable::Ready(choice) | Loadable::Stale(choice) => choice.left_out(),
            // With no known choice, each guarded folder is left out.
            Loadable::Loading | Loadable::Unavailable(_) => GuardedFolder::ALL.to_vec(),
        };
        if let Some(home) = default.as_deref()
            && let Some(folder) = left_out_folder(&path, home, &left_out)
        {
            self.choice_problem = Some(left_out_text(&path, folder));
            cx.notify();
            return;
        }
        self.choice_problem = None;
        let mut recent: Vec<PathBuf> = self.recent.clone().unwrap_or_default();
        if default.as_deref() == Some(path.as_path()) {
            self.chosen_root = None;
        } else {
            recent = remember_root(&recent, &path);
            if let Err(reason) = set_recent_scan_roots(&recent, cx) {
                self.choice_problem = Some(format!(
                    "The window could not keep the folder in its recent list: {reason}."
                ));
            }
            self.chosen_root = Some(path);
        }
        self.recent = Some(recent);
        self.path_stack.clear();
        self.scale = None;
        self.start(cx);
        cx.notify();
    }

    fn start(&mut self, cx: &mut Context<Self>) {
        self.other_open = false;
        if let Some(root) = self.root(cx) {
            self.focused = None;
            self.model
                .update(cx, |model, cx| model.start_scan(&root, cx));
        }
    }

    /// Opens the folder `path` below the current root and scans it.
    pub fn push(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.push_with_scale(path, None, cx);
    }

    /// Like [`Self::push`]; `expected` is the size that the parent level
    /// measured for the folder, in the shown metric.
    pub fn push_with_scale(
        &mut self,
        path: PathBuf,
        expected: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        if self.model.read(cx).archive.historical
            && !self
                .model
                .update(cx, |model, cx| model.open_from_index(&path, cx))
        {
            self.choice_problem =
                Some("This snapshot has no index for that folder. Rescan to open it.".into());
            cx.notify();
            return;
        }
        self.path_stack.push(path);
        self.scale = expected;
        if self.model.read(cx).archive.historical {
            self.table.reset();
            self.other_open = false;
            self.focused = None;
            cx.notify();
        } else {
            self.navigate(cx);
        }
    }

    /// Whether the segment "Other" is open in the tiles layout (`STOR-15`).
    #[must_use]
    pub const fn other_open(&self) -> bool {
        self.other_open
    }

    /// Opens "Other" in the tiles layout, as a click on it does (`STOR-15`).
    pub fn open_other(&mut self, cx: &mut Context<Self>) {
        if self.layout == StorageLayout::Tiles {
            self.other_open = true;
            cx.notify();
        }
    }

    /// Closes an open "Other" (`STOR-15`).
    pub fn close_other(&mut self, cx: &mut Context<Self>) {
        self.other_open = false;
        cx.notify();
    }

    /// Pops to `level` (0 is the default root) and shows that folder.
    pub fn pop_to(&mut self, level: usize, cx: &mut Context<Self>) {
        self.path_stack.truncate(level);
        self.scale = None;
        self.navigate(cx);
    }

    /// Shows the folder at the top of the path stack: from the directory
    /// index of the last scan when it has the folder, with no new scan
    /// (`SCAN-07`), else with a scan.
    fn navigate(&mut self, cx: &mut Context<Self>) {
        self.other_open = false;
        self.table.reset();
        let Some(root) = self.root(cx) else {
            return;
        };
        let opened: bool = self
            .model
            .update(cx, |model, cx| model.open_from_index(&root, cx));
        if opened {
            self.focused = None;
            cx.notify();
        } else {
            self.start(cx);
        }
    }
}

/// The most roots in the recent list of "Choose folder…".
pub const RECENT_ROOTS: usize = 5;

/// `recent` with `root` first, each root one time, at most
/// [`RECENT_ROOTS`].
#[must_use]
pub fn remember_root(recent: &[PathBuf], root: &Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = vec![root.to_path_buf()];
    roots.extend(
        recent
            .iter()
            .filter(|known| known.as_path() != root)
            .cloned(),
    );
    roots.truncate(RECENT_ROOTS);
    roots
}

/// The left-out guarded folder that `root` is or is in: a folder of `home`
/// whose name is a guarded folder of `left_out`. Names are compared with
/// the case of ASCII letters ignored, as on a volume that ignores case.
/// `home` itself and a root outside it are in no guarded folder.
#[must_use]
pub fn left_out_folder(
    root: &Path,
    home: &Path,
    left_out: &[GuardedFolder],
) -> Option<GuardedFolder> {
    let mut names = root.components();
    for expected in home.components() {
        let actual = names.next()?;
        if !actual
            .as_os_str()
            .as_encoded_bytes()
            .eq_ignore_ascii_case(expected.as_os_str().as_encoded_bytes())
        {
            return None;
        }
    }
    let first = names.next()?;
    left_out.iter().copied().find(|folder| {
        folder
            .folder_name()
            .as_bytes()
            .eq_ignore_ascii_case(first.as_os_str().as_encoded_bytes())
    })
}

/// The sentence of a chosen folder that the choice of guarded folders
/// leaves out.
#[must_use]
pub fn left_out_text(root: &Path, folder: GuardedFolder) -> String {
    format!(
        "The window did not scan {}: it is in {}, which your choice of guarded folders leaves out, so the window does not open it. Include {} with \"Change…\" before a scan of the home folder, then choose the folder again.",
        root.display(),
        folder.folder_name(),
        folder.folder_name()
    )
}

/// One sentence of the choice of the guarded folders.
#[must_use]
pub fn folder_choice_text(choice: &FolderChoice) -> String {
    let names = |folders: &[GuardedFolder]| -> String {
        folders
            .iter()
            .map(|folder| folder.folder_name())
            .collect::<Vec<&str>>()
            .join(", ")
    };
    let included: &[GuardedFolder] = choice.included();
    let left_out: Vec<GuardedFolder> = choice.left_out();
    match (included.is_empty(), left_out.is_empty()) {
        (true, _) => format!("Guarded folders: the scan leaves out {}.", names(&left_out)),
        (false, true) => format!("Guarded folders: the scan opens {}.", names(included)),
        (false, false) => format!(
            "Guarded folders: the scan opens {} and leaves out {}.",
            names(included),
            names(&left_out)
        ),
    }
}

/// The most rows of each list of "Largest items".
pub const LARGEST_ROWS: usize = 12;

/// The rows of one list of "Largest items": the largest `LARGEST_ROWS`
/// entries of `items` in `metric`, largest first.
#[must_use]
pub fn largest_rows(items: &[LargeItem], metric: SizeMetric) -> Vec<LargeItem> {
    let mut rows: Vec<LargeItem> = items.to_vec();
    rows.sort_by_key(|item| std::cmp::Reverse(item.size(metric)));
    rows.truncate(LARGEST_ROWS);
    rows
}

/// The next marked row of a list of `count` rows after the key `key`, or
/// `None` for a key that the list does not take.
#[must_use]
pub fn list_mark_after(key: &str, mark: usize, count: usize) -> Option<usize> {
    let last: usize = count.saturating_sub(1);
    match key {
        "down" => Some((mark + 1).min(last)),
        "up" => Some(mark.saturating_sub(1)),
        "home" => Some(0),
        "end" => Some(last),
        _ => None,
    }
}

/// `segments` with the tag of a child that an operation changed after the
/// scan (`STOR-14`): "changed" until a new measurement, then "measured
/// again".
#[must_use]
pub fn mark_changed(mut segments: Vec<Segment>, summary: &ScanSummary) -> Vec<Segment> {
    for segment in &mut segments {
        let Some(child) = segment
            .source_index
            .and_then(|index| summary.children.get(index))
        else {
            continue;
        };
        if summary.stale.contains(&child.path) {
            segment.label = format!("{} · changed", segment.label);
        } else if summary.remeasured.contains(&child.path) {
            segment.label = format!("{} · measured again", segment.label);
        }
    }
    segments
}

/// The path of the chart item at `index`: the child of the scan for a child
/// segment. `None` for "Other", a category, and "Not scanned", which have
/// no single path.
#[must_use]
pub fn segment_path(segments: &[Segment], summary: &ScanSummary, index: usize) -> Option<PathBuf> {
    segments
        .get(index)?
        .source_index
        .and_then(|i| summary.children.get(i))
        .map(|child| child.path.clone())
}

/// The accessible label of a row of "Largest items".
#[must_use]
pub fn large_item_label(item: &LargeItem, metric: SizeMetric, utc_offset: Option<i32>) -> String {
    let (size, unit) = format_bytes(item.size(metric));
    let modified: String = item.modified.map_or_else(
        || format!("modification time {UNAVAILABLE_TEXT}"),
        |time| format!("modified {}", date_text(time, utc_offset)),
    );
    let kind: String = item
        .kind
        .map_or_else(String::new, |kind| format!(", {kind}"));
    let label: String = item
        .label
        .map_or_else(String::new, |label| format!(", {label}"));
    format!(
        "{}, in {}, {size} {unit}{kind}{label}, {modified}",
        item.name, item.parent
    )
}

/// The mark of a row that is selected for a Trash plan: a filled square
/// with a check in `brand`, else an empty square with the edge of
/// `control-border`. The row label says the state in text.
fn selection_mark(chosen: bool, tokens: &Tokens) -> AnyElement {
    let mark = div()
        .flex_shrink_0()
        // design-lint: allow(the 14 px square of a selection mark)
        .size(px(14.0))
        // design-lint: allow(the corner of a selection mark, the same as a cell)
        .rounded(px(3.0))
        .border_1()
        .flex()
        .items_center()
        .justify_center();
    if chosen {
        mark.bg(to_hsla(tokens.brand))
            .border_color(to_hsla(tokens.brand))
            .child(
                gpui_kit::component::Icon::new(IconName::Check)
                    // design-lint: allow(the check icon inside a selection mark)
                    .size(px(10.0))
                    .text_color(gpui_kit::white()),
            )
            .into_any_element()
    } else {
        mark.border_color(to_hsla(tokens.control_border))
            .into_any_element()
    }
}

/// The mark of the list `which` now.
fn key_mark(
    screen: &Entity<StorageScreen>,
    which: usize,
    count: usize,
    cx: &gpui_kit::App,
) -> usize {
    // The same clamp as the drawn mark, so Space selects the marked row.
    screen.read(cx).list_mark[which].min(count.saturating_sub(1))
}

/// The content of one row of "Largest items": the name and the parent
/// path at the left, the size and the modification time at the right.
fn item_name_line(item: &LargeItem, tokens: &Tokens) -> AnyElement {
    h_flex()
        .min_w(px(0.0))
        .gap(tokens::SPACE_2)
        .child(div().text_size(tokens::TEXT_BODY).child(item.name.clone()))
        .children(item.label.map(|label| {
            div()
                .flex_shrink_0()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(label)
        }))
        .into_any_element()
}

fn large_row<R: ParentElement + IntoElement>(
    row: R,
    item: &LargeItem,
    size: &str,
    unit: &str,
    modified: String,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    row.child(
        v_flex()
            .flex_1()
            .min_w(px(0.0))
            .child(item_name_line(item, tokens))
            .child(
                div()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child(middle_ellipsis(&item.parent, MAX_PATH_CHARS)),
            ),
    )
    .child(
        v_flex()
            .items_end()
            .child(
                div()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_DATA)
                    .child(format!("{size} {unit}")),
            )
            .child(
                div()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child(modified),
            ),
    )
    .into_any_element()
}

/// The note of a provisional result: the pill, the totals of the first
/// phase, and the open regions (`SCAN-06`; `DESIGN.md` §8, "Provisional").
fn provisional_note(note: &ProvisionalNote, tokens: &Tokens) -> AnyElement {
    let names: Vec<String> = note
        .open
        .iter()
        .map(|path| {
            path.file_name().map_or_else(
                || path.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let more: String = if note.open_count > names.len() {
        format!(", and {} more", note.open_count - names.len())
    } else {
        String::new()
    };
    let folder: String = note
        .open
        .first()
        .and_then(|path| path.parent())
        .map_or_else(String::new, |parent| format!(" in {}", parent.display()));
    let text: String = format!(
        "The first phase measured {} allocated. The second phase measures {} open folders{folder}: {}{more}. The final result replaces this one.",
        {
            let (value, unit) = format_bytes(note.allocated);
            format!("{value} {unit}")
        },
        note.open_count,
        names.join(", "),
    );
    h_flex()
        .id("scan-provisional")
        .test_support()
        .aria_label(format!("Provisional result. {text}"))
        .gap(tokens::SPACE_2)
        .items_start()
        .child(StatusPill::new("Provisional", Tone::Warning))
        .child(
            div()
                // The caption wraps in the width of the card.
                .flex_1()
                .min_w(px(0.0))
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(text),
        )
        .into_any_element()
}

/// The caption of a folder that the window opened from the directory
/// index of a scan (`SCAN-07`).
fn from_index_text(summary: &ScanSummary, now: SystemTime) -> String {
    let base: String = summary
        .index
        .as_ref()
        .map_or_else(String::new, |index| index.root.display().to_string());
    let age: String = now
        .duration_since(summary.finished_at)
        .map_or_else(|_| "just now".to_owned(), format_age);
    format!(
        "From the index of the scan of {base} ({age}), with no new scan. The files can be different now: Rescan measures this folder again."
    )
}

/// The content width from which the ring has its legend at the right.
const RING_SIDE_WIDTH: f32 = 640.0;

fn caption(id: &'static str, text: impl Into<SharedString>, tokens: &Tokens) -> AnyElement {
    let text: SharedString = text.into();
    div()
        .id(id)
        .test_support()
        .aria_label(text.clone())
        .text_size(tokens::TEXT_CAPTION)
        .text_color(to_hsla(tokens.muted_foreground))
        .child(text)
        .into_any_element()
}

fn card(header: ShellHeader, body: impl IntoElement) -> AnyElement {
    Shell::new()
        .child(header)
        .child(Panel::new().child(v_flex().gap(tokens::SPACE_3).child(body)))
        .into_any_element()
}

fn volume_card(
    host: &Loadable<HostSnapshot>,
    trash: &Loadable<TrashSnapshot>,
    roll: &Entity<RollingNumber>,
    tokens: &Tokens,
    width: f32,
    dark: bool,
    review: Option<AnyElement>,
) -> AnyElement {
    let mut header: ShellHeader = ShellHeader::new(IconName::HardDrive, "Startup volume");
    let body: AnyElement = match host {
        // design-lint: allow(the skeleton of a display value: 30 px high)
        Loadable::Loading => Skeleton::new().w(px(140.0)).h(px(30.0)).into_any_element(),
        Loadable::Unavailable(reason) => v_flex()
            .gap(tokens::SPACE_2)
            .child(DisplayValue::unavailable(reason.clone()).id("volume-value"))
            .child(caption(
                "volume-unavailable-note",
                "Nothing is shown as zero.",
                tokens,
            ))
            .into_any_element(),
        Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => {
            let stale: bool = matches!(host, Loadable::Stale(_));
            if let Some(name) = &snapshot.volume_name {
                header = header.subtitle(name.clone());
            }
            if let Some(pill) = trash_pill(trash) {
                header = header.aside(pill);
            }
            let used: Measured<u64> = used_capacity(&snapshot.disk_total, &snapshot.disk_available);
            let value: DisplayValue = match (&used, &snapshot.disk_total) {
                (Measured::Value(used), Measured::Value(total)) => {
                    let (used_text, used_unit) = format_bytes(*used);
                    let (total_text, total_unit) = format_bytes(*total);
                    DisplayValue::new(used_text, used_unit)
                        .id("volume-value")
                        .rolling(roll.clone())
                        .muted(stale)
                        .context(format!("used of {total_text} {total_unit}"))
                }
                (Measured::Unavailable(reason), _) | (_, Measured::Unavailable(reason)) => {
                    DisplayValue::unavailable(reason.clone()).id("volume-value")
                }
            };
            v_flex()
                .gap(tokens::SPACE_3)
                .child(value)
                .child(volume_strip(&used, &snapshot.disk_total, width, dark))
                .children(stale.then(|| {
                    caption(
                        "volume-stale",
                        format_age(
                            SystemTime::now()
                                .duration_since(snapshot.captured_at)
                                .unwrap_or_default(),
                        ),
                        tokens,
                    )
                }))
                .child(
                    ProvenanceLine::new(
                        snapshot.source,
                        snapshot.captured_at,
                        "startup data volume",
                    )
                    .id("volume-provenance"),
                )
                .children(review)
                .into_any_element()
        }
    };
    card(header, body)
}

/// The pill of the volume card with the Trash reading
/// (`docs/RESOURCE_MODEL.md` section 7, "Trash reading"): the bytes in the
/// Trash, or why there are none. The figure is allocated storage in the
/// Trash, not reclaimed capacity and not a reclaim estimate; an unavailable
/// reading says why and is not zero. No pill while the first reading runs.
fn trash_pill(trash: &Loadable<TrashSnapshot>) -> Option<StatusPill> {
    let text: String = match trash {
        Loadable::Loading => return None,
        Loadable::Unavailable(_) => "In Trash: unavailable".to_owned(),
        Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => snapshot.pill_text(),
    };
    Some(StatusPill::new(text, Tone::Neutral).id("volume-trash"))
}

/// The LED strip of the volume: used space, then the free region.
fn volume_strip(used: &Measured<u64>, total: &Measured<u64>, width: f32, dark: bool) -> AnyElement {
    let (Measured::Value(used), Measured::Value(total)) = (used, total) else {
        return CapacityGrid::new(used.clone(), total.clone())
            .id("volume-grid")
            .into_any_element();
    };
    let items: Vec<ChartItem> = vec![ChartItem {
        label: "Used".to_owned(),
        bytes: *used,
        color: Hsla::from(palette::category_color(0, dark)),
        activatable: false,
        inert: false,
        density: None,
        change: None,
        area: None,
    }];
    let free: u64 = total.saturating_sub(*used);
    let (field, labels) = layout_field(
        &items,
        *used,
        Some(free),
        StorageLayout::Band,
        lattice_columns(width),
        STRIP_ROWS,
    );
    let (used_text, used_unit) = format_bytes(*used);
    let (total_text, total_unit) = format_bytes(*total);
    let (used_tip, free_tip): (TipContent, TipContent) = volume_tips(*used, *total);
    LedChart::new(
        field,
        labels,
        "volume-grid",
        format!("Used {used_text} {used_unit} of {total_text} {total_unit}"),
    )
    .tips(vec![used_tip])
    .free_tip(Some(free_tip))
    .launch_focus(FocusTarget::Volume)
    .into_any_element()
}

/// The columns of a chart that fits `width` pixels.
fn lattice_columns(width: f32) -> u16 {
    let columns: f32 = (width / 6.0).clamp(20.0, 400.0).floor();
    (0..=400_u16)
        .rev()
        .find(|&n| f32::from(n) <= columns)
        .unwrap_or(20)
}

fn size_value(bytes: u64, id: &'static str, roll: &Entity<RollingNumber>) -> DisplayValue {
    let (text, unit) = format_bytes(bytes);
    DisplayValue::new(text, unit).id(id).rolling(roll.clone())
}

/// The caption of the newest saved scan as the result of the folder chart
/// (`SCAN-09`): its identity, its age, and the source of the segments, with
/// the bytes in no named item for a scan with no index.
fn saved_scan_text(summary: &ScanSummary, metric: SizeMetric, now: SystemTime) -> String {
    let age: String = crate::viz::categories::age_text(
        now.duration_since(summary.finished_at).unwrap_or_default(),
    );
    let id: String = summary
        .scan_id
        .as_deref()
        .map_or_else(String::new, |id| format!(" {id}"));
    if summary.index.is_some() {
        return format!(
            "Saved scan{id}, {age}. The files can be different now. The chart shows the folders and the direct files of this folder from the index of the saved scan. Rescan measures the folder again."
        );
    }
    let named: u64 = summary
        .children
        .iter()
        .map(|child| child.size(metric))
        .fold(0_u64, u64::saturating_add);
    let (other, unit) = format_bytes(summary.total(metric).saturating_sub(named));
    format!(
        "Saved scan{id}, {age}. The files can be different now. The chart shows the folders and files that the lists of the largest items of the saved scan name directly below this folder; {other} {unit} of the total is in no named item. Rescan measures the folder again."
    )
}

fn done_footer(summary: &ScanSummary) -> String {
    let elapsed: String = summary.elapsed.map_or_else(
        || "an unknown time".to_owned(),
        |e| format!("{:.1} s", e.as_secs_f64()),
    );
    let since: Duration = SystemTime::now()
        .duration_since(summary.finished_at)
        .unwrap_or_default();
    // A saved scan can be days old: its age has the unit of days.
    let age: String = if summary.saved {
        crate::viz::categories::age_text(since)
    } else {
        format_age(since)
    };
    format!(
        "Scanned {} entries in {elapsed} · {age}",
        summary.entries_examined
    )
}

/// The band of a running scan. `shown` is the eased front and never passes
/// `measured`; each block is scaled by `shown / measured`. With a `scale` the
/// band spans it and the rest is lattice; the second value tells that the
/// measurement exceeds the scale.
fn running_field(
    children: &[crate::data::model::ChildSize],
    metric: SizeMetric,
    shown: u64,
    measured: u64,
    scale: Option<u64>,
    width: f32,
    dark: bool,
) -> (LedField, bool) {
    let columns: u16 = lattice_columns(width);
    let larger: bool = scale.is_some_and(|s| s > 0 && shown > s);
    let ratio = |bytes: u64| -> u64 {
        if measured == 0 {
            return 0;
        }
        u64::try_from(u128::from(bytes) * u128::from(shown.min(measured)) / u128::from(measured))
            .unwrap_or(u64::MAX)
    };
    let items: Vec<ChartItem> = children
        .iter()
        .enumerate()
        .map(|(index, child)| ChartItem {
            label: child.name.clone(),
            bytes: ratio(child.size(metric)),
            color: Hsla::from(palette::category_color(index, dark)),
            activatable: false,
            inert: false,
            density: None,
            change: None,
            area: None,
        })
        .filter(|item| item.bytes > 0)
        .collect();
    let total: u64 = items.iter().map(|i| i.bytes).fold(0, u64::saturating_add);
    let scale: Option<u64> = scale.filter(|s| *s > 0);
    let mut field: LedField = if items.is_empty() || total == 0 {
        LedField {
            columns,
            rows: BAND_ROWS,
            segments: Vec::new(),
            free: None,
            head: None,
            phase: None,
        }
    } else {
        let free: Option<u64> = scale.map(|s| s.saturating_sub(total)).filter(|f| *f > 0);
        layout_field(&items, total, free, StorageLayout::Band, columns, BAND_ROWS).0
    };
    field.free = None;
    let color: Hsla = field.segments.last().map_or_else(
        || Hsla::from(palette::neutral_color(dark)),
        |segment: &LedSegment| segment.color,
    );
    let x: u16 = match scale {
        Some(_) => field
            .segments
            .iter()
            .rfind(|segment| !segment.rect.is_empty())
            .map_or(0, |segment| segment.rect.x + segment.rect.w + 1),
        None => field.columns.saturating_sub(HEAD_COLUMNS),
    }
    .min(field.columns.saturating_sub(HEAD_COLUMNS));
    field.head = Some(LedHead {
        rect: CellRect::new(x, 0, HEAD_COLUMNS.min(field.columns), field.rows),
        color,
    });
    (field, larger)
}

impl StorageScreen {
    /// Sets the fill of each segment of the Done chart: 0 to 1 in palette
    /// order, then idle. Reduce Motion applies the full fill at once.
    fn apply_fill_in(
        &mut self,
        field: &mut LedField,
        summary: &ScanSummary,
        window: &Window,
        cx: &Context<Self>,
    ) {
        let key = FillKey {
            finished_at: summary.finished_at,
            root: summary.root.clone(),
            layout: self.layout,
            metric: self.metric,
            other_open: self.other_open,
        };
        let now: Instant = self.clock.now();
        if self.fill_key.as_ref() != Some(&key) {
            self.fill_key = Some(key);
            self.fill_start = now;
        }
        let gate: motion::Gate = self.gate(window, cx);
        let elapsed: Duration = now.saturating_duration_since(self.fill_start);
        let count: usize = field.segments.len();
        let running: bool = gate.transitions() && elapsed < motion::fill_in_total(count);
        let axis = if self.layout == StorageLayout::Band {
            FillAxis::Horizontal
        } else {
            FillAxis::Vertical
        };
        for (index, segment) in field.segments.iter_mut().enumerate() {
            segment.axis = axis;
            segment.fill = if gate.transitions() {
                if running {
                    motion::fill_in(elapsed, index)
                } else {
                    1.0
                }
            } else {
                1.0
            };
        }
        self.last_fill = field.segments.last().map_or(1.0, |s| s.fill);
        if running {
            window.request_animation_frame();
        }
    }

    /// The progress of the entry sweep of the ring layout, or `None` for the
    /// final state (Reduce Motion, or the sweep is over).
    fn ring_sweep(
        &mut self,
        summary: &ScanSummary,
        window: &Window,
        cx: &Context<Self>,
    ) -> Option<f32> {
        let key = FillKey {
            finished_at: summary.finished_at,
            root: summary.root.clone(),
            layout: self.layout,
            metric: self.metric,
            other_open: self.other_open,
        };
        let now: Instant = self.clock.now();
        if self.fill_key.as_ref() != Some(&key) {
            self.fill_key = Some(key);
            self.fill_start = now;
        }
        if !self.gate(window, cx).transitions() {
            return None;
        }
        let total: Duration = sweep_total(4);
        let elapsed: Duration = now.saturating_duration_since(self.fill_start);
        if elapsed >= total {
            return None;
        }
        window.request_animation_frame();
        Some(elapsed.as_secs_f32() / total.as_secs_f32())
    }

    fn metric_control(&self, cx: &mut Context<Self>) -> AnyElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let metrics: [(&'static str, &'static str, SizeMetric); 2] = [
            ("metric-allocated", "Allocated", SizeMetric::Allocated),
            ("metric-logical", "Logical", SizeMetric::Logical),
        ];
        let active: usize = metrics.iter().position(|m| m.2 == self.metric).unwrap_or(0);
        let entity = cx.entity();
        SegmentedControl::new(
            "metric-control",
            "Size metric",
            metrics
                .iter()
                .map(|m| (SharedString::from(m.0), SharedString::from(m.1)))
                .collect(),
            active,
        )
        .track(to_hsla(tokens.surface_inset))
        .on_change(move |index, _, cx| {
            if let Some(m) = metrics.get(index) {
                entity.update(cx, |screen, cx| {
                    screen.metric = m.2;
                    // The rows of "Largest items" follow the metric, so a
                    // selection that a row no longer shows is cleared.
                    screen.selected.1.clear();
                    cx.notify();
                });
            }
        })
        .into_any_element()
    }

    /// Selects the layout of the folder chart.
    pub fn set_layout(&mut self, layout: StorageLayout, cx: &mut Context<Self>) {
        self.other_open = false;
        if self.layout != layout {
            self.layout = layout;
            cx.notify();
        }
    }

    fn layout_control(&self, cx: &mut Context<Self>) -> AnyElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let layouts: [(&'static str, StorageLayout); 4] = [
            ("layout-tiles", StorageLayout::Tiles),
            ("layout-band", StorageLayout::Band),
            ("layout-columns", StorageLayout::Columns),
            ("layout-ring", StorageLayout::Ring),
        ];
        let active: usize = layouts.iter().position(|l| l.1 == self.layout).unwrap_or(0);
        let entity = cx.entity();
        SegmentedControl::new(
            "layout-control",
            "Chart layout",
            layouts
                .iter()
                .map(|l| (SharedString::from(l.0), SharedString::from(l.1.name())))
                .collect(),
            active,
        )
        .track(to_hsla(tokens.surface_inset))
        .on_change(move |index, _, cx| {
            if let Some(l) = layouts.get(index) {
                entity.update(cx, |screen, cx| {
                    screen.layout = l.1;
                    cx.notify();
                });
            }
        })
        .into_any_element()
    }

    /// Selects the grouping of the folder chart.
    pub fn set_grouping(&mut self, grouping: Grouping, cx: &mut Context<Self>) {
        if self.grouping != grouping {
            self.grouping = grouping;
            self.focused = None;
            cx.notify();
        }
    }

    fn grouping_control(&self, cx: &mut Context<Self>) -> AnyElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let groupings: [(&'static str, &'static str, Grouping); 2] = [
            ("grouping-folders", "Folders", Grouping::Folders),
            ("grouping-categories", "Categories", Grouping::Categories),
        ];
        let active: usize = groupings
            .iter()
            .position(|g| g.2 == self.grouping)
            .unwrap_or(0);
        let entity = cx.entity();
        SegmentedControl::new(
            "grouping-control",
            "Grouping",
            groupings
                .iter()
                .map(|g| (SharedString::from(g.0), SharedString::from(g.1)))
                .collect(),
            active,
        )
        .track(to_hsla(tokens.surface_inset))
        .on_change(move |index, _, cx| {
            if let Some(g) = groupings.get(index) {
                entity.update(cx, |screen, cx| screen.set_grouping(g.2, cx));
            }
        })
        .into_any_element()
    }

    /// "Choose folder…", the menu of the recent folders, and the line of
    /// the last refused choice (`STOR-10`).
    fn folder_controls(&self, cx: &mut Context<Self>, tokens: &Tokens) -> AnyElement {
        let this: Entity<Self> = cx.entity();
        let default: Option<PathBuf> = self.model.read(cx).default_scan_root();
        let base: Option<PathBuf> = self.base_root(cx);
        // The default root first when a chosen folder replaces it, then the
        // recent folders, with no entry for the base of now.
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        if self.chosen_root.is_some()
            && let Some(home) = &default
        {
            entries.push((format!("Home folder: {}", home.display()), home.clone()));
        }
        for root in self.recent.iter().flatten() {
            if Some(root) != base.as_ref() && Some(root) != default.as_ref() {
                entries.push((root.display().to_string(), root.clone()));
            }
        }
        let mut row = h_flex()
            .gap(tokens::SPACE_2)
            .items_center()
            .flex_wrap()
            .child(
                ActionButton::new("scan-choose-folder", "Choose folder…")
                    .variant(ButtonVariant::Quiet)
                    .on_click(cx.listener(|screen, _, _, cx| screen.choose_folder(cx))),
            );
        if !entries.is_empty() {
            row = row.child(
                Button::new("scan-recent-folders")
                    .ghost()
                    .small()
                    .label("Recent folders")
                    .icon(IconName::ChevronDown)
                    .dropdown_menu(move |mut menu, _, _| {
                        for (label, root) in entries.clone() {
                            let entity: Entity<Self> = this.clone();
                            menu =
                                menu.item(PopupMenuItem::new(label).on_click(move |_, _, cx| {
                                    let root: PathBuf = root.clone();
                                    entity.update(cx, |screen, cx| screen.scan_folder(root, cx));
                                }));
                        }
                        menu
                    }),
            );
        }
        v_flex()
            .gap(tokens::SPACE_1)
            .child(row)
            .children(
                self.choice_problem
                    .clone()
                    .map(|text| caption("scan-choose-problem", format!("Problem: {text}"), tokens)),
            )
            .into_any_element()
    }

    /// The levels of the path stack below the base root. `None` at the
    /// default root.
    fn breadcrumb(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self.path_stack.is_empty() && self.chosen_root.is_none() {
            return None;
        }
        let mut row = h_flex().gap(tokens::SPACE_1).items_center().flex_wrap();
        let default: String = self
            .base_root(cx)
            .map_or_else(|| "Root".to_owned(), |p| last_component(&p));
        let mut levels: Vec<(usize, String)> = vec![(0, default)];
        levels.extend(
            self.path_stack
                .iter()
                .enumerate()
                .map(|(i, p)| (i + 1, last_component(p))),
        );
        let last: usize = self.path_stack.len();
        for (level, name) in levels {
            if level > 0 {
                row = row.child("›");
            }
            row = row.child(
                Button::new(SharedString::from(format!("crumb-{level}")))
                    .ghost()
                    .small()
                    .label(name)
                    .disabled(level == last)
                    .on_click(cx.listener(move |screen, _, _, cx| screen.pop_to(level, cx))),
            );
        }
        Some(row.into_any_element())
    }

    fn idle_body(&self, root: &Path, cx: &mut Context<Self>, id: &'static str) -> AnyElement {
        let name: String = last_component(root);
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let model: &AppModel = self.model.read(cx);
        let at_home: bool = model.default_scan_root().as_deref() == Some(root);
        let choice: Option<FolderChoice> = match &model.folder_choice {
            Loadable::Ready(choice) | Loadable::Stale(choice) => Some(choice.as_ref().clone()),
            Loadable::Loading | Loadable::Unavailable(_) => None,
        };
        let state: Option<ActionState> = model.actions.state(&Slot::GuardedFolders).cloned();
        // Before the first scan of the home folder with no choice, or when
        // the user opens it again, the scan waits for the choice.
        if at_home && (matches!(choice, Some(FolderChoice::NotChosen)) || self.folders_open) {
            return self.folder_step(&name, state.as_ref(), cx, tokens);
        }
        let mut body = v_flex()
            .gap(tokens::SPACE_3)
            .child(div().id(id).child(format!(
                "Measure the folders of {}. The scan reads sizes only and changes nothing.",
                root.display()
            )));
        if at_home && let Some(choice) = &choice {
            body = body.child(
                h_flex()
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .flex_wrap()
                    .child(caption("folder-choice", folder_choice_text(choice), tokens))
                    .child(
                        ActionButton::new("folder-choice-change", "Change…")
                            .variant(ButtonVariant::Quiet)
                            .on_click(cx.listener(|screen, _, _, cx| {
                                let included: Vec<GuardedFolder> =
                                    match &screen.model.read(cx).folder_choice {
                                        Loadable::Ready(choice) | Loadable::Stale(choice) => {
                                            choice.included().to_vec()
                                        }
                                        Loadable::Loading | Loadable::Unavailable(_) => Vec::new(),
                                    };
                                screen.folder_picks = included;
                                screen.folders_open = true;
                                cx.notify();
                            })),
                    ),
            );
        }
        body.child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_start()
                .child(
                    ActionButton::new("scan-start", format!("Scan {name}"))
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|screen, _, _, cx| screen.start(cx))),
                )
                .child(self.folder_controls(cx, tokens)),
        )
        .into_any_element()
    }

    /// The step of the choice of the guarded folders (`ACC-04`): a checkbox
    /// for each folder, and one button that writes the choice and scans.
    fn folder_step(
        &self,
        name: &str,
        state: Option<&ActionState>,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let mut boxes = v_flex().gap(tokens::SPACE_2);
        for folder in GuardedFolder::ALL {
            let checked: bool = self.folder_picks.contains(&folder);
            let entity: Entity<Self> = cx.entity();
            boxes = boxes.child(crate::ui::focus::Revealed::new(
                format!("folder-{}", folder.as_str()),
                Checkbox::new(SharedString::from(format!("folder-{}", folder.as_str())))
                    .label(folder.folder_name())
                    .checked(checked)
                    .on_click(move |value, _, cx| {
                        let value: bool = *value;
                        entity.update(cx, |screen, cx| {
                            screen.folder_picks.retain(|known| *known != folder);
                            if value {
                                screen.folder_picks.push(folder);
                            }
                            cx.notify();
                        });
                    }),
            ));
        }
        let busy: bool = matches!(state, Some(ActionState::Pending));
        v_flex()
            .gap(tokens::SPACE_3)
            .child(
                div()
                    .id("folder-step")
                    .test_support()
                    .aria_label("Choose the guarded folders that the scan opens")
                    .font_weight(FontWeight::MEDIUM)
                    .child("Choose the guarded folders that the scan opens"),
            )
            .child(caption(
                "folder-step-note",
                "macOS asks for access to each folder that you include, one at a time. A folder that you leave out is not opened: the scan names it as left out and does not count it. The choice is saved in the configuration, and the command svalnir scan uses it too.",
                tokens,
            ))
            .child(boxes)
            .child(
                h_flex().gap(tokens::SPACE_2).child(
                    ActionButton::new("folder-step-save", format!("Save the choice and scan {name}"))
                        .variant(ButtonVariant::Primary)
                        .loading(busy)
                        .on_click(cx.listener(|screen, _, _, cx| {
                            let mut include: Vec<GuardedFolder> = screen.folder_picks.clone();
                            include.sort();
                            screen.folders_open = false;
                            screen.model.update(cx, |model, cx| {
                                model.run_action(Action::GuardedFolders { include }, cx);
                            });
                        })),
                ),
            )
            .into_any_element()
    }

    /// The running view: the total, the path, and the band that fills.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "one build of the running view"
    )]
    fn running_body(
        &mut self,
        progress: &ScanProgress,
        started: Instant,
        mono: &SharedString,
        width: f32,
        dark: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let metric: SizeMetric = self.metric;
        let measured: u64 = match metric {
            SizeMetric::Allocated => progress.allocated,
            SizeMetric::Logical => progress.logical,
        };
        let gate: motion::Gate = self.gate(window, cx);
        let now: Instant = self.clock.now();
        if self.front_target != measured {
            self.front_from = if gate.transitions() {
                motion::eased_front(
                    self.front_from,
                    self.front_target,
                    now.saturating_duration_since(self.front_at),
                )
            } else {
                measured
            };
            self.front_target = measured;
            self.front_at = now;
        }
        let shown: u64 = if gate.transitions() {
            motion::eased_front(
                self.front_from,
                self.front_target,
                now.saturating_duration_since(self.front_at),
            )
        } else {
            measured
        };
        if shown < measured {
            window.request_animation_frame();
        }
        let scale: Option<u64> = self.scale.or_else(|| {
            if !self.path_stack.is_empty() {
                return None;
            }
            match &self.model.read(cx).host {
                Loadable::Ready(h) | Loadable::Stale(h) => {
                    match used_capacity(&h.disk_total, &h.disk_available) {
                        Measured::Value(used) => Some(used),
                        Measured::Unavailable(_) => None,
                    }
                }
                _ => None,
            }
        });
        let (field, larger): (LedField, bool) = running_field(
            &progress.children,
            metric,
            shown,
            measured,
            scale,
            width,
            dark,
        );
        let path: String = progress
            .current_path
            .as_ref()
            .map_or_else(String::new, |p| {
                middle_ellipsis(&p.display().to_string(), MAX_PATH_CHARS)
            });
        let label: String = format!("Scanning, {} entries read", progress.entries);
        v_flex()
            .gap(tokens::SPACE_3)
            .child(
                h_flex()
                    .items_start()
                    .justify_between()
                    .child(size_value(shown, "scan-running-total", &self.roll_total))
                    .child(
                        v_flex()
                            .items_end()
                            .child(caption(
                                "scan-running-entries",
                                format!("{} entries", progress.entries),
                                tokens,
                            ))
                            .child(
                                div()
                                    .id("scan-running-elapsed")
                                    .font_family(mono.clone())
                                    .text_size(tokens::TEXT_CAPTION)
                                    .child(format!("{} s", started.elapsed().as_secs())),
                            ),
                    ),
            )
            .child(
                h_flex().gap(tokens::SPACE_2).child("Scanning").child(
                    div()
                        .id("scan-running-path")
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_CAPTION)
                        .text_color(to_hsla(tokens.muted_foreground))
                        .child(path),
                ),
            )
            .child(LedChart::new(field, Vec::new(), "scan-band", label))
            .children(larger.then(|| {
                caption(
                    "scan-larger",
                    "Larger than the earlier measurement.",
                    tokens,
                )
            }))
            .child(
                h_flex().child(
                    ActionButton::new("scan-cancel", "Cancel").on_click(cx.listener(
                        |screen, _, _, cx| {
                            screen.model.update(cx, |model, _| model.cancel_scan());
                        },
                    )),
                ),
            )
            .into_any_element()
    }

    #[expect(clippy::too_many_lines, reason = "one build of the done view")]
    #[expect(clippy::too_many_arguments, reason = "the render state of one screen")]
    fn done_body(
        &mut self,
        summary: &Arc<ScanSummary>,
        width: f32,
        dark: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
        tokens: &Tokens,
        metric_caption: AnyElement,
    ) -> AnyElement {
        // By category, the chart has one segment for each category of the
        // scan and no folder to open, no density, and no ghost.
        let by_category: bool = self.grouping == Grouping::Categories;
        let category_problem: Option<String> = match (&summary.categories, by_category) {
            (CategoryState::Unavailable(reason), true) => Some(reason.clone()),
            _ => None,
        };
        let tiles: bool = self.layout == StorageLayout::Tiles;
        let segments: Vec<Segment> = if by_category {
            Vec::new()
        } else if self.other_open && tiles {
            open_other(&summary.children, self.metric, DEFAULT_SEGMENTS)
        } else {
            breakdown(&summary.children, self.metric, DEFAULT_SEGMENTS)
        };
        let segments: Vec<Segment> = mark_changed(segments, summary);
        let areas: Vec<Option<u64>> = open_areas(&segments);
        let mut color_index: usize = 0;
        // The ghost compares with the scan before this one, only when both
        // are comparable.
        let earlier: Option<Arc<ScanSummary>> = if by_category {
            None
        } else {
            self.model.read(cx).earlier_scan(summary)
        };
        let delta: Option<ScanDelta> = earlier
            .as_ref()
            .map(|e| scan_delta(e, summary, self.metric))
            .filter(|d| d.comparable);
        let used_sources: Vec<usize> = segments.iter().filter_map(|s| s.source_index).collect();
        let category_rows: Vec<ChartItem> = match (&summary.categories, by_category) {
            (CategoryState::Available(rows), true) => category_items(rows, self.metric, dark),
            _ => Vec::new(),
        };
        let mut items: Vec<ChartItem> = segments
            .iter()
            .map(|segment| {
                let color: Hsla = if segment.is_other {
                    Hsla::from(palette::neutral_color(dark))
                } else {
                    let c = Hsla::from(palette::category_color(color_index, dark));
                    color_index += 1;
                    c
                };
                ChartItem {
                    label: segment.label.clone(),
                    bytes: segment.bytes,
                    color,
                    activatable: segment
                        .source_index
                        .is_some_and(|i| summary.children[i].is_directory),
                    inert: false,
                    // A file is not a folder: it keeps the default share.
                    density: if let Some(i) = segment.source_index {
                        summary.children[i]
                            .is_directory
                            .then(|| {
                                density_of(
                                    summary.children[i].allocated,
                                    summary.children[i].logical,
                                )
                            })
                            .flatten()
                    } else {
                        let (allocated, logical) = summary
                            .children
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| !used_sources.contains(i))
                            .fold((0_u64, 0_u64), |(a, l), (_, c)| {
                                (a.saturating_add(c.allocated), l.saturating_add(c.logical))
                            });
                        density_of(allocated, logical)
                    },
                    change: segment
                        .source_index
                        .and_then(|i| delta.as_ref().and_then(|d| d.changes.get(i).copied())),
                    area: None,
                }
            })
            .collect();
        // An open "Other" (`STOR-15`): its members are neutral and take two
        // thirds of the chart; "Other" opens with a click or Enter in the
        // tiles layout. A changed child is muted (`STOR-14`).
        for ((item, segment), area) in items.iter_mut().zip(&segments).zip(&areas) {
            item.area = *area;
            if segment.in_other {
                item.color = Hsla::from(palette::neutral_color(dark));
            }
            // The smaller "Other" of an open "Other" does not open again.
            if segment.is_other && !segment.in_other && tiles {
                item.activatable = true;
            }
            if segment
                .source_index
                .and_then(|i| summary.children.get(i))
                .is_some_and(|child| summary.stale.contains(&child.path))
            {
                item.inert = true;
            }
        }
        items.extend(category_rows);
        // Free space and "Not scanned" only for the default root, with a
        // measured volume. "Not scanned" is the used space of the volume
        // less the scan total, and the used space is allocated space, so the
        // segment shows only with the allocated metric: a logical total is a
        // different quantity. On APFS the used space is the space of the
        // container, so the segment also has the other volumes of the
        // container, the snapshots, and purgeable data.
        let mut free_bytes: Option<u64> = None;
        let at_default_root: bool =
            self.model.read(cx).default_scan_root().as_deref() == Some(summary.root.as_path());
        if at_default_root && self.path_stack.is_empty() && category_problem.is_none() {
            let host: Loadable<HostSnapshot> = self.model.read(cx).host.clone();
            if let Loadable::Ready(snapshot) | Loadable::Stale(snapshot) = host
                && let (Measured::Value(total), Measured::Value(available)) =
                    (&snapshot.disk_total, &snapshot.disk_available)
            {
                free_bytes = Some(*available);
                let unscanned: u64 =
                    unscanned_bytes(*total, *available, summary.total(self.metric), self.metric);
                if unscanned > 0 {
                    items.push(ChartItem {
                        label: "Not scanned".to_owned(),
                        bytes: unscanned,
                        color: Hsla::from(palette::neutral_color(dark)),
                        activatable: false,
                        inert: true,
                        density: None,
                        change: None,
                        area: None,
                    });
                }
            }
        }
        let segment_paths: Vec<Option<PathBuf>> = (0..items.len())
            .map(|index| segment_path(&segments, summary, index))
            .collect();
        let reclaim: Vec<u64> =
            super::reclaim_mark::reclaim_by_segment(&segment_paths, &self.model.read(cx).cleanup);
        let rows: Vec<LegendRow> = items
            .iter()
            .zip(&reclaim)
            .map(|(item, reclaim)| {
                let (text, unit) = format_bytes(item.bytes);
                LegendRow {
                    name: item.label.clone().into(),
                    size: format!("{text} {unit}").into(),
                    color: item.color,
                    activatable: item.activatable,
                    density: item
                        .density
                        .filter(|d| *d < 0.9)
                        .map(|d| format!("{:.0}% dense", d * 100.0).into()),
                    delta: item
                        .change
                        .and_then(change_text)
                        .map(|(text, larger)| (text.into(), larger)),
                    reclaim: super::reclaim_mark::reclaim_text(*reclaim).map(Into::into),
                }
            })
            .collect();
        let this: Entity<Self> = cx.entity();
        let ring_this: Entity<Self> = this.clone();
        let select_this: Entity<Self> = this.clone();
        let select_metric: SizeMetric = self.metric;
        let select_summary: Arc<ScanSummary> = Arc::clone(summary);
        let select_segments: Vec<Segment> = segments.clone();
        let open: OpenFn = Rc::new(move |index, app| {
            let Some(segment) = select_segments.get(index) else {
                return;
            };
            if segment.is_other && !segment.in_other && tiles {
                select_this.update(app, |screen, cx| {
                    screen.other_open = true;
                    cx.notify();
                });
                return;
            }
            let Some(child) = segment
                .source_index
                .and_then(|i| select_summary.children.get(i))
            else {
                return;
            };
            if child.is_directory {
                let path: PathBuf = child.path.clone();
                let expected: u64 = child.size(select_metric);
                select_this.update(app, |screen, cx| {
                    screen.push_with_scale(path, Some(expected), cx);
                });
            }
        });
        let legend_open = Rc::clone(&open);
        // From 640 px of content the ring has its legend at the right.
        let side_by_side: bool = self.layout == StorageLayout::Ring && width >= RING_SIDE_WIDTH;
        let legend_width: f32 = if side_by_side { 0.0 } else { width };
        // "Exclude" of the row menu of a segment and of its legend row: the
        // same configuration path as the "Exclude" control of a unit of an
        // inspection (`DESIGN.md` §4, "Row menu").
        let exclude: ExcludeHandler = {
            let model: Entity<AppModel> = self.model.clone();
            let screen: Entity<Self> = cx.entity();
            Rc::new(move |path: &Path, _, cx: &mut gpui_kit::App| {
                let Some(text) = path.to_str().map(str::to_owned) else {
                    return;
                };
                screen.update(cx, |screen, cx| {
                    screen.chart_exclusion = Some(text.clone());
                    cx.notify();
                });
                let action = Action::Exclude {
                    path: text,
                    scope: ExclusionScope::ManualAndAutomatic,
                    add: true,
                };
                model.update(cx, |model, cx| model.run_action(action, cx));
            })
        };
        let legend: Legend = Legend::new(rows, legend_width, "storage-legend")
            .paths(segment_paths.clone())
            .on_exclude(Rc::clone(&exclude))
            .highlight(self.focused)
            .on_select(move |index, _, app| legend_open(index, app))
            .on_hover(move |index, _, app| {
                this.update(app, |screen, cx| {
                    if screen.focused != index {
                        screen.focused = index;
                        cx.notify();
                    }
                });
            });
        let total_items: u64 = items.iter().map(|i| i.bytes).fold(0, u64::saturating_add);
        let chart_rows: u16 = if self.layout == StorageLayout::Band {
            BAND_ROWS
        } else {
            CHART_ROWS
        };
        let (metric_name, other_name, other_metric): (&str, &str, SizeMetric) = match self.metric {
            SizeMetric::Allocated => ("Allocated", "Logical", SizeMetric::Logical),
            SizeMetric::Logical => ("Logical", "Allocated", SizeMetric::Allocated),
        };
        let tips: Vec<TipContent> = items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let child = segments
                    .get(index)
                    .and_then(|segment| segment.source_index)
                    .and_then(|i| summary.children.get(i));
                if item.inert {
                    return segment_tip(
                        &item.label,
                        item.bytes,
                        total_items,
                        (metric_name, item.bytes),
                        None,
                        Some(NOT_SCANNED_NOTE.to_owned()),
                    );
                }
                let mut tip: TipContent = segment_tip(
                    &item.label,
                    item.bytes,
                    total_items,
                    (metric_name, item.bytes),
                    child.map(|c| (other_name, c.size(other_metric))),
                    child.filter(|c| c.is_directory).map(|c| path_note(&c.path)),
                );
                // The density and the change are the measured values of the
                // legend row; an item without them gets no row.
                if let Some(density) = item.density {
                    tip = tip.row("Density", format!("{:.0}%", density * 100.0));
                }
                if let Some((text, _)) = item.change.and_then(change_text) {
                    tip = tip.row("Change", text);
                }
                tip
            })
            .collect();
        let free_card: Option<TipContent> =
            free_bytes.map(|free| free_tip(free, total_items.saturating_add(free)));
        let chart: AnyElement = if total_items == 0 {
            self.twinkle = None;
            caption("storage-band-scale", scale_caption(0, 0), tokens)
        } else if self.layout == StorageLayout::Ring {
            // The ring has no idle field, so the twinkle timer stops.
            self.twinkle = None;
            let sweep: Option<f32> = self.ring_sweep(summary, window, cx);
            let label: String =
                chart_label(self.layout, &summary.root.display().to_string(), &items);
            let chart_open = Rc::clone(&open);
            let (used_text, used_unit) = format_bytes(total_items);
            // Round up: a step of a chart that has bytes is not 0 B.
            let step_bytes: u64 = total_items
                .saturating_add(free_bytes.unwrap_or(0))
                .div_ceil(u64::try_from(STEPS).unwrap_or(1).max(1));
            let (step_text, step_unit) = format_bytes(step_bytes);
            v_flex()
                .gap(tokens::SPACE_2)
                .child(
                    CellRing::new(
                        items.clone(),
                        free_bytes,
                        "storage-band",
                        label,
                        (format!("{used_text} {used_unit}"), "used".to_owned()),
                    )
                    .focus(self.focused)
                    .tips(tips.clone())
                    .free_tip(free_card)
                    .reduce_motion(cx.reduce_motion())
                    .launch_focus(FocusTarget::Folders)
                    .sweep(sweep)
                    .on_hover(move |index, _, app| {
                        ring_this.update(app, |screen, cx| {
                            if screen.focused != index {
                                screen.focused = index;
                                cx.notify();
                            }
                        });
                    })
                    .on_select(move |index, _, app| chart_open(index, app)),
                )
                .child(caption(
                    "storage-band-scale",
                    format!("1 step = {step_text} {step_unit}"),
                    tokens,
                ))
                .into_any_element()
        } else {
            let (mut field, labels): (LedField, Vec<TileLabel>) = layout_field(
                &items,
                total_items,
                free_bytes,
                self.layout,
                lattice_columns(width),
                chart_rows,
            );
            let per_cell: u64 = bytes_per_cell(&items, &field);
            super::reclaim_mark::apply_reclaim(&mut field, &reclaim, per_cell);
            self.apply_fill_in(&mut field, summary, window, cx);
            if self.gate(window, cx).continuous() {
                field.phase = Some(self.phase);
                self.start_twinkle(cx);
            } else {
                self.twinkle = None;
            }
            let label: String =
                chart_label(self.layout, &summary.root.display().to_string(), &items);
            let chart_open = Rc::clone(&open);
            let led_this: Entity<Self> = cx.entity();
            v_flex()
                .gap(tokens::SPACE_2)
                .child(
                    LedChart::new(field, labels, "storage-band", label)
                        .focus(self.focused)
                        .tips(tips)
                        .free_tip(free_card.clone())
                        .launch_focus(FocusTarget::Folders)
                        .reduce_motion(cx.reduce_motion())
                        .on_hover(move |index, _, app| {
                            led_this.update(app, |screen, cx| {
                                if screen.focused != index {
                                    screen.focused = index;
                                    cx.notify();
                                }
                            });
                        })
                        .on_select(move |index, _, app| chart_open(index, app)),
                )
                .child(caption(
                    "storage-band-scale",
                    scale_caption(per_cell, total_items),
                    tokens,
                ))
                .into_any_element()
        };
        // The row actions of the chart act on the segment that the pointer
        // or the keyboard has (§4, "Row menu").
        let focus_this: Entity<Self> = cx.entity();
        let focused_path: PathSource = Rc::new(move |cx| {
            focus_this
                .read(cx)
                .focused
                .and_then(|index| segment_paths.get(index).cloned().flatten())
        });
        let chart: AnyElement = path_menu_with_exclude(
            path_keys(
                v_flex().id("storage-chart-actions"),
                Rc::clone(&focused_path),
            ),
            focused_path,
            exclude,
        )
        .child(chart)
        .into_any_element();
        // The state line of the last "Exclude" of the chart (§7).
        let exclusion_state: Option<ActionState> = self.chart_exclusion.as_ref().and_then(|path| {
            self.model
                .read(cx)
                .actions
                .state(&Slot::Exclusion(path.clone()))
                .cloned()
        });
        let chart: AnyElement = match exclusion_state {
            Some(state) => v_flex()
                .gap(tokens::SPACE_2)
                .child(chart)
                .child(action_status("storage-exclusion-state", &state, tokens))
                .into_any_element(),
            None => chart,
        };
        let has_density: bool = total_items > 0 && items.iter().any(|i| i.density.is_some());
        let chart: AnyElement = if has_density {
            let muted: Hsla = to_hsla(tokens.muted_foreground);
            v_flex()
                .gap(tokens::SPACE_2)
                .child(chart)
                .child(
                    h_flex()
                        .id("storage-density-key")
                        .test_support()
                        .aria_label("Lit cells: allocated size ÷ logical size")
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .text_size(tokens::TEXT_CAPTION)
                        .text_color(muted)
                        .child(density_swatch(0.2, 6, 2, muted, dark))
                        .child(density_swatch(0.9, 6, 2, muted, dark))
                        .child("Lit cells: allocated size ÷ logical size"),
                )
                .into_any_element()
        } else {
            chart
        };
        let mut value_row = h_flex()
            .items_center()
            .gap(tokens::SPACE_3)
            .child(size_value(
                summary.total(self.metric),
                "scan-total",
                &self.roll_total,
            ));
        let mut notes = v_flex().gap(tokens::SPACE_1);
        // The grouping control ends the value row, so it adds no height.
        let grouping: AnyElement = self.grouping_control(cx);
        if summary.ended == ScanEnd::Cancelled {
            value_row =
                value_row.child(StatusPill::new("Cancelled", Tone::Neutral).id("scan-pill"));
            notes = notes.child(caption(
                "scan-cancelled-note",
                "The scan stopped before the end. The sizes cover the part that it read.",
                tokens,
            ));
        } else if !summary.complete {
            value_row = value_row.child(StatusPill::new("Partial", Tone::Warning).id("scan-pill"));
        }
        if !summary.complete {
            for (index, gap) in summary.gaps.iter().enumerate() {
                notes = notes.child(
                    div()
                        .id(SharedString::from(format!("scan-gap-{index}")))
                        .text_size(tokens::TEXT_CAPTION)
                        .child(format!("{} × {}", gap.cause_text, gap.count)),
                );
            }
            if summary.ended != ScanEnd::Cancelled {
                notes = notes.child(caption(
                    "scan-partial-note",
                    "The total covers only what the scan could read.",
                    tokens,
                ));
            }
        }
        // The metric, its value, and the causes of a gap form one group;
        // SPACE_4 separates the group from the chart.
        let head = v_flex()
            .gap(tokens::SPACE_2)
            .mb(tokens::SPACE_1)
            .child(
                v_flex().gap(tokens::SPACE_1).child(metric_caption).child(
                    h_flex()
                        .items_center()
                        .gap(tokens::SPACE_3)
                        .child(value_row)
                        .child(div().flex_1())
                        .child(grouping),
                ),
            )
            .child(notes);
        let mut col = v_flex().gap(tokens::SPACE_3).child(head);
        col = col.children(self.breadcrumb(cx));
        if !summary.stale.is_empty() || !summary.remeasured.is_empty() {
            col = col.child(caption("storage-rescan-after-operation", "Files changed after the scan. Totals may be incomplete. Rescan to update categories, file types and the largest items.", tokens));
        }
        if summary.saved {
            col = col.child(caption(
                "storage-saved-scan",
                saved_scan_text(summary, self.metric, SystemTime::now()),
                tokens,
            ));
        }
        if let Some(reason) = category_problem {
            // An unavailable breakdown is not zero: no chart, the reason.
            return col
                .child(caption(
                    "storage-categories-unavailable",
                    format!("Categories: {UNAVAILABLE_TEXT}. {reason}."),
                    tokens,
                ))
                .child(caption("scan-footer", done_footer(summary), tokens))
                .child(
                    h_flex()
                        .gap(tokens::SPACE_2)
                        .items_start()
                        .child(
                            ActionButton::new("scan-rescan", "Rescan")
                                .on_click(cx.listener(|screen, _, _, cx| screen.start(cx))),
                        )
                        .child(self.folder_controls(cx, tokens)),
                )
                .into_any_element();
        }
        if side_by_side && total_items > 0 {
            col = col.child(
                h_flex()
                    .items_center()
                    .gap(tokens::SPACE_6)
                    .child(chart)
                    .child(div().flex_1().min_w(px(0.0)).child(legend)),
            );
        } else {
            col = col.child(chart).child(legend);
        }
        if let (Some(earlier), Some(delta)) = (&earlier, &delta) {
            let offset: Option<i32> = self
                .model
                .read(cx)
                .history
                .back()
                .and_then(|sample| sample.utc_offset);
            let utc: &str = if offset.is_some() { "" } else { " UTC" };
            let mut ghost = v_flex().gap(tokens::SPACE_1);
            if let Some(text) = gone_text(&delta.gone) {
                ghost = ghost.child(caption("storage-ghost-gone", text, tokens));
            }
            ghost = ghost.child(caption(
                "storage-ghost-caption",
                format!(
                    "Compared with the scan of {}{utc}{}",
                    clock_text(earlier.finished_at, offset),
                    if earlier.saved {
                        " (indexed folders only)"
                    } else {
                        ""
                    }
                ),
                tokens,
            ));
            col = col.child(ghost);
        }
        let (scanned, scanned_unit) = format_bytes(summary.total(self.metric));
        let mut stats: StatRow = StatRow::new("storage-stat-").item(
            StatItem::new("scanned", "Scanned", Some(scanned), to_hsla(tokens.brand))
                .suffix(scanned_unit),
        );
        if let Some(free) = free_bytes {
            let (text, unit) = format_bytes(free);
            stats = stats.item(
                StatItem::new("free", "Free", Some(text), to_hsla(tokens.muted_foreground))
                    .suffix(unit),
            );
        }
        if !summary.gaps.is_empty() {
            let causes: usize = summary.gaps.len();
            stats = stats.item(
                StatItem::new(
                    "unread",
                    "Not read",
                    Some(causes.to_string()),
                    to_hsla(tokens.warning),
                )
                .suffix(if causes == 1 { "cause" } else { "causes" }),
            );
        }
        col = col.child(stats);
        // Regions that need Full Disk Access get the control of Diagnostics
        // (`ACC-03`) below the stat row with the count of the causes: it
        // opens the fixed URL of the pane.
        if !summary.complete && summary.gaps.iter().any(|gap| gap.needs_full_disk_access) {
            col = col.child(self.settings_control(cx, tokens));
        }
        col.child(caption("scan-footer", done_footer(summary), tokens))
            .child(
                h_flex()
                    .gap(tokens::SPACE_2)
                    .items_start()
                    .child(
                        ActionButton::new("scan-rescan", "Rescan")
                            .on_click(cx.listener(|screen, _, _, cx| screen.start(cx))),
                    )
                    .child(self.folder_controls(cx, tokens)),
            )
            .into_any_element()
    }
}

impl StorageScreen {
    /// "Open System Settings" for a scan with regions that need Full Disk
    /// Access, with the caption of Diagnostics and a problem line when the
    /// system did not open the pane.
    fn settings_control(&self, cx: &mut Context<Self>, tokens: &Tokens) -> AnyElement {
        let pane: SettingsPane = SettingsPane::FullDiskAccess;
        let mut control = v_flex()
            .gap(tokens::SPACE_1)
            .items_start()
            .mt(tokens::SPACE_1)
            .child(
                ActionButton::new("scan-open-settings", "Open System Settings")
                    .variant(ButtonVariant::Secondary)
                    .on_click(cx.listener(move |screen, _, _, cx| {
                        screen.settings_problem = open_settings(pane, cx).err();
                        cx.notify();
                    })),
            )
            .child(caption(
                "scan-settings-note",
                format!(
                    "Opens Privacy & Security > {} in System Settings, so that the next scan can read the areas that need it. Svalnir changes no permission.",
                    pane.title()
                ),
                tokens,
            ));
        if let Some(problem) = &self.settings_problem {
            control = control.child(caption(
                "scan-settings-problem",
                format!("Problem: {problem}. Open System Settings yourself."),
                tokens,
            ));
        }
        control.into_any_element()
    }

    /// Selects `path` for a Trash plan, or removes it from the selection.
    fn toggle_selected(&mut self, path: PathBuf) {
        if !self.selected.1.remove(&path) {
            self.selected.1.insert(path);
        }
    }

    /// The Trash plan control of "Largest items" (`STOR-13`): the count of
    /// the selection, "Review Trash plan…", the reason when the control is
    /// off, and the state line of the last plan.
    fn trash_controls(
        &self,
        summary: &ScanSummary,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let count: usize = self.selected.1.len();
        let off: Option<String> = if self.model.read(cx).archive.historical {
            Some("Rescan this folder before you prepare a Trash plan.".to_owned())
        } else if count == 0 {
            Some("Select one or more items with a click or with Space.".to_owned())
        } else if summary.scan_id.is_none() {
            Some(format!(
                "The scan is not saved, so a plan cannot name its entries: {}.",
                summary
                    .save_problem
                    .as_deref()
                    .unwrap_or("no reason is known")
            ))
        } else {
            None
        };
        let state: Option<ActionState> = self
            .model
            .read(cx)
            .actions
            .state(&Slot::Cleanup(TRASH_PLAN.to_owned()))
            .cloned();
        let model: Entity<AppModel> = self.model.clone();
        let selection: Option<TrashSelection> =
            summary.scan_id.clone().map(|scan_id| TrashSelection {
                source: TrashSource::Scan(scan_id),
                entries: self.selected.1.iter().cloned().collect(),
            });
        v_flex()
            .gap(tokens::SPACE_2)
            .child(caption(
                "trash-selection",
                match count {
                    0 => "No item is selected for a Trash plan.".to_owned(),
                    1 => "1 item is selected for a Trash plan.".to_owned(),
                    n => format!("{n} items are selected for a Trash plan."),
                },
                tokens,
            ))
            .child(
                h_flex().child(
                    ActionButton::new("trash-review", "Review Trash plan…")
                        .variant(ButtonVariant::Secondary)
                        .disabled(off.is_some())
                        .on_click(move |_, window, cx| {
                            if let Some(selection) = selection.clone() {
                                crate::screens::cleanup::open_trash(&model, selection, window, cx);
                            }
                        }),
                ),
            )
            .children(off.map(|reason| caption("trash-off", format!("Plan is off: {reason}"), tokens)))
            .child(caption(
                "trash-note",
                "A Trash plan moves the selected items to the Trash after a confirmation, through the agent. A move to the Trash reclaims no capacity until the Trash is emptied. The window makes no permanent plan of these items.",
                tokens,
            ))
            .children(state.map(|state| action_status("trash-plan-state", &state, tokens)))
            .into_any_element()
    }

    /// The card "Largest items": the largest files and the largest
    /// directories of the finished scan, each a list with one focus stop.
    fn largest_card(
        &self,
        scan: &ScanState,
        mono: &SharedString,
        window: &Window,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let header: ShellHeader = ShellHeader::new(IconName::Folder, "Largest items");
        let ScanState::Done(summary) = scan else {
            return card(
                header,
                caption(
                    "largest-idle",
                    "Scan a folder to list its largest files and folders.",
                    tokens,
                ),
            );
        };
        let offset: Option<i32> = self
            .model
            .read(cx)
            .history
            .back()
            .and_then(|sample| sample.utc_offset);
        let lists: [(&'static str, &'static str, Vec<LargeItem>); 2] = [
            (
                "largest-files",
                "Files",
                largest_rows(&summary.largest_files, self.metric),
            ),
            (
                "largest-directories",
                "Folders",
                largest_rows(&summary.largest_directories, self.metric),
            ),
        ];
        let mut body = v_flex().gap(tokens::SPACE_4).child(caption(
            "largest-caption",
            format!(
                "{} of the scan of {}, largest first. The scan keeps a bounded list, so an item that it did not keep is not here.",
                self.metric.caption(),
                summary.root.display()
            ),
            tokens,
        ));
        for (which, (id, title, rows)) in lists.into_iter().enumerate() {
            body = body.child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_OVERLINE)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(to_hsla(tokens.muted_foreground))
                            .child(title.to_uppercase()),
                    )
                    .child(self.largest_list(which, id, &rows, offset, mono, window, cx, tokens)),
            );
        }
        body = body.child(self.trash_controls(summary, cx, tokens));
        card(header, body)
    }

    /// One list of "Largest items". The list is one focus stop: the arrow
    /// keys, Home, and End move the mark, and a click marks a row.
    #[expect(clippy::too_many_arguments, reason = "the render state of one list")]
    fn largest_list(
        &self,
        which: usize,
        id: &'static str,
        rows: &[LargeItem],
        offset: Option<i32>,
        mono: &SharedString,
        window: &Window,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        if rows.is_empty() {
            return caption(
                if which == 0 {
                    "largest-files-empty"
                } else {
                    "largest-directories-empty"
                },
                "The scan listed no item of this kind.",
                tokens,
            );
        }
        let focus: FocusHandle = self.list_focus[which].clone();
        let focused: bool = focus.is_focused(window);
        let mark: usize = self.list_mark[which].min(rows.len() - 1);
        let count: usize = rows.len();
        let this: Entity<Self> = cx.entity();
        let key_rows: Vec<PathBuf> = rows.iter().map(|row| row.path.clone()).collect();
        // The row actions act on the marked row.
        let mark_this: Entity<Self> = this.clone();
        let mark_rows: Vec<PathBuf> = key_rows.clone();
        let marked_path: PathSource = Rc::new(move |cx| {
            mark_rows
                .get(key_mark(&mark_this, which, count, cx))
                .cloned()
        });
        let list = v_flex()
            .id(id)
            .role(Role::List)
            .test_support()
            .aria_label(if focused {
                format!(
                    "{count} items. Marked: {}. The arrow keys, Home, and End move between them, Space selects the marked item for a Trash plan, Option-Command-R shows it in Finder, Option-Command-C copies its path, and Command-Y shows a marked file in Quick Look.",
                    rows[mark].name
                )
            } else {
                format!(
                    "{count} items. The arrow keys, Home, and End move between them, Space selects the marked item for a Trash plan, Option-Command-R shows it in Finder, Option-Command-C copies its path, and Command-Y shows a marked file in Quick Look."
                )
            })
            .track_focus(&focus)
            .relative()
            .child(crate::ui::focus::probe(&focus))
            .rounded(tokens::INSET_RADIUS)
            .bg(to_hsla(tokens.inset_tint))
            .py(tokens::SPACE_1)
            // A scroll list clips its children, so its ring is its own edge;
            // the edge is always there, so the layout does not move.
            .border_2()
            .border_color(Hsla::transparent_black())
            .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
            .on_key_down(move |event, window, cx| {
                let key: &str = event.keystroke.key.as_str();
                let toggle: Option<PathBuf> = (key == "space")
                    .then(|| key_rows.get(key_mark(&this, which, count, cx)).cloned())
                    .flatten();
                this.update(cx, |screen, cx| {
                    if let Some(path) = toggle {
                        screen.toggle_selected(path);
                        cx.stop_propagation();
                        cx.notify();
                    } else if let Some(next) =
                        list_mark_after(key, screen.list_mark[which], count)
                    {
                        screen.list_mark[which] = next;
                        cx.stop_propagation();
                        cx.notify();
                    }
                });
                window.refresh();
            });
        let mut list = path_keys(list, Rc::clone(&marked_path));
        if which == 0 {
            list = preview_keys(list, marked_path);
        }
        for (index, item) in rows.iter().enumerate() {
            list = list.child(self.largest_row(
                (which, id, index),
                item,
                (focused && index == mark, &focus),
                offset,
                mono,
                cx,
                tokens,
            ));
        }
        list.into_any_element()
    }

    /// One row of a list of "Largest items": the selection mark, the name
    /// and the parent path, and the size and the modification time.
    #[expect(clippy::too_many_arguments, reason = "the render state of one row")]
    fn largest_row(
        &self,
        (which, id, index): (usize, &'static str, usize),
        item: &LargeItem,
        (marked, focus): (bool, &FocusHandle),
        offset: Option<i32>,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let chosen: bool = self.selected.1.contains(&item.path);
        let (size, unit) = format_bytes(item.size(self.metric));
        let modified: String = item.modified.map_or_else(
            || UNAVAILABLE_TEXT.to_owned(),
            |time| date_text(time, offset),
        );
        let click_this: Entity<Self> = cx.entity();
        let click_focus: FocusHandle = focus.clone();
        let click_path: PathBuf = item.path.clone();
        let mut row = h_flex()
            .id(SharedString::from(format!("{id}-row-{index}")))
            .role(Role::ListItem)
            .test_support()
            .aria_label(if chosen {
                format!(
                    "Selected for a Trash plan: {}",
                    large_item_label(item, self.metric, offset)
                )
            } else {
                large_item_label(item, self.metric, offset)
            })
            .gap(tokens::SPACE_3)
            .px(tokens::SPACE_3)
            .py(tokens::SPACE_1)
            .border_l_2()
            .border_color(if marked {
                to_hsla(tokens.brand)
            } else {
                gpui_kit::transparent_black()
            })
            .on_click(move |_, window, cx| {
                let path: PathBuf = click_path.clone();
                click_this.update(cx, |screen, cx| {
                    screen.list_mark[which] = index;
                    screen.toggle_selected(path);
                    cx.notify();
                });
                click_focus.focus(window, cx);
            });
        if marked {
            row = row.bg(to_hsla(tokens.surface_raised));
        }
        large_row(
            listed_menu(
                row.child(selection_mark(chosen, tokens)),
                item.path.clone(),
                which == 0,
            ),
            item,
            &size,
            unit,
            modified,
            mono,
            tokens,
        )
    }
}

impl Render for StorageScreen {
    #[expect(clippy::too_many_lines, reason = "one build of the screen")]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dark: bool = cx.theme().is_dark();
        let tokens: &Tokens = Tokens::for_dark(dark);
        let mono: SharedString = cx.theme().mono_font_family.clone();
        // The charts take the content width of a card: a width without the
        // card padding made a chart 44 px wider than its panel.
        let width: f32 = super::common::card_content_width(window, &self.nav);
        let (host, scan, notice, index_notice): (
            Loadable<HostSnapshot>,
            ScanState,
            Option<String>,
            Option<String>,
        ) = {
            let model: &AppModel = self.model.read(cx);
            (
                model.host.clone(),
                model.scan.clone(),
                model.scan_notice.clone(),
                model.index_notice.clone(),
            )
        };
        // A folder that the index has no record of says so while its scan
        // runs (`SCAN-07`).
        let index_notice: Option<AnyElement> = index_notice
            .filter(|_| matches!(scan, ScanState::Running { .. }))
            .map(|text| caption("scan-index-notice", text, tokens));
        let provisional: Option<AnyElement> = match &scan {
            ScanState::Running { progress, .. } => progress
                .provisional
                .as_ref()
                .map(|note| provisional_note(note, tokens)),
            _ => None,
        };
        let index_caption: Option<AnyElement> = match &scan {
            ScanState::Done(summary) if summary.from_index() => Some(caption(
                "scan-from-index",
                from_index_text(summary, SystemTime::now()),
                tokens,
            )),
            _ => None,
        };
        let table: Option<AnyElement> = match &scan {
            ScanState::Done(summary) if self.grouping == Grouping::Folders => {
                let close: Option<AnyElement> =
                    (self.other_open && self.layout == StorageLayout::Tiles).then(|| {
                        ActionButton::new("storage-close-other", "Close Other")
                            .accessible_label("Close Other: show its members as one segment again")
                            .variant(ButtonVariant::Quiet)
                            .size(ButtonSize::Sm)
                            .on_click(cx.listener(|screen, _, _, cx| screen.close_other(cx)))
                            .into_any_element()
                    });
                let summary: Arc<ScanSummary> = Arc::clone(summary);
                Some(
                    v_flex()
                        .gap(tokens::SPACE_3)
                        .children(close)
                        .child(self.folder_table(&summary, &mono, window, cx, tokens))
                        .into_any_element(),
                )
            }
            _ => None,
        };
        // The state line of the last write of the choice of the guarded
        // folders shows in each scan state.
        let folder_state: Option<ActionState> = self
            .model
            .read(cx)
            .actions
            .state(&Slot::GuardedFolders)
            .cloned();
        let root: Option<PathBuf> = self.root(cx);
        let shown_root: String = match &scan {
            ScanState::Running { root, .. } | ScanState::Failed { root, .. } => {
                root.display().to_string()
            }
            ScanState::Done(summary) => summary.root.display().to_string(),
            ScanState::Idle => root
                .as_ref()
                .map_or_else(|| "no folder".to_owned(), |p| p.display().to_string()),
        };
        let crumb: Option<AnyElement> = match &scan {
            ScanState::Running { .. } | ScanState::Failed { .. } => self.breadcrumb(cx),
            ScanState::Idle | ScanState::Done(_) => None,
        };
        if self.recent.is_none() {
            self.recent = Some(recent_scan_roots(cx));
        }
        self.last_render = Instant::now();
        if !matches!(scan, ScanState::Done(_)) {
            self.twinkle = None;
        }
        if !matches!(scan, ScanState::Running { .. }) {
            self.front_from = 0;
            self.front_target = 0;
        }
        let body: AnyElement = match &scan {
            ScanState::Idle => match &root {
                Some(root) => self.idle_body(root, cx, "scan-idle"),
                None => caption("scan-no-root", "No folder is available to scan.", tokens),
            },
            ScanState::Running {
                progress, started, ..
            } => self.running_body(progress, *started, &mono, width, dark, window, cx, tokens),
            ScanState::Done(summary) => {
                let metric_caption: AnyElement =
                    caption("scan-metric", self.metric.caption(), tokens);
                self.done_body(summary, width, dark, window, cx, tokens, metric_caption)
            }
            ScanState::Failed { reason, .. } => v_flex()
                .gap(tokens::SPACE_3)
                .child(
                    div()
                        .id("scan-failed")
                        .test_support()
                        .aria_label(reason.clone())
                        .child(reason.clone()),
                )
                .child(
                    h_flex()
                        .gap(tokens::SPACE_2)
                        .items_start()
                        .child(
                            ActionButton::new("scan-retry", "Try again")
                                .on_click(cx.listener(|screen, _, _, cx| screen.start(cx))),
                        )
                        .child(self.folder_controls(cx, tokens)),
                )
                .into_any_element(),
        };
        let header: ShellHeader = ShellHeader::new(IconName::Folder, "Folder sizes")
            .subtitle(shown_root)
            .aside(
                h_flex()
                    .gap(tokens::SPACE_3)
                    .child(self.layout_control(cx))
                    .child(self.metric_control(cx)),
            );
        let metric_caption: Option<AnyElement> = (!matches!(scan, ScanState::Done(_)))
            .then(|| caption("scan-metric", self.metric.caption(), tokens));
        let reduce: bool = cx.reduce_motion();
        if self.cleanup_filter.is_none() {
            self.cleanup_filter = Some(crate::screens::cleanup::filter_input(
                &self.model,
                window,
                cx,
            ));
        }
        let cleanup: AnyElement = crate::screens::cleanup::cleanup_card(
            &self.model,
            self.model.read(cx),
            self.cleanup_filter.as_ref().map(|(input, _)| input),
            &mono,
            SystemTime::now(),
            dark,
            tokens,
        );
        if self.list_watch.is_empty() {
            for handle in self.list_focus.clone() {
                self.list_watch
                    .push(cx.on_focus(&handle, window, |_, _, cx| cx.notify()));
                self.list_watch
                    .push(cx.on_blur(&handle, window, |_, _, cx| cx.notify()));
            }
        }
        // A new scan clears the selection of the Trash plan.
        if let ScanState::Done(summary) = &scan
            && self.selected.0 != summary.scan_id
        {
            self.selected = (summary.scan_id.clone(), BTreeSet::new());
        }
        let largest: AnyElement = self.largest_card(&scan, &mono, window, cx, tokens);
        let by_kind: AnyElement = self.kinds_card(&scan, &mono, window, cx, tokens);
        let trash: Loadable<TrashSnapshot> = self.model.read(cx).trash.clone();
        let title: &'static str = "Storage";
        div()
            .flex()
            .flex_col()
            .gap(tokens::GRID_GAP)
            .child(
                div()
                    .id("screen-title")
                    .role(Role::Heading)
                    .test_support()
                    .aria_label(title)
                    .text_size(tokens::TEXT_SCREEN_TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
            .child(self.anchored(
                Section::StorageStartupVolume,
                card_entry(
                    volume_card(
                        &host,
                        &trash,
                        &self.roll_used,
                        tokens,
                        width,
                        dark,
                        storage_trash::button(&self.model, cx),
                    ),
                    0,
                    self.activation,
                    reduce,
                ),
            ))
            .child(
                self.anchored(
                    Section::FolderSizes,
                    card_entry(
                        card(
                            header,
                            v_flex()
                                .gap(tokens::SPACE_3)
                                .children(self.saved_scans(cx, tokens))
                                .children(notice.map(|text| caption("scan-notice", text, tokens)))
                                .children(folder_state.map(|state| {
                                    action_status("folder-choice-state", &state, tokens)
                                }))
                                .children(metric_caption)
                                .children(index_notice)
                                .children(provisional)
                                .children(index_caption)
                                .children(crumb)
                                .child(body)
                                .children(table),
                        ),
                        1,
                        self.activation,
                        reduce,
                    ),
                ),
            )
            .child(self.anchored(
                Section::LargestItems,
                card_entry(largest, 2, self.activation, reduce),
            ))
            .child(self.anchored(
                Section::FilesByKind,
                card_entry(by_kind, 3, self.activation, reduce),
            ))
            .child(self.anchored(
                Section::Cleanup,
                card_entry(cleanup, 4, self.activation, reduce),
            ))
            .child(card_entry(
                self.duplicates.clone().into_any_element(),
                4,
                self.activation,
                reduce,
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, logical: u64, allocated: u64) -> LargeItem {
        LargeItem {
            path: PathBuf::from(format!("/r/{name}")),
            name: name.to_owned(),
            parent: "/r".to_owned(),
            logical,
            allocated,
            modified: None,
            kind: None,
            label: None,
        }
    }

    #[test]
    fn the_largest_rows_follow_the_metric_and_are_bounded() {
        let items: Vec<LargeItem> = (0..20_u64)
            .map(|index| item(&format!("i{index}"), 100 - index, index))
            .collect();
        let by_allocated: Vec<LargeItem> = largest_rows(&items, SizeMetric::Allocated);
        assert_eq!(by_allocated.len(), LARGEST_ROWS);
        assert_eq!(by_allocated[0].name, "i19");
        let by_logical: Vec<LargeItem> = largest_rows(&items, SizeMetric::Logical);
        assert_eq!(by_logical[0].name, "i0");
    }

    #[test]
    fn a_chosen_root_goes_first_once_and_the_list_is_bounded() {
        let roots: Vec<PathBuf> = (0..RECENT_ROOTS)
            .map(|index| PathBuf::from(format!("/r{index}")))
            .collect();
        let again: Vec<PathBuf> = remember_root(&roots, Path::new("/r3"));
        assert_eq!(again[0], PathBuf::from("/r3"));
        assert_eq!(again.len(), RECENT_ROOTS);
        assert_eq!(
            again
                .iter()
                .filter(|r| r.as_path() == Path::new("/r3"))
                .count(),
            1
        );
        let new: Vec<PathBuf> = remember_root(&roots, Path::new("/new"));
        assert_eq!(new.len(), RECENT_ROOTS);
        assert_eq!(new[0], PathBuf::from("/new"));
        assert!(!new.contains(&PathBuf::from("/r4")));
    }

    #[test]
    fn a_root_in_a_left_out_guarded_folder_is_found_with_any_case() {
        let home: &Path = Path::new("/Users/ada");
        let out: [GuardedFolder; 1] = [GuardedFolder::Documents];
        for root in ["/Users/ada/Documents", "/users/ADA/documents/a/b"] {
            assert_eq!(
                left_out_folder(Path::new(root), home, &out),
                Some(GuardedFolder::Documents),
                "{root}"
            );
        }
        for root in [
            "/Users/ada",
            "/Users/ada/Desktop",
            "/Users/bob/Documents",
            "/Volumes/x",
        ] {
            assert_eq!(left_out_folder(Path::new(root), home, &out), None, "{root}");
        }
        assert_eq!(
            left_out_folder(Path::new("/Users/ada/Documents"), home, &[]),
            None
        );
    }

    #[test]
    fn the_keys_move_the_mark_inside_the_list() {
        assert_eq!(list_mark_after("down", 0, 3), Some(1));
        assert_eq!(list_mark_after("down", 2, 3), Some(2));
        assert_eq!(list_mark_after("up", 0, 3), Some(0));
        assert_eq!(list_mark_after("end", 0, 3), Some(2));
        assert_eq!(list_mark_after("home", 2, 3), Some(0));
        assert_eq!(list_mark_after("a", 1, 3), None);
    }

    #[test]
    fn a_row_label_has_the_parent_the_size_and_the_time() {
        let mut file: LargeItem = item("a.mov", 2_000_000_000, 2_100_000_000);
        file.kind = Some("video");
        file.modified = Some(SystemTime::UNIX_EPOCH);
        assert_eq!(
            large_item_label(&file, SizeMetric::Allocated, None),
            "a.mov, in /r, 2.1 GB, video, modified 1970-01-01"
        );
        file.modified = None;
        assert!(
            large_item_label(&file, SizeMetric::Logical, None)
                .ends_with("2.0 GB, video, modification time \u{2014}")
        );
    }

    #[test]
    fn a_row_label_names_the_label_of_a_special_item() {
        let mut bundle: LargeItem = item("Linux.utm", 2_000_000_000, 2_100_000_000);
        bundle.kind = Some("virtual_machine");
        bundle.label = Some("Virtual machine");
        assert_eq!(
            large_item_label(&bundle, SizeMetric::Allocated, None),
            "Linux.utm, in /r, 2.1 GB, virtual_machine, Virtual machine, modification time \u{2014}"
        );
    }

    /// "Not scanned" subtracts an allocated total from allocated used space.
    /// A logical total is a different quantity, so the logical metric shows
    /// no segment, also when the logical total is larger than the used
    /// space (sparse files, clones).
    #[test]
    fn not_scanned_needs_the_allocated_metric() {
        let total: u64 = 1_000;
        let available: u64 = 400;
        assert_eq!(
            unscanned_bytes(total, available, 250, SizeMetric::Allocated),
            350
        );
        assert_eq!(
            unscanned_bytes(total, available, 250, SizeMetric::Logical),
            0
        );
        assert_eq!(
            unscanned_bytes(total, available, 900, SizeMetric::Allocated),
            0
        );
        assert_eq!(unscanned_bytes(total, 1_200, 0, SizeMetric::Allocated), 0);
    }
}
