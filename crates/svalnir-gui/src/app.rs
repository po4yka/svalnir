//! Application bootstrap: gpui-kit, fonts, theme, key bindings, main window.

use crate::{
    actions::{
        Action,
        cleanup::{CleanupRequest, PlanKind},
        fixture::ActionScript,
    },
    data::{
        DataSource,
        fixture::{FixtureScenario, FixtureSource},
        live::LiveSource,
        store::AppModel,
    },
    screens::storage::Grouping,
    shell::{
        nav::{self, Screen, Section},
        window::MainWindow,
    },
    theme::{apply, fonts},
    viz::{
        hover::{FocusTarget, request_launch_focus},
        storage_layouts::StorageLayout,
    },
};
use gpui_kit::{
    ActivationPolicy, AnyWindowHandle, App, AppContext as _, Bounds, Entity, Keystroke, Pixels,
    WindowAppearance, WindowBounds, WindowOptions,
    base::{ReduceMotionPreference, set_reduce_motion_preference},
    component::TitleBar,
    px, size,
};
use std::{path::PathBuf, process::ExitCode, rc::Rc, sync::Arc};

/// The usage text of `--help`.
pub const USAGE: &str = "Usage: svalnir-gui [OPTIONS]

Options:
  --fixture NAME       Show fixed data instead of measurements
                       (healthy, pressure, unavailable, stale, agent-absent, drift)
  --appearance MODE    Force the theme: light or dark
  --reduce-motion      Force Reduce Motion on
  --screen NAME        Open on a screen (overview, storage, memory,
                       applications, automation, history, diagnostics)
  --sidebar WIDTH      Set the choice for the sidebar width: narrow or wide.
                       Without it, the sidebar is narrow below 900 points
  --size WxH           Set the window size in points, for example 1120x720
  --layout NAME        Open the folder chart of Storage in a layout
                       (tiles, band, columns, ring)
  --grouping NAME      Group the folder chart of Storage by folders or
                       categories
  --scan PATH          Start a size scan of the directory PATH at launch.
                       The scan reads sizes only
  --rescan             With --scan only: when the first scan ends, scan the
                       same directory once more
  --readings N         With --fixture only: take N readings (1 to 180) at
                       launch, so the session chart has N readings
  --focus CHART        Give a chart keyboard focus at launch and pick its
                       first mark, so its card shows without a pointer
                       (dial, session, volume, folders)
  --actions NAME       With --fixture only: the answer of each action
                       (accept, refuse, unavailable, pending). The fixture
                       writes nothing
  --detail OPERATION   With --fixture only: open the detail of the
                       operation OPERATION on History
  --cancel OPERATION   With --fixture only: send the cancel of the
                       operation OPERATION at launch, so that its row on
                       History shows the state line of the cancel
  --open-stop         With --fixture only: open the stop confirmation of
                       the first group that the catalog does not protect
  --send-stop          With --fixture only: send the quit of the first group
                       that the catalog does not protect at launch, so that
                       its row on Applications shows the state of the stop
  --no-folder-choice   With --fixture only: the configuration has no choice of
                       the guarded folders, so Storage asks for it first
  --no-full-disk-access
                       With --fixture only: each scan has regions that need
                       Full Disk Access
  --saved-scan         With --fixture only: the default root has a saved scan
                       of 50 hours ago, which Storage shows as its result
  --storage-view NAME  With --fixture and --scan only: after the scan, show
                       a view of Storage: index-folder (Library from the
                       index), open-other (the tiles with Other open),
                       changed (two children measured again after an
                       operation), provisional (a slow scan in its
                       second phase), or duplicates (the duplicate
                       detection of the scan root, with marks)
  --open-trash         With --fixture only: open the Trash plan of two scan
                       entries
  --open-prune         With --fixture only: open the confirmation of the
                       deletion of the history older than 30 days
  --section NAME       Scroll to a section of its screen at launch
                       (cleanup, largest-items, by-kind)
  --open-plan RULE     With --fixture only: open the plan confirmation of the
                       cleanup rule RULE on Storage; `git.linked-worktree`
                       opens the worktree with no work seen, and
                       `git.linked-worktree:with-work` the one with work
  --send-plan RULE     With --fixture only: send the plan of the cleanup rule
                       RULE at launch, so that its row on Storage shows the
                       state of the plan (not `git.linked-worktree`, whose
                       plan needs one worktree)
  --open-queue RULES   With --fixture only: open the approval queue of the
                       comma-separated cleanup rules RULES
  --removal RULE:V/T   With --fixture only: show V of T targets of RULE as
                       removed in the reclaim chart (the Removal pattern)
  --first-run STATE    With --fixture only: the first-run state (complete,
                       no-state-directory, no-agent). Without it, each
                       fixture is complete
  --no-status-item     Add no item to the menu bar. The client then quits
                       when its last window closes
  --about              Open the About dialog at launch
  --open-dialog NAME   With --fixture only: open a dialog at launch, for a
                       screenshot: leftovers, end-session, end-busy,
                       detail, detail-group, or command-line
  --scroll-end         Scroll the screen to its end at launch, for a
                       screenshot of its last cards
  --scroll-y POINTS    Scroll the screen down by POINTS at launch, for a
                       screenshot of a card in the middle
  --tab COUNT          Press Tab COUNT times (1 to 200) after the window
                       settles, for a screenshot of the keyboard focus
  --help               Print this text
";

/// A theme mode that the launch arguments force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcedAppearance {
    /// The light theme.
    Light,
    /// The dark theme.
    Dark,
}

impl ForcedAppearance {
    /// The window appearance of the mode.
    #[must_use]
    pub const fn window_appearance(self) -> WindowAppearance {
        match self {
            Self::Light => WindowAppearance::Light,
            Self::Dark => WindowAppearance::Dark,
        }
    }
}

/// The options of one launch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent flag for each launch option"
)]
pub struct LaunchOptions {
    /// The fixture scenario; `None` selects the live source.
    pub fixture: Option<FixtureScenario>,
    /// The forced theme; `None` follows the system.
    pub appearance: Option<ForcedAppearance>,
    /// Whether Reduce Motion is forced on.
    pub reduce_motion: bool,
    /// The screen that the window opens on; `None` is the Overview.
    pub screen: Option<Screen>,
    /// The directory of a scan that starts at launch.
    pub scan: Option<PathBuf>,
    /// Whether a second scan of the same directory starts when the first ends.
    pub rescan: bool,
    /// The layout of the folder chart; `None` is the default layout.
    pub layout: Option<StorageLayout>,
    /// The grouping of the folder chart; `None` is the default grouping.
    pub grouping: Option<Grouping>,
    /// The window size in points; `None` is the default size.
    pub size: Option<(u16, u16)>,
    /// The number of readings that a fixture takes at launch, 1 to 180.
    pub readings: Option<usize>,
    /// The choice for the sidebar width: `Some(true)` is narrow.
    pub sidebar_narrow: Option<bool>,
    /// The chart that has keyboard focus at launch.
    pub focus: Option<FocusTarget>,
    /// The answer of each action of a fixture; `None` is the answer of
    /// the scenario.
    pub actions: Option<ActionScript>,
    /// The operation whose History detail opens at launch.
    pub detail: Option<String>,
    /// The operation whose cancel the fixture answers at launch.
    pub cancel: Option<String>,
    /// Whether the stop confirmation of the first group that the catalog
    /// does not protect opens at launch.
    pub open_stop: bool,
    /// Whether the quit of the first group that the catalog does not
    /// protect is sent at launch. Fixture only.
    pub send_stop: bool,
    /// Whether the About dialog opens at launch.
    pub about: bool,
    /// The dialog of a session stop or of the process detail that opens at
    /// launch, for a screenshot. Fixture only.
    pub open_dialog: Option<LaunchDialog>,
    /// Whether the screen scrolls to its end at launch.
    pub scroll_end: bool,
    /// The points that the screen scrolls down at launch.
    pub scroll_y: Option<u16>,
    /// The Tab presses at launch after the window settles (0 is none).
    pub tab: u8,
    /// The section that the window scrolls to at launch.
    pub section: Option<Section>,
    /// The cleanup rule whose plan confirmation opens at launch. Fixture
    /// only.
    pub open_plan: Option<String>,
    /// The cleanup rule whose plan is sent at launch. Fixture only.
    pub send_plan: Option<String>,
    /// A removal of the tile of a rule in the reclaim chart at launch: the
    /// rule, the targets with a verified removal, and the targets. Fixture
    /// only, for the screenshots of the Removal pattern.
    pub removal: Option<(String, usize, usize)>,
    /// The first-run state of a fixture; `None` is complete.
    pub first_run: Option<crate::data::first_run::FixtureFirstRun>,
    /// Whether the menu bar item is off.
    pub no_status_item: bool,
    /// Whether `--help` was given.
    pub help: bool,
    /// With a fixture: the configuration has no choice of the guarded
    /// folders, so Storage shows the step of the choice.
    pub no_folder_choice: bool,
    /// With a fixture: each scan has regions that need Full Disk Access.
    pub no_full_disk_access: bool,
    /// With a fixture: the default root has a saved scan of 50 hours ago.
    pub saved_scan: bool,
    /// With a fixture and a scan: a view of Storage after the scan.
    pub storage_view: Option<StorageView>,
    /// With a fixture: open the Trash plan of two entries at launch.
    pub open_trash: bool,
    /// With a fixture: open the approval queue of these cleanup rules at
    /// launch.
    pub open_queue: Option<Vec<String>>,
    /// With a fixture: open the confirmation of the deletion of the history
    /// older than 30 days at launch.
    pub open_prune: bool,
}

/// Parses the launch arguments, without the program name.
///
/// # Errors
///
/// Returns a message for an unknown option, a missing or invalid value.
#[expect(clippy::too_many_lines, reason = "one match arm for each option")]
pub fn parse_args(mut args: impl Iterator<Item = String>) -> Result<LaunchOptions, String> {
    let mut options = LaunchOptions::default();
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--fixture" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--fixture` needs a name".to_owned())?;
                options.fixture = Some(FixtureScenario::from_name(&name).ok_or_else(|| {
                    let names: Vec<&str> = FixtureScenario::ALL.iter().map(|s| s.name()).collect();
                    format!(
                        "unknown fixture `{name}`; valid names: {}",
                        names.join(", ")
                    )
                })?);
            }
            "--appearance" => {
                let mode: String = args
                    .next()
                    .ok_or_else(|| "`--appearance` needs `light` or `dark`".to_owned())?;
                options.appearance = Some(match mode.as_str() {
                    "light" => ForcedAppearance::Light,
                    "dark" => ForcedAppearance::Dark,
                    other => {
                        return Err(format!(
                            "unknown appearance `{other}`; use `light` or `dark`"
                        ));
                    }
                });
            }
            "--reduce-motion" => options.reduce_motion = true,
            "--screen" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--screen` needs a name".to_owned())?;
                options.screen = Some(
                    Screen::ALL
                        .into_iter()
                        .find(|screen| screen.title().eq_ignore_ascii_case(&name))
                        .ok_or_else(|| format!("unknown screen `{name}`"))?,
                );
            }
            "--sidebar" => {
                let mode: String = args
                    .next()
                    .ok_or_else(|| "`--sidebar` needs `narrow` or `wide`".to_owned())?;
                options.sidebar_narrow = Some(match mode.as_str() {
                    "narrow" => true,
                    "wide" => false,
                    other => {
                        return Err(format!("unknown sidebar `{other}`; use `narrow` or `wide`"));
                    }
                });
            }
            "--size" => {
                let text: String = args
                    .next()
                    .ok_or_else(|| "`--size` needs a value such as 1120x720".to_owned())?;
                let parsed: Option<(u16, u16)> = text
                    .split_once('x')
                    .and_then(|(w, h)| Some((w.parse::<u16>().ok()?, h.parse::<u16>().ok()?)));
                options.size = Some(
                    parsed
                        .filter(|(w, h)| f32::from(*w) >= MIN_SIZE.0 && f32::from(*h) >= MIN_SIZE.1)
                        .ok_or_else(|| {
                            format!("`--size` needs WxH of 720x480 or more, not `{text}`")
                        })?,
                );
            }
            "--layout" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--layout` needs a name".to_owned())?;
                options.layout = Some(
                    StorageLayout::ALL
                        .into_iter()
                        .find(|layout| layout.name().eq_ignore_ascii_case(&name))
                        .ok_or_else(|| format!("unknown layout `{name}`"))?,
                );
            }
            "--grouping" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--grouping` needs `folders` or `categories`".to_owned())?;
                options.grouping = Some(match name.as_str() {
                    "folders" => Grouping::Folders,
                    "categories" => Grouping::Categories,
                    other => {
                        return Err(format!(
                            "unknown grouping `{other}`; use folders or categories"
                        ));
                    }
                });
            }
            "--scan" => {
                let path: PathBuf = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| "`--scan` needs a directory".to_owned())?;
                if !path.is_absolute() {
                    return Err("`--scan` needs an absolute path".to_owned());
                }
                options.scan = Some(path);
            }
            "--rescan" => options.rescan = true,
            "--readings" => {
                let text: String = args
                    .next()
                    .ok_or_else(|| "`--readings` needs a number from 1 to 180".to_owned())?;
                options.readings = Some(
                    text.parse::<usize>()
                        .ok()
                        .filter(|count| (1..=MAX_READINGS).contains(count))
                        .ok_or_else(|| {
                            format!("`--readings` needs a number from 1 to 180, not `{text}`")
                        })?,
                );
            }
            "--focus" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--focus` needs a chart name".to_owned())?;
                options.focus = Some(FocusTarget::from_name(&name).ok_or_else(|| {
                    format!("unknown chart `{name}`; use dial, session, volume, or folders")
                })?);
            }
            "--actions" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--actions` needs a name".to_owned())?;
                options.actions = Some(ActionScript::from_name(&name).ok_or_else(|| {
                    format!("unknown actions `{name}`; use accept, refuse, unavailable, or pending")
                })?);
            }
            "--detail" => {
                options.detail = Some(
                    args.next()
                        .ok_or_else(|| "`--detail` needs an operation".to_owned())?,
                );
            }
            "--cancel" => {
                options.cancel = Some(
                    args.next()
                        .ok_or_else(|| "`--cancel` needs an operation".to_owned())?,
                );
            }
            "--open-stop" => options.open_stop = true,
            "--about" => options.about = true,
            "--open-dialog" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--open-dialog` needs a name".to_owned())?;
                options.open_dialog = Some(LaunchDialog::from_name(&name).ok_or_else(|| {
                    format!(
                        "unknown dialog `{name}`; use leftovers, end-session, end-busy, detail, detail-group, or command-line"
                    )
                })?);
            }
            "--scroll-end" => options.scroll_end = true,
            "--scroll-y" => {
                let text: String = args
                    .next()
                    .ok_or_else(|| "`--scroll-y` needs a number of points".to_owned())?;
                options.scroll_y = Some(text.parse::<u16>().map_err(|_| {
                    format!("`--scroll-y` needs points from 0 to 65535, not `{text}`")
                })?);
            }
            "--tab" => {
                let count: String = args
                    .next()
                    .ok_or_else(|| "`--tab` needs a count".to_owned())?;
                options.tab = count
                    .parse::<u8>()
                    .ok()
                    .filter(|count| (1..=200).contains(count))
                    .ok_or_else(|| format!("`--tab` needs a count from 1 to 200, not `{count}`"))?;
            }
            "--section" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--section` needs a name".to_owned())?;
                options.section = Some(match name.as_str() {
                    "cleanup" => Section::Cleanup,
                    "largest-items" => Section::LargestItems,
                    "by-kind" => Section::FilesByKind,
                    other => {
                        return Err(format!(
                            "unknown section `{other}`; use cleanup, largest-items, or by-kind"
                        ));
                    }
                });
            }
            "--open-plan" => {
                options.open_plan = Some(
                    args.next()
                        .ok_or_else(|| "`--open-plan` needs a rule".to_owned())?,
                );
            }
            "--send-plan" => {
                options.send_plan = Some(
                    args.next()
                        .ok_or_else(|| "`--send-plan` needs a rule".to_owned())?,
                );
            }
            "--send-stop" => options.send_stop = true,
            "--open-queue" => {
                let rules: String = args
                    .next()
                    .ok_or_else(|| "`--open-queue` needs RULE,RULE".to_owned())?;
                options.open_queue = Some(rules.split(',').map(str::to_owned).collect());
            }
            "--removal" => {
                let text: String = args
                    .next()
                    .ok_or_else(|| "`--removal` needs RULE:VERIFIED/TARGETS".to_owned())?;
                options.removal = Some(removal_option(&text).ok_or_else(|| {
                    "`--removal` needs RULE:VERIFIED/TARGETS, for example go.build-cache:1/3"
                        .to_owned()
                })?);
            }
            "--first-run" => {
                use crate::data::first_run::FixtureFirstRun;
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--first-run` needs a state".to_owned())?;
                options.first_run = Some(match name.as_str() {
                    "complete" => FixtureFirstRun::Complete,
                    "no-state-directory" => FixtureFirstRun::NoStateDirectory,
                    "no-agent" => FixtureFirstRun::NoAgent,
                    other => {
                        return Err(format!(
                            "unknown first-run state `{other}`; use complete, no-state-directory, or no-agent"
                        ));
                    }
                });
            }
            "--no-status-item" => options.no_status_item = true,
            "--no-folder-choice" => options.no_folder_choice = true,
            "--no-full-disk-access" => options.no_full_disk_access = true,
            "--saved-scan" => options.saved_scan = true,
            "--storage-view" => {
                let name: String = args
                    .next()
                    .ok_or_else(|| "`--storage-view` needs a name".to_owned())?;
                options.storage_view = Some(StorageView::parse(&name).ok_or_else(|| {
                    format!(
                        "unknown --storage-view `{name}`; use index-folder, open-other, changed, provisional, or duplicates"
                    )
                })?);
            }
            "--open-trash" => options.open_trash = true,
            "--open-prune" => options.open_prune = true,
            "--help" | "-h" => options.help = true,
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    if options.readings.is_some() && options.fixture.is_none() {
        return Err("`--readings` is valid only with `--fixture`".to_owned());
    }
    if options.rescan && options.scan.is_none() {
        return Err("`--rescan` is valid only with `--scan`".to_owned());
    }
    if options.actions.is_some() && options.fixture.is_none() {
        return Err("`--actions` is valid only with `--fixture`".to_owned());
    }
    if options.detail.is_some() && options.fixture.is_none() {
        return Err("`--detail` is valid only with `--fixture`".to_owned());
    }
    // A cancel of the live source writes the journal, so the launch option
    // takes only a fixture, which writes nothing.
    if options.cancel.is_some() && options.fixture.is_none() {
        return Err("`--cancel` is valid only with `--fixture`".to_owned());
    }
    if options.open_stop && options.fixture.is_none() {
        return Err("`--open-stop` is valid only with `--fixture`".to_owned());
    }
    // A stop of the live source signals processes, so the launch option
    // takes only a fixture, which records nothing and signals nothing.
    if options.send_stop && options.fixture.is_none() {
        return Err("`--send-stop` is valid only with `--fixture`".to_owned());
    }
    // A plan of the live source reads the disk, and its apply removes data,
    // so the launch options take only a fixture, which reads and writes
    // nothing.
    if options.open_plan.is_some() && options.fixture.is_none() {
        return Err("`--open-plan` is valid only with `--fixture`".to_owned());
    }
    if options.send_plan.is_some() && options.fixture.is_none() {
        return Err("`--send-plan` is valid only with `--fixture`".to_owned());
    }
    if options.open_queue.is_some() && options.fixture.is_none() {
        return Err("`--open-queue` is valid only with `--fixture`".to_owned());
    }
    if options.removal.is_some() && options.fixture.is_none() {
        return Err("`--removal` is valid only with `--fixture`".to_owned());
    }
    if options.no_folder_choice && options.fixture.is_none() {
        return Err("`--no-folder-choice` needs `--fixture`".to_owned());
    }
    if options.open_trash && options.fixture.is_none() {
        return Err("`--open-trash` needs `--fixture`".to_owned());
    }
    if options.open_prune && options.fixture.is_none() {
        return Err("`--open-prune` needs `--fixture`".to_owned());
    }
    if options.no_full_disk_access && options.fixture.is_none() {
        return Err("`--no-full-disk-access` needs `--fixture`".to_owned());
    }
    if options.saved_scan && options.fixture.is_none() {
        return Err("`--saved-scan` needs `--fixture`".to_owned());
    }
    if options.storage_view.is_some() && (options.fixture.is_none() || options.scan.is_none()) {
        return Err("`--storage-view` needs `--fixture` and `--scan`".to_owned());
    }
    if options.first_run.is_some() && options.fixture.is_none() {
        return Err("`--first-run` is valid only with `--fixture`".to_owned());
    }
    Ok(options)
}

/// Opens the stop confirmation of the first group of the fixture
/// `scenario` that the catalog does not protect, for a screenshot of the
/// dialog. The fixture path records nothing.
/// A dialog that opens at launch for a screenshot (`--open-dialog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchDialog {
    /// "Stop all leftovers".
    Leftovers,
    /// The end of the idle session `harbor-api` of the fixture.
    EndSession,
    /// The end of the busy session `svalnir` of the fixture.
    EndBusy,
    /// The process detail of `node` of the fixture.
    Detail,
    /// The process detail of the Finder group of the fixture, which the
    /// catalog protects.
    DetailGroup,
    /// The process detail of `node` with its command line.
    CommandLine,
}

impl LaunchDialog {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "leftovers" => Self::Leftovers,
            "end-session" => Self::EndSession,
            "end-busy" => Self::EndBusy,
            "detail" => Self::Detail,
            "detail-group" => Self::DetailGroup,
            "command-line" => Self::CommandLine,
            _ => return None,
        })
    }
}

/// Opens `dialog` after the first reads of the window. Fixture only.
fn open_launch_dialog(
    handle: AnyWindowHandle,
    view: &Entity<MainWindow>,
    dialog: LaunchDialog,
    cx: &mut App,
) {
    use crate::actions::{SessionStop, detail::DetailSubject};
    let model: Entity<AppModel> = view.read(cx).model().clone();
    cx.spawn(async move |cx| {
        cx.background_executor()
            // design-lint: allow(the start delay of a screenshot run, not motion)
            .timer(std::time::Duration::from_millis(1200))
            .await;
        let opened = handle.update(cx, |_, window, cx| {
            let end = |session: &str, title: &str| SessionStop::End {
                session: session.to_owned(),
                title: title.to_owned(),
            };
            match dialog {
                LaunchDialog::Leftovers => crate::screens::controls::open_session_stop(
                    &model,
                    SessionStop::Leftovers { session: None },
                    "Stop all leftovers".to_owned(),
                    window,
                    cx,
                ),
                LaunchDialog::EndSession => crate::screens::controls::open_session_stop(
                    &model,
                    end("ses-claude_code-3120-1796100000000000", "harbor-api"),
                    "End the session harbor-api".to_owned(),
                    window,
                    cx,
                ),
                LaunchDialog::EndBusy => crate::screens::controls::open_session_stop(
                    &model,
                    end("ses-claude_code-3900-1796106000000000", "svalnir"),
                    "End the session svalnir".to_owned(),
                    window,
                    cx,
                ),
                LaunchDialog::Detail | LaunchDialog::CommandLine => {
                    crate::screens::detail::open_detail(
                        &model,
                        DetailSubject::Process {
                            pid: 412,
                            start_time: None,
                            name: "node".to_owned(),
                        },
                        window,
                        cx,
                    );
                }
                LaunchDialog::DetailGroup => crate::screens::detail::open_detail(
                    &model,
                    DetailSubject::Group {
                        instance: "fixture-com.apple.finder".to_owned(),
                        name: "com.apple.finder".to_owned(),
                    },
                    window,
                    cx,
                ),
            }
        });
        if opened.is_err() {
            tracing::debug!("the window closed before the dialog opened");
            return;
        }
        if dialog == LaunchDialog::CommandLine {
            cx.background_executor()
                // design-lint: allow(the start delay of a screenshot run, not motion)
                .timer(std::time::Duration::from_millis(600))
                .await;
            model.update(cx, AppModel::read_command_line);
        }
    })
    .detach();
}

fn open_fixture_stop(
    handle: AnyWindowHandle,
    view: &Entity<MainWindow>,
    scenario: FixtureScenario,
    cx: &mut App,
) {
    let group = FixtureSource::new(scenario)
        .processes()
        .ok()
        .and_then(|processes| {
            processes
                .applications
                .into_iter()
                .find(|row| row.protection == crate::data::records::Protection::NotProtected)
        });
    let Some(group) = group else {
        tracing::error!("the fixture has no group that the catalog does not protect");
        return;
    };
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let opened = handle.update(cx, |_, window, cx| {
        crate::screens::controls::open_stop(&model, &group.instance, &group.name, window, cx);
    });
    if let Err(error) = opened {
        tracing::error!(%error, "cannot open the stop confirmation");
    }
}

/// Sends the quit of the first group of the fixture `scenario` that the
/// catalog does not protect through the model, as the Quit button of the
/// stop confirmation does, for a screenshot of the state of the stop. Only a
/// fixture source calls it: the fixture path records nothing and signals no
/// process.
fn send_fixture_stop(
    view: &Entity<MainWindow>,
    scenario: FixtureScenario,
    script: ActionScript,
    cx: &mut App,
) {
    let source: FixtureSource = FixtureSource::new(scenario).with_actions(script);
    let group = source.processes().ok().and_then(|processes| {
        processes
            .applications
            .into_iter()
            .find(|row| row.protection == crate::data::records::Protection::NotProtected)
    });
    let Some(group) = group else {
        tracing::error!("the fixture has no group that the catalog does not protect");
        return;
    };
    let proposal = match source.actions().prepare_stop(
        &group.instance,
        &group.name,
        svalnir_agent::client::GroupMembership::Bundle,
    ) {
        Ok(proposal) => proposal,
        Err(state) => {
            tracing::error!(?state, "the fixture made no stop plan");
            return;
        }
    };
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let action = Action::Stop {
        proposal: Arc::new(proposal),
        force: false,
    };
    model.update(cx, |model, cx| model.run_action(action, cx));
}

/// The plan of the fixture cleanup rule `rule`: the plan kind of the rule.
fn fixture_plan_kind(rule: &str) -> Option<PlanKind> {
    crate::actions::fixture_cleanup::inspections()
        .into_iter()
        .find(|inspection| inspection.rule == rule)
        .and_then(|inspection| inspection.plan)
}

/// Sends the plan of the fixture cleanup rule `rule` through the model, as
/// the apply button of its confirmation does. The fixture path reads and
/// records nothing.
fn send_fixture_plan(
    view: &Entity<MainWindow>,
    scenario: FixtureScenario,
    script: ActionScript,
    rule: &str,
    cx: &mut App,
) {
    let Some(kind) = fixture_plan_kind(rule) else {
        tracing::error!(
            rule,
            "the fixture has no cleanup rule with a plan of this name"
        );
        return;
    };
    let source: FixtureSource = FixtureSource::new(scenario).with_actions(script);
    let request = CleanupRequest {
        rule: rule.to_owned(),
        kind,
        options: crate::actions::cleanup::CleanupOptions::default(),
        cancel: svalnir_agent::scan::CancellationToken::new(),
        selection: None,
        worktree: None,
    };
    let proposal = match source.actions().prepare_cleanup(&request) {
        Ok(proposal) => proposal,
        Err(state) => {
            tracing::error!(?state, "the fixture made no cleanup plan");
            return;
        }
    };
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let action = Action::Clean {
        proposal: Arc::new(proposal),
    };
    model.update(cx, |model, cx| model.run_action(action, cx));
}

/// Opens the plan confirmation of the fixture cleanup rule `rule`.
fn open_fixture_plan(handle: AnyWindowHandle, view: &Entity<MainWindow>, rule: &str, cx: &mut App) {
    // `git.linked-worktree` opens the plan of the fixture worktree with no
    // work seen, and `git.linked-worktree:with-work` the plan of the one
    // with work.
    let (rule, with_work): (&str, bool) = match rule.strip_suffix(":with-work") {
        Some(rule) => (rule, true),
        None => (rule, false),
    };
    let Some(kind) = fixture_plan_kind(rule) else {
        tracing::error!(
            rule,
            "the fixture has no cleanup rule with a plan of this name"
        );
        return;
    };
    let model: Entity<AppModel> = view.read(cx).model().clone();
    if kind == PlanKind::Worktree {
        let path: &str = if with_work {
            crate::actions::fixture_cleanup::WORKTREE_WITH_WORK
        } else {
            crate::actions::fixture_cleanup::WORKTREE_LANDED
        };
        model.update(cx, |model, _| {
            model.set_worktree_selection(crate::actions::cleanup::WorktreeSelection {
                path: PathBuf::from(path),
                with_work,
            });
        });
    }
    let opened = handle.update(cx, |_, window, cx| {
        crate::screens::cleanup::open_cleanup(&model, rule, kind, window, cx);
    });
    if let Err(error) = opened {
        tracing::error!(%error, "cannot open the plan confirmation");
    }
}

/// Opens the approval queue of the fixture rules `rules`, for a screenshot
/// of the queue dialog (`CLN-09`). The fixture path records nothing.
fn open_fixture_queue(
    handle: AnyWindowHandle,
    view: &Entity<MainWindow>,
    rules: &[String],
    cx: &mut App,
) {
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let kinds: Vec<(String, PlanKind)> = rules
        .iter()
        .filter_map(|rule| fixture_plan_kind(rule).map(|kind| (rule.clone(), kind)))
        .collect();
    if model.update(cx, |model, cx| model.review_rules(kinds, cx)) {
        let opened = handle.update(cx, |_, window, cx| {
            crate::screens::cleanup::open_queue_dialog(&model, window, cx);
        });
        if let Err(error) = opened {
            tracing::error!(%error, "cannot open the approval queue");
        }
    }
}

/// Applies `--removal` (the removal mark of a tile of the reclaim chart,
/// `CLN-11`) and `--open-queue` (the approval queue, `CLN-09`), for the
/// screenshots of the Cleanup section. Fixture only.
fn apply_fixture_cleanup(
    handle: AnyWindowHandle,
    view: &Entity<MainWindow>,
    options: &LaunchOptions,
    cx: &mut App,
) {
    if let (Some(rules), Some(_)) = (&options.open_queue, options.fixture) {
        open_fixture_queue(handle, view, rules, cx);
    }
    if let (Some((rule, verified, targets)), Some(_)) = (&options.removal, options.fixture) {
        let model: Entity<AppModel> = view.read(cx).model().clone();
        let removal = crate::actions::cleanup::Removal {
            verified: *verified,
            targets: *targets,
        };
        model.update(cx, |model, cx| {
            model.cleanup_book.set_removal(rule, removal);
            cx.notify();
        });
    }
}

/// Applies the launch options that open a detail or a dialog, or send a
/// fixture action: `--detail`, `--cancel`, `--send-stop`, `--open-stop`,
/// `--section`, `--send-plan`, and `--open-plan`.
fn apply_launch_actions(
    handle: AnyWindowHandle,
    view: &Entity<MainWindow>,
    options: &LaunchOptions,
    cx: &mut App,
) {
    if let Some(operation) = &options.detail {
        view.update(cx, |view, cx| view.show_history_detail(operation, cx));
    }
    if let (Some(operation), Some(_)) = (&options.cancel, options.fixture) {
        send_fixture_cancel(view, operation, cx);
    }
    if let (true, Some(scenario)) = (options.send_stop, options.fixture) {
        let script: ActionScript = options
            .actions
            .unwrap_or_else(|| ActionScript::of(scenario));
        send_fixture_stop(view, scenario, script, cx);
    }
    if let (true, Some(scenario)) = (options.open_stop, options.fixture) {
        open_fixture_stop(handle, view, scenario, cx);
    }
    if let Some(points) = options.scroll_y {
        let view: Entity<MainWindow> = view.clone();
        cx.spawn(async move |cx| {
            cx.background_executor()
                // design-lint: allow(the start delay of a screenshot run, not motion)
                .timer(std::time::Duration::from_millis(1500))
                .await;
            view.update(cx, |view, cx| view.scroll_down_by(f32::from(points), cx));
        })
        .detach();
    }
    if options.scroll_end {
        // The cards get their height from their first reads, so the scroll
        // waits for them, as `--section` does.
        let view: Entity<MainWindow> = view.clone();
        cx.spawn(async move |cx| {
            cx.background_executor()
                // design-lint: allow(the start delay of a screenshot run, not motion)
                .timer(std::time::Duration::from_millis(1500))
                .await;
            view.update(cx, MainWindow::scroll_to_end);
        })
        .detach();
    }
    if options.tab > 0 {
        // Real key presses, so that the focus ring shows as for a person
        // who uses the keyboard; they wait for the first reads, as
        // `--scroll-end` does.
        let count: u8 = options.tab;
        cx.spawn(async move |cx| {
            cx.background_executor()
                // design-lint: allow(the start delay of a screenshot run, not motion)
                .timer(std::time::Duration::from_millis(1500))
                .await;
            let pressed = handle.update(cx, |_, window, cx| {
                if let Ok(key) = Keystroke::parse("tab") {
                    for _ in 0..count {
                        window.dispatch_keystroke(key.clone(), cx);
                    }
                }
            });
            if pressed.is_err() {
                tracing::debug!("the window closed before the Tab presses");
            }
        })
        .detach();
    }
    if let (Some(dialog), Some(_)) = (options.open_dialog, options.fixture) {
        open_launch_dialog(handle, view, dialog, cx);
    }
    if options.about {
        let model: Entity<AppModel> = view.read(cx).model().clone();
        if handle
            .update(cx, |_, window, cx| {
                crate::screens::about::open_about(&model, window, cx);
            })
            .is_err()
        {
            tracing::debug!("the window closed before the About dialog opened");
        }
    }
    if let Some(section) = options.section {
        // The cards above and in the section get their height from their
        // first reads, so the scroll waits for them; it is a launch option
        // for screenshots only.
        let view: Entity<MainWindow> = view.clone();
        cx.spawn(async move |cx| {
            cx.background_executor()
                // design-lint: allow(the start delay of a screenshot run, not motion)
                .timer(std::time::Duration::from_millis(1500))
                .await;
            let scrolled = handle.update(cx, |_, window, cx| {
                view.update(cx, |view, cx| view.scroll_to_section(section, window, cx));
            });
            if let Err(error) = scrolled {
                tracing::error!(%error, "cannot scroll to the section");
            }
        })
        .detach();
    }
    apply_fixture_cleanup(handle, view, options, cx);
    if let (Some(rule), Some(scenario)) = (&options.send_plan, options.fixture) {
        let script: ActionScript = options
            .actions
            .unwrap_or_else(|| ActionScript::of(scenario));
        send_fixture_plan(view, scenario, script, rule, cx);
    }
    if let (Some(rule), Some(_)) = (&options.open_plan, options.fixture) {
        open_fixture_plan(handle, view, rule, cx);
    }
    if let (true, Some(_)) = (options.open_trash, options.fixture) {
        open_fixture_trash(handle, view, cx);
    }
    if let (true, Some(_)) = (options.open_prune, options.fixture) {
        open_fixture_prune(handle, view, cx);
    }
}

/// A view of Storage for a screenshot after a fixture scan (`SCAN-06`,
/// `SCAN-07`, `STOR-14`, `STOR-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageView {
    /// The folder `Library` from the directory index.
    IndexFolder,
    /// The tiles layout with "Other" open.
    OpenOther,
    /// Two children measured again after an operation.
    Changed,
    /// A slow scan, which shows its provisional note.
    Provisional,
    Duplicates,
}

impl StorageView {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "index-folder" => Some(Self::IndexFolder),
            "open-other" => Some(Self::OpenOther),
            "changed" => Some(Self::Changed),
            "provisional" => Some(Self::Provisional),
            "duplicates" => Some(Self::Duplicates),
            _ => None,
        }
    }
}

/// Waits for the fixture scan of `root` to end, then shows `storage_view`.
/// The fixture path records nothing.
fn show_storage_view(
    view: &Entity<MainWindow>,
    root: PathBuf,
    storage_view: StorageView,
    cx: &mut App,
) {
    if storage_view == StorageView::Provisional {
        return;
    }
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let storage: Entity<crate::screens::storage::StorageScreen> = view.read(cx).storage().clone();
    let view: Entity<MainWindow> = view.clone();
    cx.spawn(async move |cx| {
        for _ in 0..600 {
            cx.background_executor()
                // design-lint: allow(the poll interval of a launch option, not motion)
                .timer(std::time::Duration::from_millis(100))
                .await;
            let done: bool = model.read_with(cx, |model, _| {
                matches!(model.scan, crate::data::model::ScanState::Done(_))
            });
            if done {
                break;
            }
        }
        if storage_view == StorageView::Duplicates {
            let card = storage.read_with(cx, |storage, _| storage.duplicates.clone());
            card.update(cx, |card, cx| card.start(root.clone(), cx));
            for _ in 0..600 {
                cx.background_executor()
                    // design-lint: allow(the poll interval of a launch option, not motion)
                    .timer(std::time::Duration::from_millis(100))
                    .await;
                if card.read_with(cx, |card, _| {
                    matches!(
                        card.detection,
                        crate::screens::storage::duplicates::Detection::Done(_)
                    )
                }) {
                    break;
                }
            }
            card.update(
                cx,
                crate::screens::storage::duplicates::DuplicatesCard::mark_all_but_suggested,
            );
            cx.background_executor()
                // design-lint: allow(the wait for the layout of a launch option, not motion)
                .timer(std::time::Duration::from_millis(500))
                .await;
            view.update(cx, |view, cx| view.scroll_down_by(f32::MAX, cx));
            return;
        }
        storage.update(cx, |storage, cx| match storage_view {
            StorageView::IndexFolder => storage.push(root.join("Library"), cx),
            StorageView::OpenOther => {
                storage.set_layout(StorageLayout::Tiles, cx);
                storage.open_other(cx);
            }
            StorageView::Changed => {
                let changed: std::collections::BTreeSet<PathBuf> =
                    [root.join("Developer"), root.join("item-03")]
                        .into_iter()
                        .collect();
                model.update(cx, |model, cx| model.mark_children_stale(&changed, cx));
            }
            StorageView::Provisional | StorageView::Duplicates => {}
        });
    })
    .detach();
}

/// The value of `--removal`: `RULE:VERIFIED/TARGETS`, with at most as many
/// verified targets as targets.
fn removal_option(text: &str) -> Option<(String, usize, usize)> {
    let (rule, counts) = text.rsplit_once(':')?;
    let (verified, targets) = counts.split_once('/')?;
    let verified: usize = verified.parse().ok()?;
    let targets: usize = targets.parse().ok()?;
    (!rule.is_empty() && verified <= targets && targets > 0)
        .then(|| (rule.to_owned(), verified, targets))
}

/// Opens the confirmation of the deletion of the history older than 30
/// days, for a screenshot of the dialog (`HIST-01`). The fixture path
/// deletes nothing.
fn open_fixture_prune(handle: AnyWindowHandle, view: &Entity<MainWindow>, cx: &mut App) {
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let Some(before) = crate::screens::history::prune_before(std::time::SystemTime::now(), 30)
    else {
        return;
    };
    let opened = handle.update(cx, |_, window, cx| {
        crate::screens::controls::open_prune(&model, before, "30 days", window, cx);
    });
    if let Err(error) = opened {
        tracing::error!(%error, "cannot open the confirmation of the deletion");
    }
}

/// Opens the Trash plan of two fixture entries, a file and a clone of a
/// repository, for a screenshot of the plan dialog (`STOR-13`). The
/// fixture path records nothing.
fn open_fixture_trash(handle: AnyWindowHandle, view: &Entity<MainWindow>, cx: &mut App) {
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let selection = crate::actions::cleanup::TrashSelection {
        source: crate::actions::cleanup::TrashSource::Scan("scan_fixture_1".to_owned()),
        entries: vec![
            PathBuf::from(
                "/Users/fixture/Virtual Machines.localized/Ventura.vmwarevm/Ventura.vmdk",
            ),
            PathBuf::from("/Users/fixture/Developer/github/app-repo"),
        ],
    };
    let opened = handle.update(cx, |_, window, cx| {
        crate::screens::cleanup::open_trash(&model, selection, window, cx);
    });
    if let Err(error) = opened {
        tracing::error!(%error, "cannot open the Trash plan");
    }
}

/// Sends the cancel of `operation` through the model, as the Cancel button
/// of its History row does, for a screenshot of the state line. Only a
/// fixture source calls it, and the fixture path records nothing.
fn send_fixture_cancel(view: &Entity<MainWindow>, operation: &str, cx: &mut App) {
    let model: Entity<AppModel> = view.read(cx).model().clone();
    let action = Action::Cancel {
        operation: operation.to_owned(),
    };
    model.update(cx, |model, cx| model.run_action(action, cx));
}

/// The most readings that `--readings` takes.
pub const MAX_READINGS: usize = 180;

/// Default window size.
const DEFAULT_SIZE: (f32, f32) = (1120.0, 720.0);
/// Minimum window size.
const MIN_SIZE: (f32, f32) = (720.0, 480.0);

/// Opens the main window with `bounds`, reading `source`. `appearance`
/// forces the theme and stops the system-appearance observer.
///
/// # Errors
///
/// Returns the platform error when the window cannot open.
pub fn open_main_window(
    bounds: Bounds<Pixels>,
    source: Arc<dyn DataSource>,
    appearance: Option<ForcedAppearance>,
    cx: &mut App,
) -> gpui_kit::Result<(AnyWindowHandle, Entity<MainWindow>)> {
    open_main_window_seeded(bounds, source, appearance, 0, cx)
}

/// Like [`open_main_window`], and the model takes `readings` host readings
/// before the first paint (0 takes none at once).
///
/// # Errors
///
/// Returns the platform error when the window cannot open.
pub fn open_main_window_seeded(
    bounds: Bounds<Pixels>,
    source: Arc<dyn DataSource>,
    appearance: Option<ForcedAppearance>,
    readings: usize,
    cx: &mut App,
) -> gpui_kit::Result<(AnyWindowHandle, Entity<MainWindow>)> {
    let model: Entity<AppModel> = cx.new(|cx| AppModel::new_seeded(source, readings, cx));
    open_main_window_with_model(bounds, model, appearance, cx)
}

/// Opens the main window with `bounds` on a model that already exists, so
/// that a window that opens again shows the same readings and actions.
///
/// # Errors
///
/// Returns the platform error when the window cannot open.
pub fn open_main_window_with_model(
    bounds: Bounds<Pixels>,
    model: Entity<AppModel>,
    appearance: Option<ForcedAppearance>,
    cx: &mut App,
) -> gpui_kit::Result<(AnyWindowHandle, Entity<MainWindow>)> {
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(MIN_SIZE.0), px(MIN_SIZE.1))),
        ..TitleBar::window_options()
    };
    gpui_kit::open_window(options, cx, |window, cx| {
        match appearance {
            Some(forced) => apply::install_fixed(forced.window_appearance(), cx),
            None => apply::install(window, cx),
        }
        cx.new(|cx| MainWindow::new(model, window, cx))
    })
    .inspect(|(_, view)| cx.set_global(crate::shell::window::FrontWindow(view.downgrade())))
}

/// The activation policy of the client with `windows` open windows: with
/// the menu bar item and no window, the client is an accessory application,
/// with no Dock icon and no entry in the application switcher (owner
/// decision of 2026-11-19); else a regular application.
#[must_use]
pub const fn dock_policy(item: bool, windows: usize) -> ActivationPolicy {
    if item && windows == 0 {
        ActivationPolicy::Accessory
    } else {
        ActivationPolicy::Regular
    }
}

/// What the client does when its last window closed. With no menu bar item
/// (`item` is false), it quits. With the item, it keeps running and leaves
/// the Dock and the application switcher ([`dock_policy`]): no screen is in
/// front, so the model reads only the host, the agent, and the standing
/// topics of the item, at the inactive interval, and a stop dialog or a
/// cleanup plan dialog that was open closes with no record, as when the user
/// closes it. The cleanup plan that was in preparation is cancelled, and so
/// is a folder-size scan that runs. The dropped window does not run the
/// close handler of a dialog.
pub fn after_last_window_closed(item: bool, model: &Entity<AppModel>, cx: &mut App) {
    if !item {
        cx.quit();
        return;
    }
    cx.set_activation_policy(dock_policy(item, 0));
    model.update(cx, |model, cx| {
        model.set_active(false, cx);
        model.set_topics(&[], cx);
        model.close_stop(cx);
        model.cancel_window_work(cx);
    });
}

/// Brings the main window to the front, or opens it again on `model` when
/// no window is open.
fn show_main_window(
    model: &Entity<AppModel>,
    appearance: Option<ForcedAppearance>,
    window_size: (f32, f32),
    cx: &mut App,
) {
    if let Some(handle) = cx.windows().first().copied() {
        if handle
            .update(cx, |_, window, _| window.activate_window())
            .is_err()
        {
            tracing::debug!("the window closed before it came to the front");
        }
    } else {
        // A window comes back, so the client is in the Dock again.
        cx.set_activation_policy(dock_policy(true, 1));
        let bounds = Bounds::centered(None, size(px(window_size.0), px(window_size.1)), cx);
        if let Err(error) = open_main_window_with_model(bounds, model.clone(), appearance, cx) {
            tracing::error!(%error, "cannot open the main window");
            // No window came, so the client leaves the Dock again.
            let windows: usize = cx.windows().len();
            cx.set_activation_policy(dock_policy(true, windows));
            return;
        }
    }
    cx.activate(true);
}

/// The source of the launch: a fixture with the launch options, or the
/// live source of the environment.
fn launch_source(options: &LaunchOptions) -> Arc<dyn DataSource> {
    match options.fixture {
        Some(scenario) => Arc::new(
            FixtureSource::new(scenario)
                // design-lint: allow(the pacing of the fixture source, not motion)
                .with_pacing(std::time::Duration::from_millis(
                    if options.storage_view == Some(StorageView::Provisional) {
                        1_500
                    } else {
                        120
                    },
                ))
                .with_seeded_readings(options.readings.unwrap_or(0))
                .with_local_time()
                .with_actions(
                    options
                        .actions
                        .unwrap_or_else(|| ActionScript::of(scenario)),
                )
                .with_first_run(
                    options
                        .first_run
                        .unwrap_or(crate::data::first_run::FixtureFirstRun::Complete),
                )
                .with_folder_choice(if options.no_folder_choice {
                    svalnir_agent::client::storage::FolderChoice::NotChosen
                } else {
                    svalnir_agent::client::storage::FolderChoice::Chosen(Vec::new())
                })
                .with_consent_denied(options.no_full_disk_access)
                // design-lint: allow(the age of a fixture record, not motion)
                .with_saved_scan(options.saved_scan.then_some(std::time::Duration::from_hours(50))),
        ),
        None => Arc::new(LiveSource::from_environment()),
    }
}

gpui_kit::actions!(svalnir, [AboutSvalnir, QuitSvalnir]);

/// Sets the application menu: About Svalnir and Quit Svalnir.
fn install_app_menu(model: &Entity<AppModel>, cx: &mut App) {
    let about: Entity<AppModel> = model.clone();
    cx.on_action(move |_: &AboutSvalnir, cx: &mut App| {
        crate::status_item::show_window(cx);
        crate::screens::about::open_about_in_front(&about, cx);
    });
    cx.on_action(|_: &QuitSvalnir, cx: &mut App| cx.quit());
    cx.bind_keys([gpui_kit::KeyBinding::new("cmd-q", QuitSvalnir, None)]);
    cx.set_menus(vec![gpui_kit::Menu::new("Svalnir").items(vec![
        gpui_kit::MenuItem::action("About Svalnir", AboutSvalnir),
        gpui_kit::MenuItem::separator(),
        gpui_kit::MenuItem::action("Quit Svalnir", QuitSvalnir),
    ])]);
}

/// Runs the client until the last window closes, or with the menu bar
/// item, until Quit Svalnir. A bad argument prints the
/// reason and exits with code 2.
pub fn run() -> ExitCode {
    let options: LaunchOptions = match parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("svalnir-gui: {message}");
            return ExitCode::from(2);
        }
    };
    if options.help {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let source: Arc<dyn DataSource> = launch_source(&options);
    let application = gpui_kit::application().with_assets(gpui_kit::assets::Assets);
    // A launch of the application while it runs with no window open, for
    // example from the Dock, opens the window that the menu bar item opens.
    application.on_reopen(crate::status_item::show_window);
    application.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        // Only the running client opens System Settings; a test sets a
        // port that records the request.
        crate::platform::install_settings_port(Arc::new(crate::platform::SystemSettings), cx);
        // The same holds for Finder and the pasteboard.
        crate::platform::install_desktop_port(Arc::new(crate::platform::SystemDesktop), cx);
        crate::platform::install_preview_port(Arc::new(crate::platform::SystemPreview), cx);
        crate::platform::install_preferences_port(Arc::new(crate::platform::SystemPreferences), cx);
        if options.reduce_motion {
            set_reduce_motion_preference(ReduceMotionPreference::Reduce, cx);
        }
        fonts::register(cx);
        nav::bind_keys(cx);
        crate::ui::row_actions::bind_keys(cx);

        let (width, height): (f32, f32) = options
            .size
            .map_or(DEFAULT_SIZE, |(w, h)| (f32::from(w), f32::from(h)));
        // The model belongs to the application, not to the window: the
        // menu bar item reads it while no window is open.
        let readings: usize = options.readings.unwrap_or(0);
        let model: Entity<AppModel> = cx.new(|cx| AppModel::new_seeded(source, readings, cx));

        let appearance: Option<ForcedAppearance> = options.appearance;
        let item: bool = !options.no_status_item && {
            let shown: Entity<AppModel> = model.clone();
            let show: Rc<dyn Fn(&mut App)> = Rc::new(move |cx: &mut App| {
                show_main_window(&shown, appearance, (width, height), cx);
            });
            crate::status_item::install(model.clone(), show, cx)
        };
        install_app_menu(&model, cx);
        let closed: Entity<AppModel> = model.clone();
        cx.on_window_closed(move |cx, _window_id| {
            if cx.windows().is_empty() {
                after_last_window_closed(item, &closed, cx);
            }
        })
        .detach();
        let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
        let (handle, view) = match open_main_window_with_model(bounds, model, appearance, cx) {
            Ok((handle, view)) => (handle, view),
            Err(error) => {
                tracing::error!(%error, "cannot open the main window");
                cx.quit();
                return;
            }
        };
        if let Some(screen) = options.screen {
            view.update(cx, |view, cx| view.select(screen, cx));
        }
        if options.sidebar_narrow.is_some() {
            view.update(cx, |view, cx| {
                view.set_sidebar_choice(options.sidebar_narrow, cx);
            });
        }
        if let Some(layout) = options.layout {
            view.update(cx, |view, cx| view.set_storage_layout(layout, cx));
        }
        if let Some(grouping) = options.grouping {
            view.update(cx, |view, cx| view.set_storage_grouping(grouping, cx));
        }
        if let Some(target) = options.focus {
            request_launch_focus(target, cx);
        }
        apply_launch_actions(handle, &view, &options, cx);
        if let Some(root) = &options.scan {
            let model: Entity<AppModel> = view.read(cx).model().clone();
            let rescan: bool = options.rescan;
            model.update(cx, |model, cx| {
                model.set_rescan_once(rescan);
                model.start_scan(root, cx);
            });
            if let Some(storage_view) = options.storage_view {
                show_storage_view(&view, root.clone(), storage_view, cx);
            }
        }
        // A window that is not in front gets no frame, so its values stay
        // at the first paint.
        cx.activate(true);
    });
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<LaunchOptions, String> {
        parse_args(args.iter().map(|a| (*a).to_owned()))
    }

    #[test]
    fn the_tab_count_is_from_1_to_200() {
        assert_eq!(parse(&["--tab", "3"]).map(|o| o.tab), Ok(3));
        assert_eq!(parse(&["--tab", "200"]).map(|o| o.tab), Ok(200));
        assert!(parse(&["--tab", "0"]).is_err());
        assert!(parse(&["--tab", "201"]).is_err());
        assert!(parse(&["--tab", "x"]).is_err());
        assert!(parse(&["--tab"]).is_err());
    }

    #[test]
    fn the_client_leaves_the_dock_only_with_the_item_and_no_window() {
        assert_eq!(dock_policy(true, 0), ActivationPolicy::Accessory);
        assert_eq!(dock_policy(true, 1), ActivationPolicy::Regular);
        assert_eq!(dock_policy(false, 0), ActivationPolicy::Regular);
    }

    #[test]
    fn the_launch_dialogs_need_a_fixture() {
        assert!(parse(&["--detail", "op-1"]).is_err());
        assert!(parse(&["--open-stop"]).is_err());
        assert!(parse(&["--cancel", "op-1"]).is_err());
        assert!(parse(&["--send-stop"]).is_err());
        assert!(parse(&["--fixture", "healthy", "--detail"]).is_err());
        assert!(parse(&["--fixture", "healthy", "--cancel"]).is_err());
        assert_eq!(
            parse(&["--fixture", "healthy", "--open-stop"]).map(|o| o.open_stop),
            Ok(true)
        );
        assert!(parse(&["--open-prune"]).is_err());
        assert_eq!(
            parse(&["--fixture", "healthy", "--open-prune"]).map(|o| o.open_prune),
            Ok(true)
        );
    }

    #[test]
    fn defaults_are_live() {
        assert_eq!(parse(&[]), Ok(LaunchOptions::default()));
    }

    #[test]
    fn every_option_parses() {
        let options = parse(&[
            "--fixture",
            "pressure",
            "--readings",
            "40",
            "--appearance",
            "light",
            "--reduce-motion",
            "--screen",
            "storage",
            "--scan",
            "/tmp/a",
            "--sidebar",
            "narrow",
            "--rescan",
            "--size",
            "1200x900",
            "--layout",
            "ring",
            "--focus",
            "dial",
            "--actions",
            "refuse",
            "--detail",
            "op-1",
            "--cancel",
            "op-2",
            "--open-stop",
            "--send-stop",
            "--about",
            "--scroll-end",
            "--section",
            "cleanup",
            "--open-plan",
            "go.build-cache",
            "--send-plan",
            "project.dependency-directory",
            "--first-run",
            "no-agent",
            "--no-status-item",
            "--help",
        ]);
        assert_eq!(
            options,
            Ok(LaunchOptions {
                fixture: Some(FixtureScenario::Pressure),
                appearance: Some(ForcedAppearance::Light),
                reduce_motion: true,
                screen: Some(Screen::Storage),
                scan: Some(PathBuf::from("/tmp/a")),
                rescan: true,
                size: Some((1200, 900)),
                layout: Some(StorageLayout::Ring),
                grouping: None,
                no_folder_choice: false,
                no_full_disk_access: false,
                saved_scan: false,
                storage_view: None,
                open_trash: false,
                open_prune: false,
                readings: Some(40),
                sidebar_narrow: Some(true),
                focus: Some(FocusTarget::Dial),
                actions: Some(ActionScript::Refuse),
                detail: Some("op-1".to_owned()),
                cancel: Some("op-2".to_owned()),
                open_stop: true,
                send_stop: true,
                about: true,
                open_dialog: None,
                scroll_end: true,
                scroll_y: None,
                tab: 0,
                section: Some(Section::Cleanup),
                open_plan: Some("go.build-cache".to_owned()),
                send_plan: Some("project.dependency-directory".to_owned()),
                removal: None,
                open_queue: None,
                first_run: Some(crate::data::first_run::FixtureFirstRun::NoAgent),
                no_status_item: true,
                help: true,
            })
        );
    }

    #[test]
    fn the_removal_option_takes_a_rule_and_two_counts_with_a_fixture() {
        let options = parse(&["--fixture", "healthy", "--removal", "go.build-cache:1/3"]).unwrap();
        assert_eq!(options.removal, Some(("go.build-cache".to_owned(), 1, 3)));
        assert!(parse(&["--removal", "go.build-cache:1/3"]).is_err());
        for bad in [
            "go.build-cache",
            "go.build-cache:4/3",
            "go.build-cache:1/0",
            ":1/3",
            "a:x/3",
        ] {
            assert!(
                parse(&["--fixture", "healthy", "--removal", bad]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn bad_input_is_an_error() {
        let unknown = parse(&["--fixture", "nope"]);
        assert!(unknown.is_err_and(|m| m.contains("agent-absent")));
        assert!(parse(&["--fixture"]).is_err());
        assert!(parse(&["--appearance", "blue"]).is_err());
        assert!(parse(&["--appearance"]).is_err());
        assert!(parse(&["--bogus"]).is_err());
        assert!(parse(&["--screen", "nowhere"]).is_err());
        assert!(parse(&["--scan", "relative/path"]).is_err());
        assert!(parse(&["--scan"]).is_err());
        assert!(parse(&["--sidebar", "tiny"]).is_err());
        assert!(parse(&["--sidebar"]).is_err());
        assert_eq!(
            parse(&["--sidebar", "wide"]).map(|o| o.sidebar_narrow),
            Ok(Some(false))
        );
        assert!(parse(&["--rescan"]).is_err(), "needs a scan");
        assert!(
            parse(&["--open-plan", "go.build-cache"]).is_err(),
            "needs a fixture"
        );
        assert!(
            parse(&["--send-plan", "go.build-cache"]).is_err(),
            "needs a fixture"
        );
        assert!(parse(&["--section", "nowhere"]).is_err());
        assert!(parse(&["--actions", "accept"]).is_err(), "needs a fixture");
        assert!(parse(&["--fixture", "healthy", "--actions", "maybe"]).is_err());
        assert!(parse(&["--rescan", "--scan", "/tmp/a"]).is_ok());
        assert!(parse(&["--size", "100x100"]).is_err());
        assert!(parse(&["--size", "wide"]).is_err());
        assert!(parse(&["--layout", "spiral"]).is_err());
        assert!(parse(&["--grouping", "size"]).is_err());
        assert_eq!(
            parse(&["--grouping", "categories"]).map(|o| o.grouping),
            Ok(Some(Grouping::Categories))
        );
        assert!(parse(&["--focus", "tree"]).is_err());
        assert!(parse(&["--focus"]).is_err());
        assert_eq!(
            parse(&["--focus", "folders"]).map(|o| o.focus),
            Ok(Some(FocusTarget::Folders))
        );
        assert!(parse(&["--fixture", "drift", "--readings", "0"]).is_err());
        assert!(parse(&["--fixture", "drift", "--readings", "181"]).is_err());
        assert!(parse(&["--fixture", "drift", "--readings", "x"]).is_err());
        assert!(parse(&["--fixture", "drift", "--readings"]).is_err());
        assert!(parse(&["--readings", "10"]).is_err(), "needs a fixture");
        assert!(parse(&["--readings", "10", "--fixture", "drift"]).is_ok());
        assert!(parse(&["--fixture", "drift", "--readings", "180"]).is_ok());
    }
}
