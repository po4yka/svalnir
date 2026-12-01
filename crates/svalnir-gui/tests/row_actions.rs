//! `STOR-11`: the row actions "Show in Finder" and "Copy path" on each kind
//! of row with one path. A desktop port that records each request stands in
//! for Finder and the pasteboard, so no test opens Finder or changes the
//! pasteboard of the host.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use svalnir_gui::{
    app::open_main_window,
    data::fixture::{FixtureScenario, FixtureSource},
    platform::{DesktopPort, install_desktop_port},
    shell::nav::{self, Screen},
    ui::row_actions,
};

/// One request to the port.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Request {
    Show(PathBuf),
    Copy(String),
}

/// A desktop port that records each request and does nothing else.
#[derive(Debug, Default)]
struct RecordingDesktop(Mutex<Vec<Request>>);

impl DesktopPort for RecordingDesktop {
    fn show_in_finder(&self, path: &Path) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .push(Request::Show(path.to_path_buf()));
        Ok(())
    }

    fn copy_text(&self, text: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(Request::Copy(text.to_owned()));
        Ok(())
    }
}

/// A desktop port of a system that does neither.
#[derive(Debug, Default)]
struct RefusingDesktop;

impl DesktopPort for RefusingDesktop {
    fn show_in_finder(&self, path: &Path) -> Result<(), String> {
        Err(format!("{} is no longer there", path.display()))
    }

    fn copy_text(&self, _text: &str) -> Result<(), String> {
        Err("the pasteboard did not take the text".to_owned())
    }
}

fn open(screen: Screen, port: Arc<dyn DesktopPort>, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    cx.update(row_actions::bind_keys);
    cx.update(|cx| install_desktop_port(port, cx));
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(3200.0))),
            Arc::new(FixtureSource::new(FixtureScenario::Healthy)),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    press(handle, &format!("cmd-{}", screen.index() + 1), cx);
    handle
}

fn press(handle: AnyWindowHandle, key: &str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| window.press(key, cx))
        .unwrap();
    cx.run_until_parked();
}

fn click(handle: AnyWindowHandle, id: &str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click(id.to_owned(), cx);
    })
    .unwrap();
    cx.run_until_parked();
}

fn label(handle: AnyWindowHandle, id: &str, cx: &mut TestAppContext) -> Option<String> {
    let mut found: Option<String> = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        found = window
            .try_find(id.to_owned())
            .and_then(|node| node.label().map(str::to_owned));
    })
    .unwrap();
    found
}

/// Opens the row menu of `id` with a secondary click and activates the
/// entry at `entry` (0: "Show in Finder", 1: "Copy path") with the keys of
/// the menu.
fn menu_entry(handle: AnyWindowHandle, id: &str, entry: usize, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.right_click(id.to_owned(), cx);
    })
    .unwrap();
    cx.run_until_parked();
    for _ in 0..=entry {
        press(handle, "down", cx);
    }
    press(handle, "enter", cx);
}

fn requests(port: &RecordingDesktop) -> Vec<Request> {
    std::mem::take(&mut *port.0.lock().unwrap())
}

/// Runs the fixture scan of the Storage screen.
fn scan_storage(handle: AnyWindowHandle, cx: &mut TestAppContext) {
    click(handle, "scan-start", cx);
}

#[gpui_kit::test]
fn a_storage_segment_row_shows_its_folder_and_copies_its_path(cx: &mut TestAppContext) {
    let port: Arc<RecordingDesktop> = Arc::new(RecordingDesktop::default());
    let handle = open(Screen::Storage, port.clone(), cx);
    scan_storage(handle, cx);
    let row = label(handle, "storage-legend-row-0", cx).expect("first legend row");
    menu_entry(handle, "storage-legend-row-0", 0, cx);
    menu_entry(handle, "storage-legend-row-0", 1, cx);
    let seen: Vec<Request> = requests(&port);
    assert_eq!(seen.len(), 2, "{seen:?}");
    let Request::Show(shown) = &seen[0] else {
        panic!("{seen:?}")
    };
    assert!(shown.is_absolute(), "{}", shown.display());
    let name: String = shown.file_name().unwrap().to_string_lossy().into_owned();
    assert!(row.starts_with(&name), "{row} / {name}");
    assert_eq!(seen[1], Request::Copy(shown.display().to_string()));
    let last = cx.read(row_actions::last_row_action).expect("last action");
    assert_eq!(last.toast, Ok(row_actions::COPIED_SENTENCE.to_owned()));
}

#[gpui_kit::test]
fn the_marked_row_of_largest_items_takes_the_keys(cx: &mut TestAppContext) {
    let port: Arc<RecordingDesktop> = Arc::new(RecordingDesktop::default());
    let handle = open(Screen::Storage, port.clone(), cx);
    scan_storage(handle, cx);
    // A click marks the row and gives the list the keyboard focus.
    click(handle, "largest-files-row-0", cx);
    press(handle, "down", cx);
    press(handle, row_actions::SHOW_IN_FINDER_KEYS, cx);
    press(handle, row_actions::COPY_PATH_KEYS, cx);
    let seen: Vec<Request> = requests(&port);
    assert_eq!(seen.len(), 2, "{seen:?}");
    let Request::Show(shown) = &seen[0] else {
        panic!("{seen:?}")
    };
    let second = label(handle, "largest-files-row-1", cx).expect("second row");
    let name: String = shown.file_name().unwrap().to_string_lossy().into_owned();
    assert!(second.contains(&name), "{second} / {name}");
    assert_eq!(seen[1], Request::Copy(shown.display().to_string()));
    // The menu of a row acts on that row, not on the mark.
    menu_entry(handle, "largest-files-row-0", 0, cx);
    let seen: Vec<Request> = requests(&port);
    let first = label(handle, "largest-files-row-0", cx).expect("first row");
    match seen.as_slice() {
        [Request::Show(path)] => {
            let name: String = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(first.contains(&name), "{first} / {name}");
        }
        other => panic!("{other:?}"),
    }
}

#[gpui_kit::test]
fn a_unit_of_an_inspection_and_a_target_of_a_plan_have_the_row_actions(cx: &mut TestAppContext) {
    const PROJECT: &str = "project.dependency-directory";
    let port: Arc<RecordingDesktop> = Arc::new(RecordingDesktop::default());
    let handle = open(Screen::Storage, port.clone(), cx);
    let unit_id: String = format!("cleanup-unit-{PROJECT}-0");
    let unit = label(handle, &unit_id, cx).expect("unit");
    menu_entry(handle, &unit_id, 0, cx);
    let unit_path: &str = unit.split(": ").next().unwrap();
    assert_eq!(requests(&port), [Request::Show(PathBuf::from(unit_path))]);

    click(handle, &format!("cleanup-plan-{PROJECT}"), cx);
    let target = label(handle, "confirm-target-0", cx).expect("plan target");
    menu_entry(handle, "confirm-target-0", 1, cx);
    let target_path: &str = target.split(": ").next().unwrap();
    assert_eq!(requests(&port), [Request::Copy(target_path.to_owned())]);
}

#[gpui_kit::test]
fn a_file_target_in_history_has_the_row_actions(cx: &mut TestAppContext) {
    let port: Arc<RecordingDesktop> = Arc::new(RecordingDesktop::default());
    let handle = open(Screen::History, port.clone(), cx);
    click(handle, "history-details-op_fixture_0000", cx);
    let target = label(handle, "history-detail-target-0", cx).expect("target");
    let expected: &str = "/Users/fixture/Downloads/fixture_0000/entry-1.zip";
    assert!(target.ends_with(expected), "{target}");
    menu_entry(handle, "history-detail-target-0", 0, cx);
    assert_eq!(requests(&port), [Request::Show(PathBuf::from(expected))]);
}

#[gpui_kit::test]
fn a_refused_action_shows_the_reason_in_a_toast(cx: &mut TestAppContext) {
    let handle = open(Screen::Storage, Arc::new(RefusingDesktop), cx);
    scan_storage(handle, cx);
    menu_entry(handle, "largest-files-row-0", 0, cx);
    let last = cx.read(row_actions::last_row_action).expect("last action");
    assert_eq!(last.action, row_actions::RowAction::ShowInFinder);
    let toast: String = last.toast.expect_err("a refusal");
    assert!(
        toast.starts_with("Finder did not show the item:"),
        "{toast}"
    );
    assert!(toast.contains("is no longer there"), "{toast}");
    menu_entry(handle, "largest-files-row-0", 1, cx);
    let toast: String = cx
        .read(row_actions::last_row_action)
        .expect("last action")
        .toast
        .expect_err("a refusal");
    assert!(toast.starts_with("The path was not copied:"), "{toast}");
}

/// `CLN-14`: "Exclude" in the row menu of a segment of the Storage chart
/// adds the path of the segment to the exclusions, through the action of
/// the "Exclude" control of a unit of an inspection.
#[gpui_kit::test]
fn exclude_in_the_row_menu_of_a_segment_adds_its_path(cx: &mut TestAppContext) {
    use svalnir_gui::actions::{ActionState, Slot};

    let port: Arc<RecordingDesktop> = Arc::new(RecordingDesktop::default());
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    cx.update(row_actions::bind_keys);
    cx.update(|cx| install_desktop_port(port.clone(), cx));
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(3200.0))),
            Arc::new(FixtureSource::new(FixtureScenario::Healthy)),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    press(handle, &format!("cmd-{}", Screen::Storage.index() + 1), cx);
    scan_storage(handle, cx);
    // The path of the row, from "Copy path".
    menu_entry(handle, "storage-legend-row-0", 1, cx);
    let copied: Vec<Request> = requests(&port);
    let [Request::Copy(path)] = copied.as_slice() else {
        panic!("one copy request: {copied:?}");
    };
    let path: String = path.clone();
    // The entry after the separator.
    menu_entry(handle, "storage-legend-row-0", 2, cx);
    assert!(
        requests(&port).is_empty(),
        "Exclude is not a desktop action"
    );
    let state: Option<ActionState> = cx.update(|cx| {
        view.read(cx)
            .model()
            .read(cx)
            .actions
            .state(&Slot::Exclusion(path.clone()))
            .cloned()
    });
    assert!(
        matches!(state, Some(ActionState::Accepted { .. })),
        "{state:?}"
    );
    assert!(
        label(handle, "storage-exclusion-state", cx).is_some(),
        "the state line of the exclusion is below the chart"
    );
}
