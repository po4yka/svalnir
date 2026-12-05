#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Entity, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use svalnir_gui::{
    app::open_main_window,
    data::{
        fixture::{FixtureScenario, FixtureSource},
        model::{ScanState, ScanSummary},
        store::AppModel,
    },
    platform::{PreviewPort, install_preview_port, preview_check},
    shell::nav::{self, Screen},
    ui::row_actions::{self, RowAction},
};

#[derive(Debug, Default)]
struct RecordingPanel(Mutex<Vec<PathBuf>>);

impl PreviewPort for RecordingPanel {
    fn preview(&self, path: &Path) -> Result<(), String> {
        self.0.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

struct Window<'a> {
    handle: AnyWindowHandle,
    model: Entity<AppModel>,
    cx: &'a mut TestAppContext,
}

fn open(port: Arc<RecordingPanel>, cx: &mut TestAppContext) -> Window<'_> {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    cx.update(row_actions::bind_keys);
    cx.update(|cx| install_preview_port(port, cx));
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
    let model: Entity<AppModel> = cx.update(|cx| view.read(cx).model().clone());
    let mut window = Window { handle, model, cx };
    press(&mut window, &format!("cmd-{}", Screen::Storage.index() + 1));
    click(&mut window, "scan-start");
    window
}

fn summary(window: &Window<'_>) -> Arc<ScanSummary> {
    match window.cx.read(|cx| window.model.read(cx).scan.clone()) {
        ScanState::Done(summary) => Some(summary),
        _ => None,
    }
    .expect("the scan is done")
}

fn label(window: &mut Window<'_>, id: &str) -> Option<String> {
    let mut found: Option<String> = None;
    window
        .cx
        .update_window(window.handle, |_, w, cx| {
            w.render_frame(cx);
            found = w
                .try_find(id.to_owned())
                .map(|node| node.label().unwrap_or_default().to_owned());
        })
        .unwrap();
    found
}

fn click(window: &mut Window<'_>, id: &str) {
    window
        .cx
        .update_window(window.handle, |_, w, cx| {
            w.render_frame(cx);
            w.click(id.to_owned(), cx);
        })
        .unwrap();
    window.cx.run_until_parked();
}

fn press(window: &mut Window<'_>, key: &str) {
    window
        .cx
        .update_window(window.handle, |_, w, cx| w.press(key, cx))
        .unwrap();
    window.cx.run_until_parked();
}

fn menu_entry(window: &mut Window<'_>, id: &str, entry: usize) {
    window
        .cx
        .update_window(window.handle, |_, w, cx| {
            w.render_frame(cx);
            w.right_click(id.to_owned(), cx);
        })
        .unwrap();
    window.cx.run_until_parked();
    for _ in 0..=entry {
        press(window, "down");
    }
    press(window, "enter");
}

fn taken(port: &RecordingPanel) -> Vec<PathBuf> {
    std::mem::take(&mut *port.0.lock().unwrap())
}

#[gpui_kit::test]
fn the_key_previews_the_marked_file_of_the_largest_files(cx: &mut TestAppContext) {
    let port: Arc<RecordingPanel> = Arc::new(RecordingPanel::default());
    let mut window: Window<'_> = open(port.clone(), cx);
    let files: Vec<PathBuf> = summary(&window)
        .largest_files
        .iter()
        .map(|item| item.path.clone())
        .collect();
    assert!(files.len() > 1, "{files:?}");

    press(&mut window, row_actions::PREVIEW_KEYS);
    assert_eq!(taken(&port), Vec::<PathBuf>::new());

    click(&mut window, "largest-files-row-0");
    press(&mut window, "down");
    press(&mut window, row_actions::PREVIEW_KEYS);
    assert_eq!(taken(&port), [files[1].clone()]);
    let last = window
        .cx
        .read(row_actions::last_row_action)
        .expect("last action");
    assert_eq!(last.action, RowAction::Preview);
    assert_eq!(last.toast, Ok(String::new()));

    click(&mut window, "largest-directories-row-0");
    press(&mut window, row_actions::PREVIEW_KEYS);
    assert_eq!(taken(&port), Vec::<PathBuf>::new());
}

#[gpui_kit::test]
fn only_a_file_row_has_preview_in_its_row_menu(cx: &mut TestAppContext) {
    let port: Arc<RecordingPanel> = Arc::new(RecordingPanel::default());
    let mut window: Window<'_> = open(port.clone(), cx);
    let first: PathBuf = summary(&window).largest_files[0].path.clone();
    menu_entry(&mut window, "largest-files-row-0", 2);
    assert_eq!(taken(&port), [first]);
    menu_entry(&mut window, "largest-directories-row-0", 2);
    assert_eq!(taken(&port), Vec::<PathBuf>::new());
}

#[gpui_kit::test]
fn the_key_previews_a_file_row_of_the_folder_table_and_not_a_folder_row(cx: &mut TestAppContext) {
    let port: Arc<RecordingPanel> = Arc::new(RecordingPanel::default());
    let mut window: Window<'_> = open(port.clone(), cx);
    let children = summary(&window).children.clone();
    let mut file: Option<(usize, PathBuf)> = None;
    let mut folder: Option<usize> = None;
    for position in 0..children.len() {
        let Some(row) = label(&mut window, &format!("folder-table-row-{position}")) else {
            break;
        };
        let Some(child) = children
            .iter()
            .find(|child| row.starts_with(&format!("{}:", child.name)))
        else {
            continue;
        };
        if child.group.is_some() {
            continue;
        }
        if child.is_directory {
            folder.get_or_insert(position);
        } else if file.is_none() {
            file = Some((position, child.path.clone()));
        }
    }
    let (file_row, file_path) = file.expect("a file row in the fixture folder table");
    let folder_row: usize = folder.expect("a folder row in the fixture folder table");

    click(&mut window, &format!("folder-table-row-{folder_row}"));
    press(&mut window, row_actions::PREVIEW_KEYS);
    assert_eq!(taken(&port), Vec::<PathBuf>::new());

    click(&mut window, &format!("folder-table-row-{file_row}"));
    press(&mut window, row_actions::PREVIEW_KEYS);
    assert_eq!(taken(&port), [file_path]);
}

#[test]
fn the_system_port_previews_only_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let file: PathBuf = dir.path().join("report.txt");
    std::fs::write(&file, b"text").unwrap();
    let link: PathBuf = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let root: PathBuf = dir.path().canonicalize().unwrap();
    assert_eq!(preview_check(&root.join("report.txt")), Ok(()));
    assert!(
        preview_check(&root)
            .unwrap_err()
            .contains("not a regular file")
    );
    assert!(
        preview_check(&root.join("link.txt"))
            .unwrap_err()
            .contains("not a regular file")
    );
    assert!(preview_check(&root.join("gone.txt")).is_err());
    assert!(preview_check(Path::new("report.txt")).is_err());
}
