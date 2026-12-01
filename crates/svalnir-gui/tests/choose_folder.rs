//! `STOR-10`: "Choose folder…" in Storage. The test platform answers the
//! path prompt of GPUI, and a preferences port in memory stands in for the
//! preferences of the client, so no test opens a dialog of the host or
//! writes its preferences.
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
use svalnir_agent::client::storage::FolderChoice;
use svalnir_gui::{
    app::open_main_window,
    data::{
        fixture::{FixtureScenario, FixtureSource},
        model::ScanState,
    },
    platform::{PreferencesPort, install_preferences_port},
    shell::{
        nav::{self, Screen},
        window::MainWindow,
    },
};

/// Preferences in memory.
#[derive(Debug, Default)]
struct MemoryPreferences(Mutex<Vec<PathBuf>>);

impl PreferencesPort for MemoryPreferences {
    fn recent_scan_roots(&self) -> Vec<PathBuf> {
        self.0.lock().unwrap().clone()
    }

    fn set_recent_scan_roots(&self, roots: &[PathBuf]) -> Result<(), String> {
        *self.0.lock().unwrap() = roots.to_vec();
        Ok(())
    }
}

fn open(
    preferences: Arc<MemoryPreferences>,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    cx.update(|cx| install_preferences_port(preferences, cx));
    // The choice of guarded folders is made and includes none of them.
    let source = FixtureSource::new(FixtureScenario::Healthy)
        .with_folder_choice(FolderChoice::Chosen(Vec::new()));
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(2400.0))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    let key: String = format!("cmd-{}", Screen::Storage.index() + 1);
    cx.update_window(handle, |_, window, cx| window.press(&key, cx))
        .unwrap();
    cx.run_until_parked();
    (handle, view)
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

fn scan_of(view: &Entity<MainWindow>, cx: &mut TestAppContext) -> ScanState {
    cx.read(|cx| view.read(cx).model().read(cx).scan.clone())
}

fn scanned_root(view: &Entity<MainWindow>, cx: &mut TestAppContext) -> Option<PathBuf> {
    match scan_of(view, cx) {
        ScanState::Running { root, .. } | ScanState::Failed { root, .. } => Some(root),
        ScanState::Done(summary) => Some(summary.root.clone()),
        ScanState::Idle => None,
    }
}

/// Clicks "Choose folder…" and answers the folder dialog with `path`.
fn choose(handle: AnyWindowHandle, path: &str, cx: &mut TestAppContext) {
    click(handle, "scan-choose-folder", cx);
    assert!(cx.did_prompt_for_paths(), "the folder dialog opened");
    let answer: PathBuf = PathBuf::from(path);
    cx.simulate_path_prompt_response(move |options| {
        assert!(options.directories && !options.files && !options.multiple);
        Some(vec![answer])
    });
    cx.run_until_parked();
}

#[gpui_kit::test]
fn a_chosen_folder_is_scanned_and_kept_in_the_preferences(cx: &mut TestAppContext) {
    let preferences: Arc<MemoryPreferences> = Arc::new(MemoryPreferences::default());
    let (handle, view) = open(preferences.clone(), cx);
    assert!(
        scanned_root(&view, cx).is_none(),
        "no scan before the choice"
    );
    choose(handle, "/Volumes/Projects/svalnir", cx);
    assert_eq!(
        scanned_root(&view, cx).as_deref(),
        Some(Path::new("/Volumes/Projects/svalnir"))
    );
    assert_eq!(
        *preferences.0.lock().unwrap(),
        [PathBuf::from("/Volumes/Projects/svalnir")]
    );
    // The breadcrumb starts at the chosen folder and keeps the control.
    assert_eq!(label(handle, "crumb-0", cx), Some("svalnir".to_owned()));
    assert!(label(handle, "scan-choose-folder", cx).is_some());
    assert!(label(handle, "scan-recent-folders", cx).is_some());
}

#[gpui_kit::test]
fn a_folder_in_a_left_out_guarded_folder_is_not_scanned(cx: &mut TestAppContext) {
    let preferences: Arc<MemoryPreferences> = Arc::new(MemoryPreferences::default());
    let (handle, view) = open(preferences.clone(), cx);
    // The case of the name does not matter, as on the startup volume.
    choose(handle, "/Users/fixture/documents/Taxes", cx);
    assert!(matches!(scan_of(&view, cx), ScanState::Idle));
    let problem = label(handle, "scan-choose-problem", cx).expect("problem line");
    assert!(problem.contains("in Documents"), "{problem}");
    assert!(problem.contains("leaves out"), "{problem}");
    assert!(preferences.0.lock().unwrap().is_empty());
    // A cancelled dialog changes nothing.
    click(handle, "scan-choose-folder", cx);
    cx.simulate_path_prompt_response(|_| None);
    cx.run_until_parked();
    assert!(matches!(scan_of(&view, cx), ScanState::Idle));
}

#[gpui_kit::test]
fn the_recent_folders_come_from_the_preferences(cx: &mut TestAppContext) {
    let preferences: Arc<MemoryPreferences> =
        Arc::new(MemoryPreferences(Mutex::new(vec![PathBuf::from(
            "/Volumes/Archive",
        )])));
    let (handle, view) = open(preferences, cx);
    click(handle, "scan-recent-folders", cx);
    cx.update_window(handle, |_, window, cx| window.press("down", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("enter", cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(
        scanned_root(&view, cx).as_deref(),
        Some(Path::new("/Volumes/Archive"))
    );
}
