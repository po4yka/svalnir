//! UI and model tests of the Storage screen.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::{path::Path, sync::Arc};
use svalnir_agent::scan::CancellationToken;
use svalnir_gui::{
    app::open_main_window,
    data::{
        DataSource,
        fixture::{FixtureScenario, FixtureSource},
        live::LiveSource,
        model::{ScanProgress, ScanState, ScanSummary},
        store::AppModel,
    },
    screens::storage::StorageScreen,
    shell::nav,
    viz::hover::{FocusTarget, request_launch_focus},
};

fn model_for(source: Arc<dyn DataSource>, cx: &mut TestAppContext) -> gpui_kit::Entity<AppModel> {
    let model = cx.new(|cx| AppModel::new(source, cx));
    cx.run_until_parked();
    model
}

fn open(scenario: FixtureScenario, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(720.0))),
            Arc::new(FixtureSource::new(scenario)),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    handle
}

#[gpui_kit::test]
fn fixture_scan_reaches_done_with_the_total(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = model_for(Arc::new(FixtureSource::new(FixtureScenario::Healthy)), cx);
    let root = cx
        .read(|cx| model.read(cx).default_scan_root())
        .expect("root");
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Idle
    ));
    model.update(cx, |model, cx| model.start_scan(&root, cx));
    cx.run_until_parked();
    let state = cx.read(|cx| model.read(cx).scan.clone());
    let ScanState::Done(summary) = state else {
        panic!("expected Done, got {state:?}")
    };
    assert!(
        summary
            .children
            .iter()
            .any(|child| child.name == "Pictures")
    );
    assert!(!summary.complete);
    assert_eq!(summary.gaps[0].count, 3);
    assert_eq!(summary.children.len(), 19);
    assert_eq!(
        summary.total_allocated,
        summary.children.iter().map(|c| c.allocated).sum::<u64>()
    );
    assert_eq!(
        summary.total_logical,
        summary.children.iter().map(|c| c.logical).sum::<u64>()
    );
    assert_eq!(summary.entries_examined, 120_000);
    assert!(summary.total_logical > summary.total_allocated);
    assert!(
        summary
            .children
            .iter()
            .all(|c| c.path == summary.root.join(&c.name))
    );
}

#[gpui_kit::test]
fn pressure_refuses_the_scan(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = model_for(Arc::new(FixtureSource::new(FixtureScenario::Pressure)), cx);
    model.update(cx, |model, cx| {
        model.start_scan(Path::new("/Users/fixture"), cx);
    });
    cx.run_until_parked();
    match cx.read(|cx| model.read(cx).scan.clone()) {
        ScanState::Failed { reason, .. } => {
            assert_eq!(
                reason,
                "A scan does not start while memory pressure is not normal."
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[gpui_kit::test]
fn a_scan_requested_while_loading_ends_in_the_pressure_refusal(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let source = Arc::new(FixtureSource::new(FixtureScenario::Pressure));
    let model = cx.new(|cx| AppModel::new(source, cx));
    model.update(cx, |model, cx| {
        model.start_scan(Path::new("/Users/fixture"), cx);
    });
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Idle
    ));
    cx.run_until_parked();
    match cx.read(|cx| model.read(cx).scan.clone()) {
        ScanState::Failed { reason, .. } => {
            assert_eq!(
                reason,
                "A scan does not start while memory pressure is not normal."
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[gpui_kit::test]
fn unavailable_shows_the_failure_reason(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = model_for(
        Arc::new(FixtureSource::new(FixtureScenario::Unavailable)),
        cx,
    );
    model.update(cx, |model, cx| {
        model.start_scan(Path::new("/Users/fixture"), cx);
    });
    cx.run_until_parked();
    match cx.read(|cx| model.read(cx).scan.clone()) {
        ScanState::Failed { reason, .. } => {
            assert_eq!(reason, "the scan root is not readable in this fixture");
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

fn label_of(handle: AnyWindowHandle, id: &'static str, cx: &mut TestAppContext) -> Option<String> {
    let mut label: Option<String> = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        label = window
            .try_find(id)
            .map(|node| node.label().unwrap_or_default().to_owned());
    })
    .unwrap();
    label
}

#[gpui_kit::test]
fn storage_screen_scan_button_runs_the_scan(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(
        label_of(handle, "screen-title", cx).as_deref(),
        Some("Storage")
    );
    assert!(label_of(handle, "scan-start", cx).is_some(), "scan button");
    cx.update_window(handle, |_, window, cx| window.click("scan-start", cx))
        .unwrap();
    cx.run_until_parked();
    let total = label_of(handle, "scan-total", cx).expect("total text");
    assert_eq!(total, "266.1");
    let scanned = label_of(handle, "storage-stat-scanned", cx).expect("scanned stat");
    assert!(scanned.starts_with("Scanned 266.1 "), "{scanned}");
    let unread = label_of(handle, "storage-stat-unread", cx).expect("unread stat");
    assert!(
        unread.starts_with("Not read ") && unread.ends_with("cause"),
        "{unread}"
    );
    assert!(label_of(handle, "storage-stat-free", cx).is_some());
    let row = label_of(handle, "storage-legend-row-0", cx).expect("first legend row");
    assert!(row.starts_with("Pictures: "), "row {row}");
    let allocated = label_of(handle, "scan-metric", cx).expect("caption");
    cx.update_window(handle, |_, window, cx| window.click("metric-logical", cx))
        .unwrap();
    cx.run_until_parked();
    let logical = label_of(handle, "scan-metric", cx).expect("caption");
    assert_ne!(allocated, logical);
    assert_eq!(logical, "Logical size");
}

/// A source whose scan fails below the root.
#[derive(Debug)]
struct SubfolderFails;

impl DataSource for SubfolderFails {
    fn host(&self) -> Result<svalnir_gui::data::model::HostSnapshot, String> {
        Err("none".to_owned())
    }
    fn agent(&self) -> svalnir_gui::data::model::AgentSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).agent()
    }
    fn service(&self) -> svalnir_gui::data::model::ServiceSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).service()
    }
    fn label(&self) -> &'static str {
        "subfolder-fails"
    }
    fn memory(&self) -> Result<svalnir_gui::data::records::MemorySnapshot, String> {
        FixtureSource::new(FixtureScenario::Healthy).memory()
    }
    fn processes(&self) -> Result<svalnir_gui::data::records::ProcessesSnapshot, String> {
        FixtureSource::new(FixtureScenario::Healthy).processes()
    }
    fn automation(&self) -> svalnir_gui::data::records::AutomationSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).automation()
    }
    fn controller(&self) -> svalnir_gui::data::records::ControllerSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).controller()
    }
    fn history(&self) -> svalnir_gui::data::records::HistorySnapshot {
        FixtureSource::new(FixtureScenario::Healthy).history()
    }
    fn diagnostics(&self) -> svalnir_gui::data::records::DiagnosticsSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).diagnostics()
    }
    fn scan(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String> {
        if root == Path::new("/root") {
            FixtureSource::new(FixtureScenario::Healthy).scan(root, cancel, progress)
        } else {
            Err("the folder is not readable".to_owned())
        }
    }
    fn default_scan_root(&self) -> Option<std::path::PathBuf> {
        Some(std::path::PathBuf::from("/root"))
    }
}

#[gpui_kit::test]
fn a_failed_scan_in_a_subfolder_has_a_way_back(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = model_for(Arc::new(SubfolderFails), cx);
    let screen = cx.new(|cx| StorageScreen::new(model.clone(), cx));
    screen.update(cx, |screen, cx| screen.pop_to(0, cx));
    cx.run_until_parked();
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Done(_)
    ));
    screen.update(cx, |screen, cx| screen.push("/root/sub".into(), cx));
    cx.run_until_parked();
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Failed { .. }
    ));
    // The breadcrumb action for the root level.
    screen.update(cx, |screen, cx| screen.pop_to(0, cx));
    cx.run_until_parked();
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Done(_)
    ));
}

#[test]
fn live_scan_measures_a_temporary_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("a.bin"), vec![1_u8; 3000]).unwrap();
    std::fs::write(dir.path().join("b.bin"), vec![1_u8; 1000]).unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("sub").join("c.bin"), vec![1_u8; 500]).unwrap();
    let source = LiveSource::new(None);
    let summary: ScanSummary = source
        .scan(dir.path(), &CancellationToken::new(), &|_: ScanProgress| {})
        .expect("scan");
    assert!(summary.complete);
    let size_of = |name: &str| {
        summary
            .children
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.logical)
    };
    assert_eq!(size_of("a.bin"), Some(3000));
    assert_eq!(size_of("b.bin"), Some(1000));
    assert_eq!(size_of("sub"), Some(500));
    assert_eq!(summary.children.len(), 3);
}

#[test]
fn live_scan_counts_a_nested_directory_once_in_its_top_level_ancestor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let deep = dir.path().join("top").join("mid");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(dir.path().join("top").join("t.bin"), vec![1_u8; 100]).unwrap();
    std::fs::write(deep.join("d.bin"), vec![1_u8; 700]).unwrap();
    let summary: ScanSummary = LiveSource::new(None)
        .scan(dir.path(), &CancellationToken::new(), &|_: ScanProgress| {})
        .expect("scan");
    assert_eq!(summary.children.len(), 1);
    assert_eq!(summary.children[0].name, "top");
    assert_eq!(summary.children[0].logical, 800);
    assert_eq!(summary.total_logical, 800);
}

#[cfg(unix)]
#[test]
fn live_scan_through_a_symlinked_root_has_children() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("a.bin"), vec![1_u8; 300]).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let summary: ScanSummary = LiveSource::new(None)
        .scan(&link, &CancellationToken::new(), &|_: ScanProgress| {})
        .expect("scan");
    assert_eq!(summary.children.len(), 1);
    assert_eq!(summary.children[0].logical, 300);
    assert_eq!(summary.children[0].path, link.join("a.bin"));
}

#[cfg(unix)]
#[test]
fn live_scan_keeps_two_names_that_are_not_utf8_apart() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
    let dir = tempfile::tempdir().expect("tempdir");
    let first = dir.path().join(OsStr::from_bytes(b"a\xFF"));
    let second = dir.path().join(OsStr::from_bytes(b"a\xFE"));
    for path in [&first, &second] {
        if let Err(error) = std::fs::create_dir(path) {
            eprintln!("skipped: the file system refuses the name: {error}");
            return;
        }
    }
    std::fs::write(first.join("x"), vec![1_u8; 100]).unwrap();
    std::fs::write(second.join("y"), vec![1_u8; 250]).unwrap();
    let summary: ScanSummary = LiveSource::new(None)
        .scan(dir.path(), &CancellationToken::new(), &|_: ScanProgress| {})
        .expect("scan");
    assert_eq!(summary.children.len(), 2);
    let find = |path: &Path| summary.children.iter().find(|c| c.path == path);
    assert_eq!(find(&first).map(|c| c.logical), Some(100));
    assert_eq!(find(&second).map(|c| c.logical), Some(250));
}

/// A source whose scan waits for the token.
#[derive(Debug)]
struct WaitingSource;

impl DataSource for WaitingSource {
    fn host(&self) -> Result<svalnir_gui::data::model::HostSnapshot, String> {
        Err("none".to_owned())
    }
    fn agent(&self) -> svalnir_gui::data::model::AgentSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).agent()
    }
    fn service(&self) -> svalnir_gui::data::model::ServiceSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).service()
    }
    fn label(&self) -> &'static str {
        "waiting"
    }
    fn memory(&self) -> Result<svalnir_gui::data::records::MemorySnapshot, String> {
        FixtureSource::new(FixtureScenario::Healthy).memory()
    }
    fn processes(&self) -> Result<svalnir_gui::data::records::ProcessesSnapshot, String> {
        FixtureSource::new(FixtureScenario::Healthy).processes()
    }
    fn automation(&self) -> svalnir_gui::data::records::AutomationSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).automation()
    }
    fn controller(&self) -> svalnir_gui::data::records::ControllerSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).controller()
    }
    fn history(&self) -> svalnir_gui::data::records::HistorySnapshot {
        FixtureSource::new(FixtureScenario::Healthy).history()
    }
    fn diagnostics(&self) -> svalnir_gui::data::records::DiagnosticsSnapshot {
        FixtureSource::new(FixtureScenario::Healthy).diagnostics()
    }
    fn scan(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        _progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String> {
        while !cancel.is_cancelled() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut summary = FixtureSource::new(FixtureScenario::Healthy)
            .scan(root, cancel, &|_| {})
            .expect("fixture");
        summary.ended = svalnir_gui::data::model::ScanEnd::Cancelled;
        summary.complete = false;
        Ok(summary)
    }
    fn default_scan_root(&self) -> Option<std::path::PathBuf> {
        None
    }
}

#[gpui_kit::test]
fn cancel_ends_the_scan_as_cancelled(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = model_for(Arc::new(WaitingSource), cx);
    model.update(cx, |model, cx| model.start_scan(Path::new("/x"), cx));
    assert!(matches!(
        cx.read(|cx| model.read(cx).scan.clone()),
        ScanState::Running { .. }
    ));
    model.update(cx, |model, _| model.cancel_scan());
    cx.executor().allow_parking();
    for _ in 0..200 {
        cx.run_until_parked();
        if matches!(
            cx.read(|cx| model.read(cx).scan.clone()),
            ScanState::Done(_)
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    match cx.read(|cx| model.read(cx).scan.clone()) {
        ScanState::Done(summary) => {
            assert_eq!(summary.ended, svalnir_gui::data::model::ScanEnd::Cancelled);
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

#[test]
fn the_fixture_scan_publishes_growing_children_before_done() {
    use std::cell::RefCell;
    let seen: RefCell<Vec<ScanProgress>> = RefCell::new(Vec::new());
    let source = FixtureSource::new(FixtureScenario::Healthy);
    let summary = source
        .scan(Path::new("/root"), &CancellationToken::new(), &|p| {
            seen.borrow_mut().push(p);
        })
        .expect("scan");
    let seen = seen.into_inner();
    assert_eq!(seen.len(), 12);
    assert!(seen.iter().all(|p| !p.children.is_empty()));
    assert!(seen.windows(2).all(|w| {
        w[0].allocated <= w[1].allocated
            && w[1].children.len() >= w[0].children.len()
            && w[1]
                .children
                .iter()
                .zip(&w[0].children)
                .all(|(a, b)| a.name == b.name)
    }));
    assert!(seen.iter().all(|p| p.children.len() <= 32));
    assert!(seen[11].allocated <= summary.total_allocated);
}

fn done_screen(
    reduce: bool,
    cx: &mut TestAppContext,
) -> (
    gpui_kit::Entity<StorageScreen>,
    std::rc::Rc<std::cell::Cell<std::time::Duration>>,
    gpui_kit::VisualTestContext,
) {
    cx.update(gpui_kit::init);
    cx.update(|cx| cx.set_reduce_motion(reduce));
    let model = model_for(Arc::new(FixtureSource::new(FixtureScenario::Healthy)), cx);
    let (screen, vcx) = cx.add_window_view(|_, cx| StorageScreen::new(model.clone(), cx));
    let mut vcx = vcx.clone();
    let base = std::time::Instant::now();
    let offset = std::rc::Rc::new(std::cell::Cell::new(std::time::Duration::ZERO));
    let read = std::rc::Rc::clone(&offset);
    screen.update(&mut vcx, |screen, _| {
        screen.set_clock(svalnir_gui::screens::storage::Clock::new(move || {
            base + read.get()
        }));
    });
    screen.update(&mut vcx, |screen, cx| screen.pop_to(0, cx));
    vcx.run_until_parked();
    (screen, offset, vcx)
}

#[gpui_kit::test]
fn reduce_motion_fills_the_chart_at_once(cx: &mut TestAppContext) {
    let (screen, _offset, vcx) = done_screen(true, cx);
    assert!((screen.read_with(&vcx, |s, _| s.chart_fill()) - 1.0).abs() < f32::EPSILON);
    vcx.run_until_parked();
}

#[gpui_kit::test]
fn the_chart_fills_in_over_time_and_ends_at_one(cx: &mut TestAppContext) {
    let (screen, offset, mut vcx) = done_screen(false, cx);
    assert!(screen.read_with(&vcx, |s, _| s.chart_fill()) < 1.0);
    offset.set(std::time::Duration::from_secs(2));
    screen.update(&mut vcx, |_, cx| cx.notify());
    vcx.run_until_parked();
    assert!((screen.read_with(&vcx, |s, _| s.chart_fill()) - 1.0).abs() < f32::EPSILON);
}

#[gpui_kit::test]
fn enter_on_the_focused_scan_button_runs_the_scan(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    // Tab moves the focus through the stops. The sidebar has stops before
    // the content, so the test waits for the scan button to hold the focus.
    for _ in 0..12 {
        let mut focused: bool = false;
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            focused = window
                .try_find("scan-start")
                .is_some_and(|node| node.focused() == Some(true));
        })
        .unwrap();
        if focused {
            break;
        }
        cx.update_window(handle, |_, window, cx| window.press("tab", cx))
            .unwrap();
    }
    cx.update_window(handle, |_, window, cx| window.press("enter", cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(label_of(handle, "scan-total", cx).as_deref(), Some("266.1"));
}

#[gpui_kit::test]
fn arrow_keys_on_the_layout_control_change_the_layout(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.click("scan-start", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.click("layout-band", cx))
        .unwrap();
    cx.run_until_parked();
    let chart = label_of(handle, "storage-band", cx).expect("chart");
    assert!(chart.starts_with("Band layout"), "{chart}");
    cx.update_window(handle, |_, window, cx| window.press("right", cx))
        .unwrap();
    cx.run_until_parked();
    let chart = label_of(handle, "storage-band", cx).expect("chart");
    assert!(chart.starts_with("Columns layout"), "{chart}");
    cx.update_window(handle, |_, window, cx| window.press("left", cx))
        .unwrap();
    cx.run_until_parked();
    let chart = label_of(handle, "storage-band", cx).expect("chart");
    assert!(chart.starts_with("Band layout"), "{chart}");
}

#[gpui_kit::test]
fn the_ring_layout_can_be_selected_and_has_a_label(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.click("scan-start", cx))
        .unwrap();
    cx.run_until_parked();
    assert!(
        label_of(handle, "layout-ring", cx).is_some(),
        "the Ring option exists"
    );
    cx.update_window(handle, |_, window, cx| window.click("layout-ring", cx))
        .unwrap();
    cx.run_until_parked();
    let chart = label_of(handle, "storage-band", cx).expect("ring chart label");
    assert!(chart.starts_with("Ring layout, breakdown of"), "{chart}");
    assert!(chart.contains("Pictures: "), "{chart}");
    let legend = label_of(handle, "storage-legend-row-0", cx).expect("same legend");
    assert!(legend.starts_with("Pictures: "), "{legend}");
    let scale = label_of(handle, "storage-band-scale", cx).expect("scale");
    assert!(scale.starts_with("1 step = "), "{scale}");
}

fn click(handle: AnyWindowHandle, id: &'static str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| window.click(id, cx))
        .unwrap();
    cx.run_until_parked();
}

fn open_storage_scanned(cx: &mut TestAppContext) -> AnyWindowHandle {
    let handle = open(FixtureScenario::Healthy, cx);
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    click(handle, "scan-start", cx);
    handle
}

#[gpui_kit::test]
fn the_density_key_and_the_dense_text_show_after_a_scan(cx: &mut TestAppContext) {
    let handle = open_storage_scanned(cx);
    let key = label_of(handle, "storage-density-key", cx).expect("density key");
    assert_eq!(key, "Lit cells: allocated size \u{f7} logical size");
    // Library has a density of 80%, Developer 55%; Pictures fills its size.
    assert_eq!(
        label_of(handle, "storage-legend-row-1-density", cx).as_deref(),
        Some("80% dense")
    );
    assert_eq!(
        label_of(handle, "storage-legend-row-2-density", cx).as_deref(),
        Some("55% dense")
    );
    assert!(label_of(handle, "storage-legend-row-0-density", cx).is_none());
    let row = label_of(handle, "storage-legend-row-1", cx).expect("row");
    assert!(row.contains("80% dense"), "{row}");
    // No ghost after one scan.
    assert!(label_of(handle, "storage-ghost-caption", cx).is_none());
    assert!(label_of(handle, "storage-legend-row-2-delta", cx).is_none());
}

#[gpui_kit::test]
fn a_second_scan_shows_the_changes_against_the_first(cx: &mut TestAppContext) {
    // `--rescan`: the model starts a second scan when the first has a result.
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(720.0))),
            Arc::new(FixtureSource::new(FixtureScenario::Healthy).with_complete_scans()),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    let model = cx.read(|cx| view.read(cx).model().clone());
    let root = cx
        .read(|cx| model.read(cx).default_scan_root())
        .expect("root");
    model.update(cx, |model, cx| {
        model.set_rescan_once(true);
        model.start_scan(&root, cx);
    });
    cx.run_until_parked();
    let mut deltas: Vec<String> = Vec::new();
    for index in 0..8 {
        let id: &'static str =
            Box::leak(format!("storage-legend-row-{index}-delta").into_boxed_str());
        if let Some(text) = label_of(handle, id, cx) {
            deltas.push(text);
        }
    }
    assert!(deltas.contains(&"+2.1 GB".to_owned()), "{deltas:?}");
    assert!(
        deltas.contains(&"\u{2212}800.0 MB".to_owned()),
        "{deltas:?}"
    );
    assert!(deltas.contains(&"new".to_owned()), "{deltas:?}");
    let gone = label_of(handle, "storage-ghost-gone", cx).expect("gone line");
    assert_eq!(gone, "Not in this scan: .Trash (14.1 GB)");
    let caption = label_of(handle, "storage-ghost-caption", cx).expect("caption");
    assert!(
        caption.starts_with("Compared with the scan of "),
        "{caption}"
    );
    assert!(caption.ends_with(" UTC"), "{caption}");
    let mut texts: Vec<String> = deltas;
    texts.push(gone);
    texts.push(caption);
    for index in 0..8 {
        let id: &'static str = Box::leak(format!("storage-legend-row-{index}").into_boxed_str());
        texts.extend(label_of(handle, id, cx));
    }
    texts.extend(label_of(handle, "storage-band", cx));
    for text in texts {
        let lower = text.to_lowercase();
        assert!(
            !lower.contains("freed") && !lower.contains("reclaimed"),
            "{text}"
        );
    }
}

fn press(handle: AnyWindowHandle, key: &'static str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| window.press(key, cx))
        .unwrap();
    cx.run_until_parked();
}

fn bounds_of(
    handle: AnyWindowHandle,
    id: &'static str,
    cx: &mut TestAppContext,
) -> Option<Bounds<gpui_kit::Pixels>> {
    let mut found = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        found = window.try_find(id).map(|node| node.bounds());
    })
    .unwrap();
    found
}

/// Opens Storage with a launch request for the folders chart and scans.
fn scanned(layout: Option<&'static str>, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(|cx| request_launch_focus(FocusTarget::Folders, cx));
    let handle = open(FixtureScenario::Healthy, cx);
    press(handle, "cmd-2", cx);
    // No scan yet: the request waits, and parking ends.
    assert!(label_of(handle, "storage-band-tip", cx).is_none());
    cx.update_window(handle, |_, window, cx| window.click("scan-start", cx))
        .unwrap();
    cx.run_until_parked();
    if let Some(id) = layout {
        cx.update_window(handle, |_, window, cx| window.click(id, cx))
            .unwrap();
        cx.run_until_parked();
    }
    handle
}

fn assert_first_folder_card(card: &str) {
    assert!(card.starts_with("Pictures, "), "{card}");
    assert!(card.contains('%'), "{card}");
    assert!(card.contains("Allocated: "), "{card}");
    assert!(card.contains('/'), "the path note: {card}");
}

#[gpui_kit::test]
fn the_tiles_card_follows_the_arrow_keys_to_the_free_region(cx: &mut TestAppContext) {
    let handle = scanned(None, cx);
    let card = label_of(handle, "storage-band-tip", cx).expect("card of the first folder");
    assert_first_folder_card(&card);
    let first_legend = label_of(handle, "storage-legend-row-0", cx).expect("legend row");
    assert!(first_legend.starts_with("Pictures: "), "{first_legend}");
    let mut free: Option<String> = None;
    for _ in 0..40 {
        press(handle, "right", cx);
        let card = label_of(handle, "storage-band-tip", cx).expect("card");
        if card.contains("Free space of the volume") {
            free = Some(card);
            break;
        }
    }
    let free = free.expect("an arrow key reaches the free region");
    assert!(free.contains('%'), "{free}");
    press(handle, "escape", cx);
    assert!(label_of(handle, "storage-band-tip", cx).is_none());
}

#[gpui_kit::test]
fn the_ring_card_shows_the_first_segment(cx: &mut TestAppContext) {
    let handle = scanned(None, cx);
    cx.update_window(handle, |_, window, cx| window.click("layout-ring", cx))
        .unwrap();
    cx.run_until_parked();
    // The ring has no launch request now: Tab to the ring, then Home.
    let mut found: Option<String> = None;
    for _ in 0..12 {
        press(handle, "tab", cx);
        press(handle, "home", cx);
        found = label_of(handle, "storage-band-tip", cx);
        if found.is_some() {
            break;
        }
    }
    let card = found.expect("ring card");
    assert_first_folder_card(&card);
    press(handle, "right", cx);
    let next = label_of(handle, "storage-band-tip", cx).expect("next card");
    assert_ne!(next, card);
}

#[gpui_kit::test]
fn the_storage_card_sits_in_the_window_near_the_chart(cx: &mut TestAppContext) {
    let handle = scanned(None, cx);
    let window = Bounds::new(Point::default(), size(px(1120.0), px(720.0)));
    let card = bounds_of(handle, "storage-band-tip", cx).expect("card bounds");
    let chart = bounds_of(handle, "storage-band", cx).expect("chart bounds");
    assert!(card.origin.x >= window.origin.x && card.origin.y >= window.origin.y);
    assert!(card.right() <= window.right() && card.bottom() <= window.bottom());
    assert!(
        card.origin.x >= chart.origin.x - px(16.0),
        "{card:?} {chart:?}"
    );
    assert!(
        card.origin.y >= chart.origin.y - px(16.0),
        "{card:?} {chart:?}"
    );
    assert!(
        card.bottom() <= chart.bottom() + px(300.0),
        "{card:?} {chart:?}"
    );
}

#[gpui_kit::test]
fn the_card_of_a_folder_shows_its_density(cx: &mut TestAppContext) {
    let handle = scanned(None, cx);
    press(handle, "right", cx);
    let card = label_of(handle, "storage-band-tip", cx).expect("card of the second folder");
    assert!(card.contains("Density: 80%"), "{card}");
}

fn folder_changes(source: FixtureSource, cx: &mut TestAppContext) -> Vec<String> {
    cx.update(|cx| request_launch_focus(FocusTarget::Folders, cx));
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(720.0))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    press(handle, "cmd-2", cx);
    let model = cx.read(|cx| view.read(cx).model().clone());
    let root = cx
        .read(|cx| model.read(cx).default_scan_root())
        .expect("root");
    model.update(cx, |model, cx| {
        model.set_rescan_once(true);
        model.start_scan(&root, cx);
    });
    cx.run_until_parked();
    let mut changes: Vec<String> = Vec::new();
    let mut cards = 0;
    for _ in 0..8 {
        if let Some(card) = label_of(handle, "storage-band-tip", cx) {
            cards += 1;
            if let Some(text) = card.split("Change: ").nth(1) {
                changes.push(text.split(". ").next().unwrap_or_default().to_owned());
            }
        }
        press(handle, "right", cx);
    }
    assert!(cards > 0, "no folder card was visible");
    changes
}

#[gpui_kit::test]
fn the_card_of_a_changed_folder_shows_the_signed_difference(cx: &mut TestAppContext) {
    let source = FixtureSource::new(FixtureScenario::Healthy).with_complete_scans();
    let changes = folder_changes(source, cx);
    assert!(changes.contains(&"+2.1 GB".to_owned()), "{changes:?}");
}

#[gpui_kit::test]
fn the_card_omits_changes_when_both_scans_have_gaps(cx: &mut TestAppContext) {
    let changes = folder_changes(FixtureSource::new(FixtureScenario::Healthy), cx);
    assert_eq!(changes, Vec::<String>::new());
}

#[gpui_kit::test]
fn the_category_grouping_shows_the_categories_in_list_order(cx: &mut TestAppContext) {
    let handle = open_storage_scanned(cx);
    click(handle, "grouping-categories", cx);
    let chart = label_of(handle, "storage-band", cx).expect("category chart");
    assert!(chart.contains("Applications: "), "{chart}");
    // The legend follows the order of the category list, not the size.
    let first = label_of(handle, "storage-legend-row-0", cx).expect("row 0");
    assert!(first.starts_with("Applications: "), "{first}");
    let second = label_of(handle, "storage-legend-row-1", cx).expect("row 1");
    assert!(second.starts_with("Developer data: "), "{second}");
    // A category is not a folder: no density text and no folder to open.
    assert!(label_of(handle, "storage-legend-row-1-density", cx).is_none());
    click(handle, "grouping-folders", cx);
    let folders = label_of(handle, "storage-legend-row-0", cx).expect("folder row");
    assert!(folders.starts_with("Pictures: "), "{folders}");
}

#[gpui_kit::test]
fn the_largest_items_list_files_and_folders_and_the_keys_reach_each_row(cx: &mut TestAppContext) {
    // A tall window, so that the card of the lists is painted.
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(3000.0))),
            Arc::new(FixtureSource::new(FixtureScenario::Healthy)),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    assert!(label_of(handle, "largest-idle", cx).is_some());
    click(handle, "scan-start", cx);
    let file = label_of(handle, "largest-files-row-0", cx).expect("file row");
    assert!(
        file.starts_with("Ventura.vmwarevm, in /Users/fixture/Virtual Machines.localized,"),
        "{file}"
    );
    assert!(
        file.contains("virtual_machine, Virtual machine, modified "),
        "{file}"
    );
    let folder = label_of(handle, "largest-directories-row-0", cx).expect("folder row");
    assert!(folder.starts_with("CoreSimulator, in "), "{folder}");
    assert!(label_of(handle, "largest-directories-row-5", cx).is_some());
    // A click focuses the list and marks the row; the arrow keys, Home,
    // and End then reach each row. (Tab into the list is not checked: the
    // test window does not move the focus into it.)
    click(handle, "largest-files-row-0", cx);
    let first = label_of(handle, "largest-files", cx).unwrap();
    assert!(first.contains("Marked: Ventura.vmwarevm."), "{first}");
    press(handle, "down", cx);
    let second = label_of(handle, "largest-files", cx).unwrap();
    assert!(second.contains("Marked: talk-2026.mov."), "{second}");
    press(handle, "end", cx);
    let last = label_of(handle, "largest-files", cx).unwrap();
    assert!(last.contains("Marked: dataset.parquet."), "{last}");
    press(handle, "home", cx);
    let home = label_of(handle, "largest-files", cx).unwrap();
    assert!(home.contains("Marked: Ventura.vmwarevm."), "{home}");
}

fn open_source(source: FixtureSource, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(1400.0))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    handle
}

/// `ACC-04`: with no choice in effect, the first scan of the home folder
/// waits for the step; the saved choice applies to the scan that follows
/// and to the next one.
#[gpui_kit::test]
fn the_first_scan_of_the_home_folder_asks_for_the_guarded_folders(cx: &mut TestAppContext) {
    use svalnir_agent::client::storage::FolderChoice;
    use svalnir_core::config::GuardedFolder;
    let source =
        FixtureSource::new(FixtureScenario::Healthy).with_folder_choice(FolderChoice::NotChosen);
    let handle = open_source(source, cx);
    assert!(label_of(handle, "folder-step", cx).is_some());
    assert!(label_of(handle, "scan-start", cx).is_none());
    click(handle, "folder-documents", cx);
    click(handle, "folder-step-save", cx);
    let state = label_of(handle, "folder-choice-state", cx).expect("state line");
    assert!(state.starts_with("Accepted: "), "{state}");
    assert!(
        state.contains("Save the choice of folders is accepted."),
        "{state}"
    );
    // The scan started with the choice and ended.
    assert!(label_of(handle, "scan-total", cx).is_some());
    // The next view of the idle state names the stored choice.
    let source = FixtureSource::new(FixtureScenario::Healthy)
        .with_folder_choice(FolderChoice::Chosen(vec![GuardedFolder::Documents]));
    let handle = open_source(source, cx);
    assert!(label_of(handle, "folder-step", cx).is_none());
    assert_eq!(
        label_of(handle, "folder-choice", cx).as_deref(),
        Some("Guarded folders: the scan opens Documents and leaves out Desktop, Downloads.")
    );
    assert!(label_of(handle, "scan-start", cx).is_some());
}

/// A settings port that records each pane and opens nothing.
#[derive(Debug, Default)]
struct RecordingSettings(std::sync::Mutex<Vec<svalnir_gui::platform::SettingsPane>>);

impl svalnir_gui::platform::SettingsPort for RecordingSettings {
    fn open(&self, pane: svalnir_gui::platform::SettingsPane) -> Result<(), String> {
        self.0.lock().unwrap().push(pane);
        Ok(())
    }
}

/// A settings port of a system that does not open the pane.
#[derive(Debug, Default)]
struct RefusingSettings;

impl svalnir_gui::platform::SettingsPort for RefusingSettings {
    fn open(&self, _pane: svalnir_gui::platform::SettingsPane) -> Result<(), String> {
        Err("the system did not open System Settings".to_owned())
    }
}

/// `ACC-03`, Storage part: a scan with regions that need Full Disk Access
/// has the control of Diagnostics, which opens only the fixed pane.
#[gpui_kit::test]
fn a_scan_with_regions_that_need_full_disk_access_opens_the_settings_pane(cx: &mut TestAppContext) {
    let port: Arc<RecordingSettings> = Arc::new(RecordingSettings::default());
    let shared: Arc<dyn svalnir_gui::platform::SettingsPort> = port.clone();
    cx.update(|cx| svalnir_gui::platform::install_settings_port(shared, cx));
    // A scan with no such region has no control.
    let plain = open_source(FixtureSource::new(FixtureScenario::Healthy), cx);
    click(plain, "scan-start", cx);
    assert!(label_of(plain, "scan-open-settings", cx).is_none());
    let handle = open_source(
        FixtureSource::new(FixtureScenario::Healthy).with_consent_denied(true),
        cx,
    );
    click(handle, "scan-start", cx);
    let note = label_of(handle, "scan-settings-note", cx).expect("note");
    assert!(note.contains("Full Disk Access"), "{note}");
    assert!(note.contains("changes no permission"), "{note}");
    click(handle, "scan-open-settings", cx);
    assert_eq!(
        *port.0.lock().unwrap(),
        [svalnir_gui::platform::SettingsPane::FullDiskAccess]
    );
    assert!(label_of(handle, "scan-settings-problem", cx).is_none());
}

#[gpui_kit::test]
fn a_settings_pane_that_does_not_open_gives_a_problem_line_in_storage(cx: &mut TestAppContext) {
    cx.update(|cx| svalnir_gui::platform::install_settings_port(Arc::new(RefusingSettings), cx));
    let handle = open_source(
        FixtureSource::new(FixtureScenario::Healthy).with_consent_denied(true),
        cx,
    );
    click(handle, "scan-start", cx);
    click(handle, "scan-open-settings", cx);
    let problem = label_of(handle, "scan-settings-problem", cx).expect("problem");
    assert!(
        problem.starts_with("Problem: the system did not open"),
        "{problem}"
    );
}

fn open_tall(source: FixtureSource, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(3000.0))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    handle
}

/// `STOR-13`: rows of "Largest items" are selected with a click, and
/// "Review Trash plan…" opens the plan dialog with exactly those entries,
/// the repository warning, no reclaim estimate, and the apply button of a
/// move to the Trash.
#[gpui_kit::test]
fn a_selection_of_largest_items_opens_a_trash_plan_of_exactly_those_entries(
    cx: &mut TestAppContext,
) {
    let handle = open_tall(FixtureSource::new(FixtureScenario::Healthy), cx);
    click(handle, "scan-start", cx);
    let off = label_of(handle, "trash-off", cx).expect("off reason");
    assert!(off.starts_with("Plan is off: Select one or more"), "{off}");
    click(handle, "largest-files-row-1", cx);
    // The fifth folder by allocated size is the clone `app-repo`.
    let repo: &'static str = "largest-directories-row-4";
    assert!(
        label_of(handle, repo, cx).is_some_and(|label| label.starts_with("app-repo, ")),
        "the fixture order"
    );
    click(handle, repo, cx);
    let selected = label_of(handle, repo, cx).expect("row");
    assert!(
        selected.starts_with("Selected for a Trash plan: app-repo"),
        "{selected}"
    );
    assert_eq!(
        label_of(handle, "trash-selection", cx).as_deref(),
        Some("2 items are selected for a Trash plan.")
    );
    assert!(label_of(handle, "trash-off", cx).is_none());
    click(handle, "trash-review", cx);
    let object = label_of(handle, "confirm-object", cx).expect("object");
    assert!(
        object.starts_with("The Trash plan binds the 2 selected entries"),
        "{object}"
    );
    let estimate = label_of(handle, "confirm-estimate", cx).expect("estimate");
    assert!(
        estimate.starts_with("A move to the Trash reclaims no capacity"),
        "{estimate}"
    );
    let warning = label_of(handle, "confirm-warning-0", cx).expect("warning");
    assert!(
        warning.contains("app-repo holds a Git repository"),
        "{warning}"
    );
    let consequence = label_of(handle, "confirm-consequence", cx).expect("consequence");
    assert!(
        !consequence.starts_with("Permanent deletion."),
        "{consequence}"
    );
    assert_eq!(
        label_of(handle, "confirm-ok", cx).as_deref(),
        Some("Move 2 entries to the Trash")
    );
    click(handle, "confirm-ok", cx);
    let state = label_of(handle, "trash-plan-state", cx).expect("state line");
    assert!(state.starts_with("Running: "), "{state}");
}

/// `STOR-13`: with no agent the Trash plan is Unavailable and the dialog
/// has no apply button.
#[gpui_kit::test]
fn with_no_agent_the_trash_plan_is_unavailable(cx: &mut TestAppContext) {
    let handle = open_tall(
        FixtureSource::new(FixtureScenario::Healthy)
            .with_actions(svalnir_gui::actions::fixture::ActionScript::Unavailable),
        cx,
    );
    click(handle, "scan-start", cx);
    click(handle, "largest-files-row-0", cx);
    click(handle, "trash-review", cx);
    let failed = label_of(handle, "confirm-failed", cx).expect("state");
    assert!(failed.starts_with("Unavailable: "), "{failed}");
    assert!(label_of(handle, "confirm-ok", cx).is_none());
}

/// `SCAN-09`: at the start, the newest saved scan of the default root is
/// the result of the folder chart, with its age and the control for a new
/// scan; a fixture with no saved scan stays idle.
#[gpui_kit::test]
fn the_newest_saved_scan_is_the_result_until_a_new_scan(cx: &mut TestAppContext) {
    use std::time::Duration;
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let source = FixtureSource::new(FixtureScenario::Healthy)
        .with_saved_scan(Some(Duration::from_hours(50)));
    let model = model_for(Arc::new(source), cx);
    let state = cx.read(|cx| model.read(cx).scan.clone());
    let ScanState::Done(summary) = state else {
        panic!("expected the saved scan, got {state:?}")
    };
    assert!(summary.saved);
    assert_eq!(summary.scan_id.as_deref(), Some("scan_fixture_saved"));
    assert_eq!(summary.index_position, Some(0));
    let names: Vec<&str> = summary
        .children
        .iter()
        .map(|child| child.name.as_str())
        .collect();
    assert!(names.contains(&"Library"), "{names:?}");
    assert!(names.contains(&"Files in this folder (3)"), "{names:?}");
    assert_eq!(
        summary
            .children
            .iter()
            .map(|child| child.allocated)
            .sum::<u64>(),
        summary.total_allocated
    );

    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(2400.0))),
            Arc::new(
                FixtureSource::new(FixtureScenario::Healthy)
                    .with_saved_scan(Some(Duration::from_hours(50))),
            ),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    cx.update_window(handle, |_, window, cx| window.press("cmd-2", cx))
        .unwrap();
    cx.run_until_parked();
    let caption = |cx: &mut TestAppContext| {
        let mut found: Option<String> = None;
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            found = window
                .try_find("storage-saved-scan".to_owned())
                .and_then(|node| node.label().map(str::to_owned));
        })
        .unwrap();
        found
    };
    let text: String = caption(cx).expect("the caption of the saved scan");
    assert!(
        text.starts_with("Saved scan scan_fixture_saved, 2 d ago."),
        "{text}"
    );
    assert!(text.contains("from the index of the saved scan"), "{text}");
    assert!(!text.contains("in no named item"), "{text}");
    // "Rescan" measures the folder again; the result is then a scan of
    // this window, with no caption of a saved scan.
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("scan-rescan".to_owned(), cx);
    })
    .unwrap();
    cx.run_until_parked();
    assert_eq!(caption(cx), None);

    // With no saved scan, the screen stays idle.
    let idle = model_for(Arc::new(FixtureSource::new(FixtureScenario::Healthy)), cx);
    assert!(matches!(
        cx.read(|cx| idle.read(cx).scan.clone()),
        ScanState::Idle
    ));
}
