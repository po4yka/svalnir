//! UI tests of the data layer: model loading, status line, and banners.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Entity, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::sync::Arc;
use svalnir_gui::{
    app::open_main_window,
    data::{
        DataSource,
        fixture::{FixtureScenario, FixtureSource},
        live::LiveSource,
        model::{AgentState, Loadable, Measured},
        store::AppModel,
    },
    shell::{nav, window::MainWindow},
};

fn open(
    scenario: FixtureScenario,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let opened = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(720.0))),
            Arc::new(FixtureSource::new(scenario)),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    opened
}

fn label(handle: AnyWindowHandle, id: &'static str, cx: &mut TestAppContext) -> Option<String> {
    let mut found: Option<String> = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        found = window
            .try_find(id)
            .and_then(|node| node.label().map(str::to_owned));
    })
    .unwrap();
    found
}

#[gpui_kit::test]
fn fixture_shows_status_and_banner(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, cx);
    let status = label(handle, "status-line", cx).expect("status line");
    assert!(status.contains("fixture"), "{status}");
    assert!(status.contains("agent reporting"), "{status}");
    let banner = label(handle, "data-banner", cx).expect("fixture banner");
    assert!(banner.contains("Fixture data: healthy"), "{banner}");
}

#[gpui_kit::test]
fn absent_agent_is_reported(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::AgentAbsent, cx);
    let status = label(handle, "status-line", cx).expect("status line");
    assert!(status.contains("agent has no journal"), "{status}");
    assert!(label(handle, "data-banner", cx).is_some());
}

#[gpui_kit::test]
fn unavailable_fields_are_not_zero(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model = cx.update(|cx| {
        cx.new(|cx| {
            AppModel::new(
                Arc::new(FixtureSource::new(FixtureScenario::Unavailable)),
                cx,
            )
        })
    });
    cx.run_until_parked();
    cx.update(|cx| {
        let Loadable::Ready(host) = &model.read(cx).host else {
            panic!("host must be Ready");
        };
        assert!(matches!(host.disk_total, Measured::Unavailable(_)));
        assert!(matches!(host.pressure, Measured::Unavailable(_)));
        assert!(matches!(host.swap_used, Measured::Unavailable(_)));
    });
}

#[test]
fn live_agent_without_journal_is_no_journal() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let source = LiveSource::new(Some(directory.path().to_path_buf()));
    assert_eq!(source.agent().state, AgentState::NoJournal);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn live_reads_a_zero_byte_journal_without_creating_a_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    std::fs::write(directory.path().join("operations.sqlite"), b"").expect("journal file");
    let list = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before = list();
    let source = LiveSource::new(Some(directory.path().to_path_buf()));
    assert!(matches!(source.agent().state, AgentState::Unknown(_)));
    let service = source.service();
    assert_eq!(service.problems.len(), 1);
    assert!(service.journal_present);
    assert_eq!(list(), before);
    assert_eq!(
        std::fs::metadata(directory.path().join("operations.sqlite"))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn live_reads_a_real_journal_without_changing_it_or_taking_a_lock() {
    use svalnir_agent::journal::{JournalOptions, OperationJournal};
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("operations.sqlite");
    drop(OperationJournal::open(&path, &JournalOptions::default()).expect("open journal"));
    let before = std::fs::read(&path).unwrap();
    let source = LiveSource::new(Some(directory.path().to_path_buf()));
    let _agent = source.agent();
    let service = source.service();
    assert!(service.problems.is_empty(), "{:?}", service.problems);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    for entry in std::fs::read_dir(directory.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("lock"), "unexpected file {name}");
    }
}

/// A fixture source that counts the runs of the capability probes.
#[derive(Debug)]
struct CountingSource {
    inner: FixtureSource,
    probes: std::sync::atomic::AtomicUsize,
}

impl DataSource for CountingSource {
    fn host(&self) -> Result<svalnir_gui::data::model::HostSnapshot, String> {
        self.inner.host()
    }
    fn agent(&self) -> svalnir_gui::data::model::AgentSnapshot {
        self.inner.agent()
    }
    fn service(&self) -> svalnir_gui::data::model::ServiceSnapshot {
        self.inner.service()
    }
    fn memory(&self) -> Result<svalnir_gui::data::records::MemorySnapshot, String> {
        self.inner.memory()
    }
    fn processes(&self) -> Result<svalnir_gui::data::records::ProcessesSnapshot, String> {
        self.inner.processes()
    }
    fn automation(&self) -> svalnir_gui::data::records::AutomationSnapshot {
        self.inner.automation()
    }
    fn controller(&self) -> svalnir_gui::data::records::ControllerSnapshot {
        self.inner.controller()
    }
    fn history(&self) -> svalnir_gui::data::records::HistorySnapshot {
        self.inner.history()
    }
    fn diagnostics(&self) -> svalnir_gui::data::records::DiagnosticsSnapshot {
        self.probes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.diagnostics()
    }
    fn scan(
        &self,
        root: &std::path::Path,
        cancel: &svalnir_agent::scan::CancellationToken,
        progress: &dyn Fn(svalnir_gui::data::model::ScanProgress),
    ) -> Result<svalnir_gui::data::model::ScanSummary, String> {
        self.inner.scan(root, cancel, progress)
    }
    fn default_scan_root(&self) -> Option<std::path::PathBuf> {
        self.inner.default_scan_root()
    }
    fn label(&self) -> &'static str {
        self.inner.label()
    }
}

#[gpui_kit::test]
fn an_activation_of_the_window_starts_one_new_probe_run(cx: &mut TestAppContext) {
    use svalnir_gui::data::store::Topic;
    let source: Arc<CountingSource> = Arc::new(CountingSource {
        inner: FixtureSource::new(FixtureScenario::Healthy),
        probes: std::sync::atomic::AtomicUsize::new(0),
    });
    let probes = |source: &CountingSource| source.probes.load(std::sync::atomic::Ordering::SeqCst);
    let shared: Arc<dyn DataSource> = source.clone();
    let model: Entity<AppModel> = cx.new(|cx| AppModel::new(shared, cx));
    cx.run_until_parked();
    // No screen shows the probes: an activation runs none.
    model.update(cx, |model, cx| {
        model.set_active(false, cx);
        model.set_active(true, cx);
    });
    cx.run_until_parked();
    assert_eq!(probes(&source), 0);
    model.update(cx, |model, cx| model.set_topics(&[Topic::Diagnostics], cx));
    cx.run_until_parked();
    assert_eq!(probes(&source), 1);
    // The window goes to the back: no probe run.
    model.update(cx, |model, cx| model.set_active(false, cx));
    cx.run_until_parked();
    assert_eq!(probes(&source), 1);
    // The window becomes active again: one new probe run.
    model.update(cx, |model, cx| model.set_active(true, cx));
    cx.run_until_parked();
    assert_eq!(probes(&source), 2);
    // A second activation event with no change of the activity runs none.
    model.update(cx, |model, cx| model.set_active(true, cx));
    cx.run_until_parked();
    assert_eq!(probes(&source), 2);
}
