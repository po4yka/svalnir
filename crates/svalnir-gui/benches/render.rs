#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "benchmark code fails by panicking"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use criterion::{Criterion, criterion_group, criterion_main};
use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Entity, Point, TestAppContext, VisualTestContext, px,
    size, test::TestWindowExt as _,
};
use svalnir_agent::scan::CancellationToken;
use svalnir_gui::{
    app::open_main_window,
    data::{
        DataSource,
        fixture::{FixtureScenario, FixtureSource},
        model::{
            AgentSnapshot, ChildSize, HostSnapshot, ScanProgress, ScanSummary, ServiceSnapshot,
        },
        records::{
            AutomationSnapshot, ControllerSnapshot, DiagnosticsSnapshot, HISTORY_ROWS_MAX,
            HistorySnapshot, MemorySnapshot, ProcessesSnapshot,
        },
        store::AppModel,
    },
    screens::storage::StorageScreen,
    shell::{
        nav::{self, Screen},
        window::MainWindow,
    },
};

const STORAGE_CHILDREN: usize = 1_000;

#[derive(Debug)]
struct BenchSource {
    inner: FixtureSource,
}

impl BenchSource {
    fn new() -> Self {
        Self {
            inner: FixtureSource::new(FixtureScenario::Healthy),
        }
    }
}

impl DataSource for BenchSource {
    fn host(&self) -> Result<HostSnapshot, String> {
        self.inner.host()
    }

    fn agent(&self) -> AgentSnapshot {
        self.inner.agent()
    }

    fn service(&self) -> ServiceSnapshot {
        self.inner.service()
    }

    fn memory(&self) -> Result<MemorySnapshot, String> {
        self.inner.memory()
    }

    fn processes(&self) -> Result<ProcessesSnapshot, String> {
        self.inner.processes()
    }

    fn automation(&self) -> AutomationSnapshot {
        self.inner.automation()
    }

    fn controller(&self) -> ControllerSnapshot {
        self.inner.controller()
    }

    fn history(&self) -> HistorySnapshot {
        let mut snapshot: HistorySnapshot = self.inner.history();
        let template = snapshot
            .operations
            .first()
            .cloned()
            .expect("the fixture history has an operation");
        let mut index: usize = 0;
        while snapshot.operations.len() < HISTORY_ROWS_MAX {
            let mut operation = template.clone();
            operation.operation_id = format!("op_bench_{index:04}");
            operation.admitted_at =
                template.admitted_at - Duration::from_secs(60 * (index as u64 + 1));
            snapshot.operations.push(operation);
            index += 1;
        }
        snapshot
    }

    fn diagnostics(&self) -> DiagnosticsSnapshot {
        self.inner.diagnostics()
    }

    fn scan(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        progress: &dyn Fn(ScanProgress),
    ) -> Result<ScanSummary, String> {
        let mut summary: ScanSummary = self.inner.scan(root, cancel, progress)?;
        let modified: SystemTime = summary.finished_at;
        summary.children = (0..STORAGE_CHILDREN)
            .map(|index| {
                let name: String = format!("child-{index:04}");
                let bytes: u64 = 1_000_000 * (1 + (index as u64 * 7919) % 5_000);
                ChildSize {
                    path: root.join(&name),
                    name,
                    is_directory: index % 3 != 0,
                    logical: bytes,
                    allocated: bytes,
                    entries: Some(10 + index as u64),
                    modified: Some(modified),
                    category: None,
                    group: None,
                }
            })
            .collect();
        Ok(summary)
    }

    fn default_scan_root(&self) -> Option<PathBuf> {
        self.inner.default_scan_root()
    }

    fn label(&self) -> &'static str {
        self.inner.label()
    }

    fn fixture_name(&self) -> Option<&'static str> {
        self.inner.fixture_name()
    }
}

fn window_bounds() -> Bounds<gpui_kit::Pixels> {
    Bounds::new(Point::default(), size(px(1280.0), px(900.0)))
}

fn open_window(cx: &mut TestAppContext) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let opened = cx.update(|cx| {
        open_main_window(window_bounds(), Arc::new(BenchSource::new()), None, cx)
            .expect("open the main window")
    });
    cx.run_until_parked();
    opened
}

fn render(handle: AnyWindowHandle, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| window.render_frame(cx))
        .unwrap();
}

fn show(screen: Screen, handle: AnyWindowHandle, cx: &mut TestAppContext) {
    let key: String = format!("cmd-{}", screen.index() + 1);
    cx.update_window(handle, |_, window, cx| window.press(&key, cx))
        .unwrap();
    cx.run_until_parked();
    render(handle, cx);
}

fn overview_first_render(criterion: &mut Criterion) {
    criterion.bench_function("overview_first_render", |bencher| {
        bencher.iter(|| {
            let mut cx = TestAppContext::single();
            let (handle, _view) = open_window(&mut cx);
            render(handle, &mut cx);
        });
    });
}

fn switch_screen(criterion: &mut Criterion) {
    let mut cx = TestAppContext::single();
    let (handle, _view) = open_window(&mut cx);
    render(handle, &mut cx);
    for screen in Screen::ALL
        .into_iter()
        .filter(|screen| *screen != Screen::Overview)
    {
        let name: String = format!("switch_{}", screen.title().to_lowercase());
        criterion.bench_function(&name, |bencher| {
            bencher.iter(|| {
                show(screen, handle, &mut cx);
                show(Screen::Overview, handle, &mut cx);
            });
        });
    }
}

fn storage_children(criterion: &mut Criterion) {
    let mut cx = TestAppContext::single();
    cx.update(gpui_kit::init);
    let data: Arc<dyn DataSource> = Arc::new(BenchSource::new());
    let model: Entity<AppModel> = cx.new(|cx| AppModel::new(data, cx));
    cx.run_until_parked();
    let (screen, vcx) = cx.add_window_view(|_, cx| StorageScreen::new(model.clone(), cx));
    let mut vcx: VisualTestContext = vcx.clone();
    screen.update(&mut vcx, |screen, cx| screen.pop_to(0, cx));
    vcx.run_until_parked();
    criterion.bench_function("storage_1000_children", |bencher| {
        bencher.iter(|| {
            screen.update(&mut vcx, |_, cx| cx.notify());
            vcx.update(gpui_kit::test::TestWindowExt::render_frame);
        });
    });
}

fn history_at_bound(criterion: &mut Criterion) {
    let mut cx = TestAppContext::single();
    let (handle, view) = open_window(&mut cx);
    show(Screen::History, handle, &mut cx);
    criterion.bench_function("history_at_bound", |bencher| {
        bencher.iter(|| {
            view.update(&mut cx, |_, cx| cx.notify());
            render(handle, &mut cx);
        });
    });
}

criterion_group! {
    name = render_benches;
    config = Criterion::default().sample_size(20);
    targets = overview_first_render, switch_screen, storage_children, history_at_bound
}
criterion_main!(render_benches);
