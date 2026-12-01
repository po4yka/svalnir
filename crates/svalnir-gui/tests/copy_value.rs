//! `GUI-02`: the copy control of the mono values. A desktop port that
//! records each text stands in for the pasteboard, so no test changes the
//! pasteboard of the host.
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
    path::Path,
    sync::{Arc, Mutex},
};
use svalnir_gui::{
    actions::Proposal,
    app::open_main_window,
    data::{
        fixture::{FixtureScenario, FixtureSource},
        model::Loadable,
        records::Protection,
    },
    platform::{DesktopPort, install_desktop_port},
    shell::{
        nav::{self, Screen},
        window::MainWindow,
    },
};

/// A pasteboard port that records each text.
#[derive(Debug, Default)]
struct RecordingPasteboard(Mutex<Vec<String>>);

impl DesktopPort for RecordingPasteboard {
    fn show_in_finder(&self, path: &Path) -> Result<(), String> {
        Err(format!("{} is not shown in a test", path.display()))
    }

    fn copy_text(&self, text: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(text.to_owned());
        Ok(())
    }
}

fn open(
    screen: Screen,
    port: Arc<RecordingPasteboard>,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    cx.update(|cx| install_desktop_port(port, cx));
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
    let key: String = format!("cmd-{}", screen.index() + 1);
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

/// Clicks the copy control `id`, checks its accessible label, and returns
/// the text that reached the pasteboard port.
fn copy(
    handle: AnyWindowHandle,
    id: &str,
    expected_label: &str,
    port: &RecordingPasteboard,
    cx: &mut TestAppContext,
) -> String {
    assert_eq!(
        label(handle, id, cx).as_deref(),
        Some(expected_label),
        "{id}"
    );
    click(handle, id, cx);
    let mut texts = std::mem::take(&mut *port.0.lock().unwrap());
    assert_eq!(texts.len(), 1, "{id}: {texts:?}");
    texts.remove(0)
}

#[gpui_kit::test]
fn history_copies_the_operation_the_plan_and_the_target_ids(cx: &mut TestAppContext) {
    let port: Arc<RecordingPasteboard> = Arc::new(RecordingPasteboard::default());
    let (handle, _view) = open(Screen::History, port.clone(), cx);
    let id: &str = "op_fixture_0000";
    let text = copy(
        handle,
        &format!("history-copy-operation-{id}"),
        &format!("Copy the operation ID {id}"),
        &port,
        cx,
    );
    assert_eq!(text, id);
    click(handle, &format!("history-details-{id}"), cx);
    let text = copy(
        handle,
        "history-detail-copy-operation",
        &format!("Copy the operation ID {id}"),
        &port,
        cx,
    );
    assert_eq!(text, id);
    let text = copy(
        handle,
        "history-detail-plan-copy",
        "Copy the plan ID plan_fixture_0000",
        &port,
        cx,
    );
    assert_eq!(text, "plan_fixture_0000");
    let text = copy(
        handle,
        "history-detail-target-0-copy",
        "Copy the target ID target_fixture_0000_1",
        &port,
        cx,
    );
    assert_eq!(text, "target_fixture_0000_1");
}

#[gpui_kit::test]
fn memory_copies_the_pid_of_a_process_row(cx: &mut TestAppContext) {
    let port: Arc<RecordingPasteboard> = Arc::new(RecordingPasteboard::default());
    let (handle, _view) = open(Screen::Memory, port.clone(), cx);
    let text = copy(handle, "memory-copy-pid-412", "Copy the PID 412", &port, cx);
    assert_eq!(text, "412");
}

#[gpui_kit::test]
fn the_plan_dialog_copies_the_plan_id_and_the_digest(cx: &mut TestAppContext) {
    const PROJECT: &str = "project.dependency-directory";
    let port: Arc<RecordingPasteboard> = Arc::new(RecordingPasteboard::default());
    let (handle, _view) = open(Screen::Storage, port.clone(), cx);
    assert_eq!(
        label(handle, "cleanup-failed-reason", cx),
        None,
        "inspection"
    );
    click(handle, &format!("cleanup-plan-{PROJECT}"), cx);
    let text = copy(
        handle,
        "confirm-plan-id-copy",
        "Copy the plan ID plan-fixture-cleanup",
        &port,
        cx,
    );
    assert_eq!(text, "plan-fixture-cleanup");
    let digest: String = label(handle, "confirm-plan-digest", cx)
        .expect("digest fact")
        .strip_prefix("Plan digest: ")
        .expect("label prefix")
        .to_owned();
    let text = copy(
        handle,
        "confirm-plan-digest-copy",
        &format!("Copy the plan digest {digest}"),
        &port,
        cx,
    );
    assert_eq!(text, digest);
}

#[gpui_kit::test]
fn the_stop_dialog_copies_a_pid_and_an_executable_path(cx: &mut TestAppContext) {
    let port: Arc<RecordingPasteboard> = Arc::new(RecordingPasteboard::default());
    let (handle, view) = open(Screen::Applications, port.clone(), cx);
    let instance: String = cx.update(|cx| {
        let model = view.read(cx).model().read(cx);
        let Loadable::Ready(processes) = &model.processes else {
            panic!("the processes are read")
        };
        processes
            .applications
            .iter()
            .find(|row| row.protection == Protection::NotProtected)
            .expect("a group that is not protected")
            .instance
            .clone()
    });
    click(handle, &format!("applications-stop-{instance}"), cx);
    let target = cx.update(
        |cx| match view.read(cx).model().read(cx).actions.stop.as_ref() {
            Some((_, Proposal::Ready(ready))) => ready.targets[0].clone(),
            _ => panic!("ready plans"),
        },
    );
    let pid: String = target.pid.to_string();
    let text = copy(
        handle,
        &format!("confirm-copy-pid-{pid}"),
        &format!("Copy the PID {pid}"),
        &port,
        cx,
    );
    assert_eq!(text, pid);
    let path: String = target.executable.clone().expect("executable evidence");
    let text = copy(
        handle,
        &format!("confirm-copy-executable-{pid}"),
        &format!("Copy the executable path {path}"),
        &port,
        cx,
    );
    assert_eq!(text, path);
}
