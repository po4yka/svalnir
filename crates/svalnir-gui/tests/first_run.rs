//! UI tests of the first-run view: the fixture states that show it, a
//! complete state that shows Overview, the writes through the fixture port,
//! and the exit to Overview.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Entity, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::{path::PathBuf, sync::Arc};
use svalnir_gui::{
    app::open_main_window,
    data::{
        first_run::FixtureFirstRun,
        fixture::{FixtureScenario, FixtureSource},
    },
    shell::{nav, window::MainWindow},
};

fn open(source: FixtureSource, cx: &mut TestAppContext) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let opened = cx.update(|cx| {
        open_main_window(
            // Tall enough that each card of the view is visible.
            Bounds::new(Point::default(), size(px(1280.0), px(2000.0))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    opened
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

fn click(handle: AnyWindowHandle, id: &str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click(id.to_owned(), cx);
    })
    .unwrap();
    cx.run_until_parked();
}

#[gpui_kit::test]
fn no_state_directory_shows_the_first_run_view(cx: &mut TestAppContext) {
    let (handle, _view) = open(
        FixtureSource::new(FixtureScenario::AgentAbsent)
            .with_first_run(FixtureFirstRun::NoStateDirectory),
        cx,
    );
    let reason = label(handle, "first-run-reason", cx).expect("first-run view");
    assert!(reason.contains("no state directory"), "{reason}");
    assert_eq!(label(handle, "pressure-pill", cx), None);
    // The steps: the denied capability with its fix, the folders, the
    // agent, and the link.
    assert!(
        label(
            handle,
            "first-run-open-settings-privacy.full_disk_access",
            cx
        )
        .is_some()
    );
    assert!(label(handle, "first-run-folder-Developer", cx).is_some());
    assert_eq!(
        label(handle, "first-run-agent-installed", cx).as_deref(),
        Some("Not installed")
    );
    assert_eq!(
        label(handle, "first-run-link-pill", cx).as_deref(),
        Some("Not linked")
    );
}

#[gpui_kit::test]
fn no_agent_shows_the_first_run_view(cx: &mut TestAppContext) {
    let (handle, _view) = open(
        FixtureSource::new(FixtureScenario::Healthy).with_first_run(FixtureFirstRun::NoAgent),
        cx,
    );
    let reason = label(handle, "first-run-reason", cx).expect("first-run view");
    assert!(reason.contains("No agent is installed"), "{reason}");
}

#[gpui_kit::test]
fn a_complete_state_shows_overview(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureSource::new(FixtureScenario::Healthy), cx);
    assert_eq!(label(handle, "first-run-reason", cx), None);
    assert!(label(handle, "pressure-pill", cx).is_some());
}

#[gpui_kit::test]
fn the_writes_use_the_port_and_the_user_can_leave(cx: &mut TestAppContext) {
    let (handle, view) = open(
        FixtureSource::new(FixtureScenario::AgentAbsent)
            .with_first_run(FixtureFirstRun::NoStateDirectory),
        cx,
    );
    // One folder left out: the control sends the other.
    click(handle, "first-run-folder-Projects", cx);
    assert_eq!(
        label(handle, "first-run-add-roots", cx).as_deref(),
        Some("Add 1 search root")
    );
    click(handle, "first-run-add-roots", cx);
    let state = label(handle, "first-run-roots-state", cx).expect("state line");
    assert!(state.starts_with("Accepted:"), "{state}");
    assert!(state.contains("Developer"), "{state}");
    assert!(
        label(handle, "first-run-roots-in-effect", cx)
            .expect("roots in effect")
            .contains("Developer")
    );

    click(handle, "first-run-link", cx);
    assert_eq!(
        label(handle, "first-run-link-pill", cx).as_deref(),
        Some("Linked")
    );

    // A picked folder outside the home directory is not a search root.
    cx.update(|cx| {
        let gate = view.read(cx).first_run().clone();
        gate.update(cx, |gate, _| {
            gate.add_picked(
                &[
                    PathBuf::from("/Users/fixture/work/clients"),
                    PathBuf::from("/Volumes/data"),
                ],
                std::path::Path::new("/Users/fixture"),
            );
        });
    });
    assert!(label(handle, "first-run-folder-work/clients", cx).is_some());
    assert!(
        label(handle, "first-run-pick-problem", cx)
            .expect("problem")
            .contains("/Volumes/data")
    );

    // The state directory exists now, and no agent is installed, so the
    // view stays until the user leaves it.
    click(handle, "first-run-leave", cx);
    assert_eq!(label(handle, "first-run-reason", cx), None);
    assert!(label(handle, "pressure-pill", cx).is_some());
}

#[gpui_kit::test]
fn monitoring_requires_confirmation_and_remains_available_after_setup(cx: &mut TestAppContext) {
    let (handle, _view) = open(
        FixtureSource::new(FixtureScenario::AgentAbsent).with_first_run(FixtureFirstRun::NoAgent),
        cx,
    );
    click(handle, "monitoring-start", cx);
    assert!(
        label(handle, "monitoring-confirmation", cx)
            .unwrap()
            .contains("at login")
    );
    click(handle, "monitoring-cancel", cx);
    assert_eq!(
        label(handle, "first-run-agent-installed", cx).as_deref(),
        Some("Not installed")
    );
    click(handle, "monitoring-start", cx);
    click(handle, "monitoring-confirm", cx);
    assert_eq!(
        label(handle, "first-run-agent-installed", cx).as_deref(),
        Some("Registered · running")
    );
    assert_eq!(label(handle, "monitoring-start", cx), None);
    click(handle, "monitoring-inspect-Hourly", cx);
    click(handle, "monitoring-save", cx);
    assert!(
        label(handle, "monitoring-result", cx)
            .unwrap()
            .starts_with("Accepted:")
    );
    click(handle, "first-run-leave", cx);
    let key = format!("cmd-{}", nav::Screen::Automation.index() + 1);
    cx.update_window(handle, |_, window, cx| window.press(&key, cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(
        label(handle, "monitoring-inspections", cx).as_deref(),
        Some("Cleanup inspections · Hourly")
    );
    click(handle, "monitoring-inspect-Off", cx);
    click(handle, "monitoring-save", cx);
    click(handle, "monitoring-refresh", cx);
    assert_eq!(
        label(handle, "monitoring-inspections", cx).as_deref(),
        Some("Cleanup inspections · Off")
    );
}
