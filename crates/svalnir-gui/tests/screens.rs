//! UI tests of the Memory, Applications, Automation, History, and
//! Diagnostics screens: values, states, and the data states of each fixture.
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
        fixture::{FixtureScenario, FixtureSource},
        model::Loadable,
        store::Topic,
    },
    shell::{
        nav::{self, Screen},
        window::{MainWindow, topics_of},
    },
};

/// Opens the window with `scenario` and shows `screen`.
fn open(
    scenario: FixtureScenario,
    screen: Screen,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(900.0))),
            Arc::new(FixtureSource::new(scenario)),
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

#[gpui_kit::test]
fn a_topic_is_read_only_when_its_screen_is_in_front(cx: &mut TestAppContext) {
    let (handle, view) = open(FixtureScenario::Healthy, Screen::Overview, cx);
    cx.update(|cx| {
        let model = view.read(cx).model().read(cx);
        // Overview reads the controller record, for its open incidents,
        // and the Trash reading, for its "In Trash" stat, from the first
        // frame.
        assert_eq!(model.topics(), [Topic::Controller, Topic::Trash]);
        assert!(matches!(model.processes, Loadable::Loading));
        assert!(matches!(model.diagnostics, Loadable::Loading));
    });
    cx.update_window(handle, |_, window, cx| window.press("cmd-3", cx))
        .unwrap();
    cx.run_until_parked();
    cx.update(|cx| {
        let model = view.read(cx).model().read(cx);
        assert_eq!(
            model.topics(),
            [Topic::Memory, Topic::Processes, Topic::Controller]
        );
        assert!(matches!(model.processes, Loadable::Ready(_)));
        assert!(matches!(model.memory, Loadable::Ready(_)));
        // No screen asked for the probes.
        assert!(matches!(model.diagnostics, Loadable::Loading));
    });
}

#[test]
fn only_diagnostics_asks_for_the_probes() {
    for screen in Screen::ALL {
        assert_eq!(
            topics_of(screen).contains(&Topic::Diagnostics),
            screen == Screen::Diagnostics
        );
    }
}

#[gpui_kit::test]
fn memory_shows_the_quantities_and_the_processes(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Memory, cx);
    assert_eq!(
        label(handle, "memory-pressure-pill", cx).as_deref(),
        Some("Normal")
    );
    assert_eq!(
        label(handle, "memory-wired", cx).as_deref(),
        Some("Wired: 4.2 GB")
    );
    let track = label(handle, "memory-pressure-track", cx).expect("track");
    assert!(track.contains("of this window"), "{track}");
    let first = label(handle, "memory-process-name-412", cx).expect("row");
    assert_eq!(
        first,
        "Xcode, process 412, footprint 3.8 GB, growth +24.0 MB in 5 s"
    );
    // A process that is new since the previous reading has no growth value.
    let new = label(handle, "memory-process-name-377", cx).expect("row");
    assert!(
        new.ends_with("growth not available: the process is new since the previous reading"),
        "{new}"
    );
    assert_eq!(
        label(handle, "memory-budgets-budget-browser", cx).as_deref(),
        Some("browser: Advisory")
    );
    assert!(label(handle, "memory-incident-empty", cx).is_some());
    assert_eq!(label(handle, "memory-budgets-status-age", cx), None);
    // A process with no footprint value is a row with a reason, not zero.
    let exited = label(handle, "memory-process-name-743", cx).expect("row");
    assert!(exited.contains("footprint not available"), "{exited}");
    let summary = label(handle, "memory-processes-summary", cx).expect("summary");
    assert!(summary.starts_with("12 of 12 processes"), "{summary}");
}

#[gpui_kit::test]
fn memory_shows_the_incident_usage_of_each_generation(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Pressure, Screen::Memory, cx);
    assert_eq!(
        label(handle, "memory-budgets-budget-build-worker", cx).as_deref(),
        Some("build-worker: Qualifying · latched")
    );
    assert_eq!(
        label(handle, "memory-usage-inc-fixture-memory-1", cx).as_deref(),
        Some("Usage of the current generation: 1 application slot used, 1 reserved")
    );
    let first = label(handle, "memory-generation-inc-fixture-memory-1-1", cx).expect("generation");
    assert!(
        first.contains("Final: 2 application slots used, 0 reserved. Journal: 2 application slots"),
        "{first}"
    );
    let second = label(handle, "memory-generation-inc-fixture-memory-1-2", cx).expect("generation");
    assert!(
        second.ends_with("Journal: No consumed dispatch"),
        "{second}"
    );
    let (handle, _view) = open(FixtureScenario::Stale, Screen::Memory, cx);
    let age = label(handle, "memory-budgets-status-age", cx).expect("age");
    assert!(age.contains("12 min old"), "{age}");
}

#[gpui_kit::test]
fn memory_unavailable_is_a_dash_with_the_reason(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Unavailable, Screen::Memory, cx);
    let reason = label(handle, "memory-processes-value-reason", cx).expect("reason");
    assert!(reason.contains("the process list"), "{reason}");
    let reason = label(handle, "memory-detail-value-reason", cx).expect("reason");
    assert!(reason.contains("the memory reading"), "{reason}");
    assert_eq!(
        label(handle, "memory-pressure-pill", cx).as_deref(),
        Some("Unavailable")
    );
    assert_eq!(
        label(handle, "memory-physical", cx).as_deref(),
        Some("Physical memory: \u{2014}")
    );
    assert_eq!(label(handle, "memory-process-name-412", cx), None);
}

#[gpui_kit::test]
fn a_stale_reading_keeps_its_value_and_shows_its_age(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Stale, Screen::Memory, cx);
    assert_eq!(
        label(handle, "memory-processes-stale", cx).as_deref(),
        Some("Stale: read 12 min ago")
    );
    assert!(label(handle, "memory-process-name-412", cx).is_some());
    // The host rows of "Memory and swap" have their own stale line.
    assert!(
        label(handle, "memory-host-stale", cx).is_some_and(|text| text.starts_with("Stale: read")),
        "{:?}",
        label(handle, "memory-host-stale", cx)
    );
    let (handle, _view) = open(FixtureScenario::Stale, Screen::Automation, cx);
    assert_eq!(
        label(handle, "automation-stale", cx).as_deref(),
        Some("Stale: read 12 min ago")
    );
    let (handle, _view) = open(FixtureScenario::Stale, Screen::History, cx);
    assert_eq!(
        label(handle, "history-stale", cx).as_deref(),
        Some("Stale: read 12 min ago")
    );
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::History, cx);
    assert_eq!(label(handle, "history-stale", cx), None);
}

#[gpui_kit::test]
fn applications_show_groups_protection_and_a_partial_sum(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Applications, cx);
    assert_eq!(
        label(
            handle,
            "applications-protection-fixture-com.apple.finder",
            cx
        )
        .as_deref(),
        Some("Protected")
    );
    assert_eq!(
        label(
            handle,
            "applications-protection-fixture-com.apple.Terminal",
            cx
        )
        .as_deref(),
        Some("Unknown")
    );
    assert_eq!(
        label(handle, "applications-partial-fixture-com.apple.Safari", cx).as_deref(),
        Some("partial")
    );
    assert_eq!(
        label(
            handle,
            "applications-partial-fixture-com.apple.dt.Xcode",
            cx
        ),
        None
    );
    assert_eq!(
        label(handle, "attribution-unattributed", cx).as_deref(),
        Some("With no verified group: 3")
    );
    let note = label(handle, "applications-stop-note", cx).expect("note");
    assert!(note.starts_with("Stop makes a quit plan"), "{note}");
    // The reason of a protection and of an unknown result.
    assert_eq!(
        label(
            handle,
            "applications-protection-reason-fixture-com.apple.finder",
            cx
        )
        .as_deref(),
        Some("An application of the login session")
    );
    assert_eq!(
        label(
            handle,
            "applications-protection-reason-fixture-com.apple.Terminal",
            cx
        )
        .as_deref(),
        Some("A member has no executable evidence")
    );
    assert_eq!(
        label(
            handle,
            "applications-protection-reason-fixture-com.apple.dt.Xcode",
            cx
        ),
        None
    );
    assert_eq!(
        label(handle, "applications-relaunch-cooldown-0", cx).as_deref(),
        Some("Stop of com.example.sync.agent.background-transfer-service: Active, 4 min left")
    );
    let restart = label(handle, "applications-restart-note", cx).expect("note");
    assert!(
        restart.starts_with("No restart history exists"),
        "{restart}"
    );
}

#[gpui_kit::test]
fn applications_unavailable_is_not_an_empty_list(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Unavailable, Screen::Applications, cx);
    assert!(label(handle, "applications-value-reason", cx).is_some());
    assert_eq!(label(handle, "applications-empty", cx), None);
    // No controller record is a reason, not an empty list of budgets.
    let reason = label(handle, "applications-budgets-reason", cx).expect("reason");
    assert!(reason.contains("the controller record"), "{reason}");
    assert_eq!(label(handle, "applications-budgets-empty", cx), None);
}

#[gpui_kit::test]
fn automation_shows_guards_grants_and_the_pause(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Automation, cx);
    assert_eq!(
        label(handle, "automation-guard-disk-guard", cx).as_deref(),
        Some("Active")
    );
    assert_eq!(
        label(handle, "automation-guard-memory-guard", cx).as_deref(),
        Some("Inactive")
    );
    assert_eq!(
        label(handle, "automation-grant-disk-guard", cx).as_deref(),
        Some("In effect")
    );
    assert_eq!(
        label(
            handle,
            "automation-class-disk-guard-EvictRegenerableData",
            cx
        )
        .as_deref(),
        Some("EvictRegenerableData")
    );
    assert!(label(handle, "automation-no-grant-memory-guard", cx).is_some());
    assert_eq!(
        label(handle, "automation-pause-pill", cx).as_deref(),
        Some("Not paused")
    );
    assert_eq!(
        label(handle, "automation-revision", cx).as_deref(),
        Some("Revision in effect: rev-fixture-1")
    );
    // A threshold has the unit of its configuration field.
    assert_eq!(
        label(
            handle,
            "automation-threshold-disk-guard-disk_guard.reclaim_below",
            cx
        )
        .as_deref(),
        Some("disk_guard.reclaim_below: 25 GiB")
    );
    assert_eq!(
        label(
            handle,
            "automation-threshold-disk-guard-disk_guard.sustain_for",
            cx
        )
        .as_deref(),
        Some("disk_guard.sustain_for: 2 min")
    );
    let (handle, _view) = open(FixtureScenario::Pressure, Screen::Automation, cx);
    assert_eq!(
        label(handle, "automation-pause-pill", cx).as_deref(),
        Some("Paused")
    );
    let pause = label(handle, "automation-pause", cx).expect("pause");
    assert!(pause.ends_with("The pause ends in 20 min."), "{pause}");
    assert_eq!(
        label(handle, "automation-usage-inc-fixture-memory-1", cx).as_deref(),
        Some("Usage of the current generation: 1 application slot used, 1 reserved")
    );
    // An expired pause inhibits nothing, and the agent waits for a newer
    // measurement.
    let (handle, _view) = open(FixtureScenario::Drift, Screen::Automation, cx);
    assert_eq!(
        label(handle, "automation-pause-pill", cx).as_deref(),
        Some("Pause ended")
    );
    let measurement = label(handle, "automation-pause-measurement", cx).expect("measurement");
    assert!(
        measurement.starts_with("Automatic work waits"),
        "{measurement}"
    );
    assert_eq!(
        label(handle, "automation-disk-cooldown-0", cx).as_deref(),
        Some("Next pass of inc-fixture-disk-1: Active, 3 min left (pass pacing)")
    );
}

#[gpui_kit::test]
fn automation_with_a_failed_read_does_not_say_not_paused(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Unavailable, Screen::Automation, cx);
    assert_eq!(
        label(handle, "automation-pause-pill", cx).as_deref(),
        Some("Unknown")
    );
    let problem = label(handle, "automation-problem-0", cx).expect("problem");
    assert!(problem.contains("cannot be read"), "{problem}");
    assert_eq!(label(handle, "automation-guard-disk-guard", cx), None);
    let (handle, _view) = open(FixtureScenario::AgentAbsent, Screen::Automation, cx);
    let text = label(handle, "automation-no-revision", cx).expect("no revision");
    assert!(text.starts_with("No journal exists"), "{text}");
    assert_eq!(
        label(handle, "automation-guard-disk-guard", cx).as_deref(),
        Some("Inactive")
    );
}

#[gpui_kit::test]
fn history_shows_each_outcome_with_its_own_state(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::History, cx);
    let state =
        |id: &str, cx: &mut TestAppContext| label(handle, &format!("history-state-{id}"), cx);
    assert_eq!(state("op_fixture_0001", cx).as_deref(), Some("Completed"));
    assert_eq!(state("op_fixture_0000", cx).as_deref(), Some("Partial"));
    assert_eq!(
        state("op_fixture_00zz", cx).as_deref(),
        Some("Unknown outcome")
    );
    assert_eq!(state("op_fixture_00yy", cx).as_deref(), Some("Failed"));
    assert_eq!(state("op_fixture_00xx", cx).as_deref(), Some("No action"));
    assert_eq!(
        label(handle, "history-observed-op_fixture_0001", cx).as_deref(),
        Some(
            "Available capacity 22.0 GB before, 31.4 GB after, change +9.4 GB on startup-data (settled, 2 samples)"
        )
    );
    // A move to the Trash has no capacity observation, which is not a zero.
    assert_eq!(
        label(handle, "history-observed-op_fixture_0000", cx).as_deref(),
        Some("No measurement in the journal")
    );
    assert_eq!(
        label(handle, "history-steps-op_fixture_0000", cx).as_deref(),
        Some("4 steps: 2 completed, 1 failed, 1 no action")
    );
    let (handle, _view) = open(FixtureScenario::Pressure, Screen::History, cx);
    assert_eq!(
        label(handle, "history-state-op_fixture_0002", cx).as_deref(),
        Some("Running")
    );
}

#[gpui_kit::test]
fn history_separates_no_journal_no_operation_and_a_failed_read(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::AgentAbsent, Screen::History, cx);
    assert_eq!(
        label(handle, "history-empty", cx).as_deref(),
        Some("No journal exists in the state directory.")
    );
    let (handle, _view) = open(FixtureScenario::Unavailable, Screen::History, cx);
    assert_eq!(label(handle, "history-empty", cx), None);
    assert!(label(handle, "history-operations-reason", cx).is_some());
    let problem = label(handle, "history-problem-0", cx).expect("problem");
    assert!(problem.starts_with("Problem: "), "{problem}");
}

#[gpui_kit::test]
fn diagnostics_shows_each_capability_with_its_state_and_fix(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Diagnostics, cx);
    assert_eq!(
        label(handle, "diagnostics-verdict", cx).as_deref(),
        Some("Ready")
    );
    assert_eq!(
        label(handle, "diagnostics-level-privacy.full_disk_access", cx).as_deref(),
        Some("Denied")
    );
    let fix = label(handle, "diagnostics-fix-privacy.full_disk_access", cx).expect("fix");
    assert!(fix.starts_with("Fix: Open System Settings"), "{fix}");
    assert_eq!(
        label(handle, "diagnostics-agent-state", cx).as_deref(),
        Some("Run state in the record: running")
    );
    assert_eq!(label(handle, "diagnostics-start-failure-pill", cx), None);
}

#[gpui_kit::test]
fn diagnostics_shows_a_probe_with_no_result_and_a_start_failure(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Unavailable, Screen::Diagnostics, cx);
    assert_eq!(
        label(handle, "diagnostics-verdict", cx).as_deref(),
        Some("Not verified")
    );
    assert_eq!(
        label(handle, "diagnostics-level-metrics.memory", cx).as_deref(),
        Some("Unknown")
    );
    assert!(label(handle, "diagnostics-agent-none", cx).is_some());
    assert!(label(handle, "diagnostics-problem-0", cx).is_some());
    let (handle, _view) = open(FixtureScenario::AgentAbsent, Screen::Diagnostics, cx);
    assert_eq!(
        label(handle, "diagnostics-start-failure-pill", cx).as_deref(),
        Some("Start failed")
    );
    assert_eq!(
        label(handle, "diagnostics-agent-none", cx).as_deref(),
        Some("No journal exists in the state directory.")
    );
    assert_eq!(
        label(handle, "diagnostics-journal-present", cx).as_deref(),
        Some("Exists: No")
    );
}

#[gpui_kit::test]
fn diagnostics_has_a_labeled_list_for_the_agent_and_for_this_window(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Diagnostics, cx);
    assert_eq!(
        label(handle, "diagnostics-list-agent", cx).as_deref(),
        Some("Agent")
    );
    assert_eq!(
        label(handle, "diagnostics-list-window", cx).as_deref(),
        Some("This window")
    );
    assert_eq!(
        label(handle, "diagnostics-agent-verdict", cx).as_deref(),
        Some("Ready")
    );
    assert_eq!(
        label(handle, "diagnostics-agent-summary-age", cx).as_deref(),
        Some("Status record written: 12 s ago")
    );
    assert_eq!(label(handle, "diagnostics-agent-summary-none", cx), None);
    let scope = label(handle, "diagnostics-scope", cx).expect("scope");
    assert!(
        scope.contains("not the capabilities of the agent"),
        "{scope}"
    );

    let (handle, _view) = open(FixtureScenario::Pressure, Screen::Diagnostics, cx);
    assert_eq!(
        label(handle, "diagnostics-agent-verdict", cx).as_deref(),
        Some("Blocked")
    );
    assert_eq!(
        label(
            handle,
            "diagnostics-agent-missing-privacy.full_disk_access",
            cx
        )
        .as_deref(),
        Some("privacy.full_disk_access: not available to the agent")
    );
}

#[gpui_kit::test]
fn the_agent_list_is_unavailable_with_a_reason_when_no_current_summary_exists(
    cx: &mut TestAppContext,
) {
    for (scenario, expected) in [
        (FixtureScenario::Stale, "the status record is 12 min old"),
        (FixtureScenario::Drift, "has no capability check"),
        (
            FixtureScenario::Unavailable,
            "cannot be read in this fixture",
        ),
        (FixtureScenario::AgentAbsent, "no journal exists"),
    ] {
        let (handle, _view) = open(scenario, Screen::Diagnostics, cx);
        let reason = label(handle, "diagnostics-agent-summary-none", cx)
            .unwrap_or_else(|| panic!("no reason for {scenario:?}"));
        assert!(
            reason.starts_with("No agent capability summary: "),
            "{scenario:?}: {reason}"
        );
        assert!(reason.contains(expected), "{scenario:?}: {reason}");
        assert_eq!(label(handle, "diagnostics-agent-verdict", cx), None);
        // The list of this window stays.
        assert!(label(handle, "diagnostics-list-window", cx).is_some());
    }
}

#[gpui_kit::test]
fn history_filters_sorts_and_opens_the_detail_of_one_operation(cx: &mut TestAppContext) {
    let (handle, _view) = open(FixtureScenario::Pressure, Screen::History, cx);
    let bound = label(handle, "history-bound", cx).expect("bound");
    assert!(bound.contains("not to the whole journal"), "{bound}");
    assert!(bound.ends_with("7 of 7 shown."), "{bound}");
    // The trigger filter: the values come in the order of the read, newest
    // first (global_critical_memory, disk_pressure, manual, ...), so
    // "manual" has index 2.
    click(handle, "history-filter-trigger-2", cx);
    let bound = label(handle, "history-bound", cx).expect("bound");
    assert!(bound.ends_with("3 of 7 shown."), "{bound}");
    assert!(label(handle, "history-operation-op_fixture_0000", cx).is_some());
    assert_eq!(label(handle, "history-operation-op_fixture_0001", cx), None);
    click(handle, "history-filter-trigger-all", cx);
    let bound = label(handle, "history-bound", cx).expect("bound");
    assert!(bound.ends_with("7 of 7 shown."), "{bound}");

    click(handle, "history-sort-outcome", cx);
    assert!(label(handle, "history-sort-outcome", cx).is_some());

    click(handle, "history-details-op_fixture_0000", cx);
    assert_eq!(
        label(handle, "history-detail-trigger", cx).as_deref(),
        Some("Trigger: Manual. Started by a coding agent (declares itself \"claude-code\")")
    );
    assert!(
        label(handle, "history-detail-step-step_fixture_0000_2", cx)
            .expect("step")
            .starts_with("Step Failed: ")
    );
    let target = label(handle, "history-detail-target-1", cx).expect("target");
    assert!(
        target.contains("error target_protected at admission"),
        "{target}"
    );
    assert_eq!(
        label(handle, "history-detail-error-0", cx).as_deref(),
        Some("Error: target_protected at admission")
    );
    assert_eq!(
        label(handle, "history-detail-observed-0", cx).as_deref(),
        Some("No measurement in the journal")
    );
    click(handle, "history-detail-close", cx);
    assert_eq!(label(handle, "history-detail-trigger", cx), None);
}

#[gpui_kit::test]
fn history_has_no_filter_when_nothing_was_read(cx: &mut TestAppContext) {
    for scenario in [FixtureScenario::Unavailable, FixtureScenario::AgentAbsent] {
        let (handle, _view) = open(scenario, Screen::History, cx);
        assert_eq!(label(handle, "history-bound", cx), None, "{scenario:?}");
        assert_eq!(label(handle, "history-filter-trigger-all", cx), None);
    }
}

/// An open incident stops the continuous effects of Overview from the
/// first frame: the window reads the controller record at once. With no
/// incident and Normal pressure the effects may run.
#[gpui_kit::test]
fn an_open_incident_stops_the_continuous_effects(cx: &mut TestAppContext) {
    let (_handle, quiet) = open(FixtureScenario::Healthy, Screen::Overview, cx);
    let (_handle, incident) = open(FixtureScenario::Drift, Screen::Overview, cx);
    cx.update(|cx| {
        let quiet = quiet.read(cx).model().read(cx);
        let incident = incident.read(cx).model().read(cx);
        let gate = |model| svalnir_gui::screens::common::motion_gate(model, false, true);
        let calm = gate(quiet);
        assert!(!calm.incident_open && calm.pressure_normal, "{calm:?}");
        let open_incident = gate(incident);
        assert!(open_incident.incident_open, "{open_incident:?}");
        assert!(!open_incident.continuous());
    });
}

/// A settings port that records each pane that the window asks for and
/// opens nothing.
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

#[gpui_kit::test]
fn a_denied_privacy_capability_opens_its_settings_pane(cx: &mut TestAppContext) {
    let port: Arc<RecordingSettings> = Arc::new(RecordingSettings::default());
    let shared: Arc<dyn svalnir_gui::platform::SettingsPort> = port.clone();
    cx.update(|cx| svalnir_gui::platform::install_settings_port(shared, cx));
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Diagnostics, cx);
    // The fixture denies Full Disk Access: its row has the button.
    let button = "diagnostics-open-settings-privacy.full_disk_access";
    assert!(label(handle, button, cx).is_some());
    let note = label(
        handle,
        "diagnostics-settings-note-privacy.full_disk_access",
        cx,
    )
    .expect("note");
    assert!(note.contains("Full Disk Access"), "{note}");
    assert!(note.contains("changes no permission"), "{note}");
    // A row with no privacy cause has none.
    assert_eq!(
        label(
            handle,
            "diagnostics-open-settings-system.integrity_protection",
            cx
        ),
        None
    );
    click(handle, button, cx);
    assert_eq!(
        *port.0.lock().unwrap(),
        [svalnir_gui::platform::SettingsPane::FullDiskAccess]
    );
    assert_eq!(
        label(
            handle,
            "diagnostics-settings-problem-privacy.full_disk_access",
            cx
        ),
        None
    );
}

#[gpui_kit::test]
fn a_pane_that_does_not_open_gives_a_problem_line(cx: &mut TestAppContext) {
    cx.update(|cx| svalnir_gui::platform::install_settings_port(Arc::new(RefusingSettings), cx));
    let (handle, _view) = open(FixtureScenario::Healthy, Screen::Diagnostics, cx);
    click(
        handle,
        "diagnostics-open-settings-privacy.full_disk_access",
        cx,
    );
    let problem = label(
        handle,
        "diagnostics-settings-problem-privacy.full_disk_access",
        cx,
    )
    .expect("problem line");
    assert!(
        problem.starts_with("Problem: the system did not open"),
        "{problem}"
    );
}
