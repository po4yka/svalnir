//! UI tests of the keyboard path of `DESIGN.md` section 9: each control has
//! an accessible label, Tab reaches it in a fixed order that Shift-Tab
//! reverses, and a stop with the focus is in the visible part of the window.
#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Entity, Point, Role, TestAppContext,
    base::{ReduceMotionPreference, set_reduce_motion_preference},
    px, size,
    test::{ElementSnapshot, TestQueryExt as _, TestWindowExt as _},
};
use std::{collections::BTreeSet, sync::Arc, time::SystemTime};
use svalnir_gui::{
    actions::fixture::ActionScript,
    app::open_main_window,
    data::{
        first_run::FixtureFirstRun,
        fixture::{FixtureScenario, FixtureSource},
        model::Loadable,
        records::Protection,
        store::AppModel,
    },
    shell::{
        nav::{self, Screen},
        window::MainWindow,
    },
    status_item::{MenuCommand, MenuRow, status_view},
};

/// The roles of a control that a person operates.
const CONTROLS: [Role; 9] = [
    Role::Button,
    Role::CheckBox,
    Role::Switch,
    Role::RadioButton,
    Role::Tab,
    Role::Link,
    Role::ComboBox,
    Role::Slider,
    Role::TextInput,
];

/// The most stops that a cycle of one view can have.
const MAX_STOPS: usize = 160;

fn open_source(
    source: FixtureSource,
    screen: Screen,
    height: f32,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    // Reduce Motion stops the continuous effects, which make each step of
    // a Tab cycle slow; the focus path does not depend on them.
    cx.update(|cx| set_reduce_motion_preference(ReduceMotionPreference::Reduce, cx));
    let (handle, view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1280.0), px(height))),
            Arc::new(source),
            None,
            cx,
        )
        .expect("open test window")
    });
    cx.run_until_parked();
    press(handle, &format!("cmd-{}", screen.index() + 1), cx);
    (handle, view)
}

fn open(
    screen: Screen,
    height: f32,
    cx: &mut TestAppContext,
) -> (AnyWindowHandle, Entity<MainWindow>) {
    open_source(
        FixtureSource::new(FixtureScenario::Healthy),
        screen,
        height,
        cx,
    )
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

fn elements(handle: AnyWindowHandle, cx: &mut TestAppContext) -> Vec<ElementSnapshot> {
    let mut nodes: Vec<ElementSnapshot> = Vec::new();
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        nodes = window.elements();
    })
    .unwrap();
    nodes
}

/// The element ID of a snapshot: the last part of its path.
fn id_of(node: &ElementSnapshot) -> String {
    node.path()
        .last()
        .map_or_else(String::new, ToString::to_string)
}

fn in_a_dialog(node: &ElementSnapshot) -> bool {
    node.path()
        .iter()
        .any(|id| id.to_string().starts_with("dialog-instance"))
}

fn is_control(node: &ElementSnapshot) -> bool {
    node.role().is_some_and(|role| CONTROLS.contains(&role))
}

/// The identity of a snapshot: its path with no view entity, which
/// differs between two windows. Two stops can have the same element ID
/// (the caret of each sidebar item).
fn key_of(node: &ElementSnapshot) -> String {
    node.path()
        .iter()
        .map(ToString::to_string)
        .filter(|part| !part.starts_with("View("))
        .collect::<Vec<_>>()
        .join("/")
}

/// One stop of a Tab cycle.
#[derive(Debug, Clone, PartialEq)]
struct Stop {
    key: String,
    id: String,
    label: Option<String>,
    visible: bool,
}

/// The stop that has the focus: the observed element with the focus whose
/// path is the longest, so a container that holds the focus does not hide
/// the control in it. `None` when an element with no observation, or no
/// element, has the focus.
fn focused(handle: AnyWindowHandle, cx: &mut TestAppContext) -> Option<Stop> {
    let mut stop: Option<Stop> = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        stop = window
            .elements()
            .into_iter()
            .filter(|node| node.focused() == Some(true))
            .max_by_key(|node| node.path().len())
            .map(|node| Stop {
                key: key_of(&node),
                id: id_of(&node),
                label: node.label().map(str::to_owned),
                visible: node.visible(),
            });
    })
    .unwrap();
    stop
}

/// The stops that `key` reaches, from the first stop after the current
/// focus until the cycle comes back to the first stop.
fn cycle(handle: AnyWindowHandle, key: &str, cx: &mut TestAppContext) -> Vec<Stop> {
    let mut stops: Vec<Stop> = Vec::new();
    for _ in 0..MAX_STOPS {
        press(handle, key, cx);
        let stop: Stop = focused(handle, cx).unwrap_or_else(|| {
            panic!(
                "{key} after {:?} gave the focus to no element with a label and an observation",
                stops.last().map(|s| &s.id)
            )
        });
        if stops.first().is_some_and(|first| first.key == stop.key) {
            return stops;
        }
        stops.push(stop);
    }
    panic!("the cycle has more than {MAX_STOPS} stops: {stops:?}");
}

fn ids(stops: &[Stop]) -> Vec<String> {
    stops.iter().map(|stop| stop.id.clone()).collect()
}

fn keys(stops: &[Stop]) -> Vec<String> {
    stops.iter().map(|stop| stop.key.clone()).collect()
}

/// Checks the keyboard path of the window in its current state: each
/// visible control has a label and is in the Tab cycle, each stop has a
/// label and is visible when it has the focus, and Shift-Tab reverses the
/// order. Returns the order.
fn check_keyboard_path(
    handle: AnyWindowHandle,
    what: &str,
    in_dialog: bool,
    cx: &mut TestAppContext,
) -> Vec<String> {
    let controls: Vec<ElementSnapshot> = elements(handle, cx)
        .into_iter()
        .filter(|node| is_control(node) && node.disabled() != Some(true))
        // A dialog keeps the focus: only its own controls count.
        .filter(|node| !in_dialog || in_a_dialog(node))
        .collect();
    for node in &controls {
        assert!(
            node.label().is_some_and(|label| !label.trim().is_empty()),
            "{what}: control {} has no accessible label",
            id_of(node)
        );
    }
    let forward: Vec<Stop> = cycle(handle, "tab", cx);
    for stop in &forward {
        assert!(
            stop.label
                .as_deref()
                .is_some_and(|label| !label.trim().is_empty()),
            "{what}: stop {} has no accessible label",
            stop.id
        );
        assert!(
            stop.visible,
            "{what}: stop {} has the focus outside the visible part",
            stop.id
        );
    }
    let order: Vec<String> = ids(&forward);
    let order_keys: Vec<String> = keys(&forward);
    for node in &controls {
        // A control with no focus binding of its own (an item of the
        // sidebar) has its keys, not a Tab stop.
        if node.focused().is_some() {
            assert!(
                order_keys.contains(&key_of(node)),
                "{what}: Tab does not reach {} ({:?}); order {order:?}",
                id_of(node),
                node.label()
            );
        }
    }
    let mut backward: Vec<String> = keys(&cycle(handle, "shift-tab", cx));
    assert_eq!(
        backward.iter().collect::<BTreeSet<_>>(),
        order_keys.iter().collect::<BTreeSet<_>>(),
        "{what}: Shift-Tab reaches other stops"
    );
    backward.reverse();
    let start: usize = backward
        .iter()
        .position(|key| *key == order_keys[0])
        .unwrap();
    backward.rotate_left(start);
    assert_eq!(
        backward, order_keys,
        "{what}: Shift-Tab does not reverse Tab"
    );
    order
}

/// The keyboard path of `screen`: labels, a fixed order that a second
/// window repeats, Shift-Tab, and a visible stop. The window is short, so
/// that the content scrolls to a stop below the visible part.
fn check_screen(screen: Screen, cx: &mut TestAppContext) {
    let (handle, _view) = open(screen, 720.0, cx);
    let order = check_keyboard_path(handle, screen.title(), false, cx);
    // The header of the sidebar comes first, then the content.
    assert_eq!(order[0], "collapse", "{}: {order:?}", screen.title());
    let (again, _view) = open(screen, 720.0, cx);
    assert_eq!(
        ids(&cycle(again, "tab", cx)),
        order,
        "{}: the order differs in a second window",
        screen.title()
    );
}

#[gpui_kit::test]
fn overview_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Overview, cx);
}

#[gpui_kit::test]
fn storage_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Storage, cx);
}

#[gpui_kit::test]
fn memory_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Memory, cx);
}

#[gpui_kit::test]
fn applications_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Applications, cx);
}

#[gpui_kit::test]
fn automation_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Automation, cx);
}

#[gpui_kit::test]
fn history_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::History, cx);
}

#[gpui_kit::test]
fn diagnostics_has_a_labeled_fixed_and_visible_tab_order(cx: &mut TestAppContext) {
    check_screen(Screen::Diagnostics, cx);
}

#[gpui_kit::test]
fn the_storage_screen_after_a_scan_has_the_keyboard_path(cx: &mut TestAppContext) {
    let (handle, _view) = open(Screen::Storage, 720.0, cx);
    click(handle, "scan-start", cx);
    let order = check_keyboard_path(handle, "Storage after a scan", false, cx);
    for id in ["layout-control", "metric-control", "scan-rescan"] {
        assert!(order.contains(&id.to_owned()), "{id} not in {order:?}");
    }
}

#[gpui_kit::test]
fn the_first_run_view_has_the_keyboard_path(cx: &mut TestAppContext) {
    let (handle, _view) = open_source(
        FixtureSource::new(FixtureScenario::Healthy).with_first_run(FixtureFirstRun::NoAgent),
        Screen::Overview,
        720.0,
        cx,
    );
    let order = check_keyboard_path(handle, "First run", false, cx);
    assert!(order.contains(&"first-run-check".to_owned()), "{order:?}");
}

/// The focus stays inside a dialog, `first` is its first stop, and each
/// stop has a label.
fn check_dialog(
    handle: AnyWindowHandle,
    what: &str,
    first: &str,
    cx: &mut TestAppContext,
) -> Vec<String> {
    // A confirmation gives its first stop the focus when it opens.
    let opened: Option<Stop> = focused(handle, cx);
    assert_eq!(
        opened.as_ref().map(|stop| stop.id.as_str()),
        Some(first),
        "{what}: the focus at open"
    );
    let order = check_keyboard_path(handle, what, true, cx);
    assert!(order.contains(&first.to_owned()), "{what}: {order:?}");
    for id in ["collapse", "caret", "scan-start"] {
        assert!(
            !order.contains(&id.to_owned()),
            "{what}: Tab left the dialog: {order:?}"
        );
    }
    order
}

fn stoppable_instance(view: &Entity<MainWindow>, cx: &mut TestAppContext) -> String {
    cx.update(|cx| {
        let model: &AppModel = view.read(cx).model().read(cx);
        match &model.processes {
            Loadable::Ready(processes) => processes
                .applications
                .iter()
                .find(|row| row.protection == Protection::NotProtected)
                .map(|row| row.instance.clone()),
            _ => None,
        }
        .expect("a group that is not protected")
    })
}

#[gpui_kit::test]
fn each_confirmation_starts_at_its_cancel_button_and_keeps_the_focus(cx: &mut TestAppContext) {
    let (handle, _view) = open(Screen::Automation, 900.0, cx);
    click(handle, "automation-enable-memory-guard", cx);
    check_dialog(handle, "Enable", "confirm-cancel", cx);
    // A confirmation that opens again gives Cancel the focus again.
    press(handle, "escape", cx);
    click(handle, "automation-enable-memory-guard", cx);
    assert_eq!(
        focused(handle, cx).map(|stop| stop.id),
        Some("confirm-cancel".to_owned())
    );

    let (handle, _view) = open(Screen::History, 3200.0, cx);
    click(handle, "prune-open", cx);
    check_dialog(handle, "Delete history", "confirm-cancel", cx);

    let (handle, view) = open(Screen::Applications, 900.0, cx);
    let instance: String = stoppable_instance(&view, cx);
    click(handle, &format!("applications-stop-{instance}"), cx);
    let order = check_dialog(handle, "Stop", "confirm-cancel", cx);
    // The list of the bound processes is a stop, so its scroll keys work.
    assert!(order.contains(&"confirm-targets".to_owned()), "{order:?}");

    let (handle, _view) = open(Screen::Storage, 3200.0, cx);
    click(handle, "cleanup-plan-project.dependency-directory", cx);
    let order = check_dialog(handle, "Cleanup plan", "confirm-cancel", cx);
    assert!(order.contains(&"confirm-targets".to_owned()), "{order:?}");
}

#[gpui_kit::test]
fn the_about_dialog_has_one_close_control(cx: &mut TestAppContext) {
    let (handle, view) = open(Screen::Overview, 900.0, cx);
    cx.update_window(handle, |_, window, cx| {
        let model: Entity<AppModel> = view.read(cx).model().clone();
        svalnir_gui::screens::about::open_about(&model, window, cx);
    })
    .unwrap();
    cx.run_until_parked();
    let order = check_keyboard_path(handle, "About", true, cx);
    assert_eq!(
        order
            .iter()
            .filter(|id| id.as_str() == "about-close" || id.as_str() == "close")
            .count(),
        1,
        "{order:?}"
    );
}

/// The Scan button goes away when the scan starts. The focus went with it,
/// and Tab then reached no stop.
#[gpui_kit::test]
fn tab_works_after_the_focused_control_goes_away(cx: &mut TestAppContext) {
    let (handle, _view) = open(Screen::Storage, 720.0, cx);
    for _ in 0..MAX_STOPS {
        press(handle, "tab", cx);
        if focused(handle, cx).is_some_and(|stop| stop.id == "scan-start") {
            break;
        }
    }
    assert_eq!(
        focused(handle, cx).map(|stop| stop.id).as_deref(),
        Some("scan-start")
    );
    press(handle, "enter", cx);
    assert!(
        elements(handle, cx)
            .iter()
            .all(|node| id_of(node) != "scan-start")
    );
    press(handle, "tab", cx);
    assert!(focused(handle, cx).is_some(), "Tab reached no stop");
}

#[gpui_kit::test]
fn the_content_scrolls_to_a_stop_below_the_visible_part(cx: &mut TestAppContext) {
    let (handle, view) = open(Screen::Storage, 720.0, cx);
    let target: &str = "cleanup-plan-project.dependency-directory";
    for _ in 0..MAX_STOPS {
        press(handle, "tab", cx);
        if focused(handle, cx).is_some_and(|stop| stop.id == target) {
            break;
        }
    }
    let stop: Stop = focused(handle, cx).expect("a stop");
    assert_eq!(stop.id, target);
    assert!(stop.visible, "{stop:?}");
    assert!(cx.update(|cx| view.read(cx).scroll_offset_y()) < 0.0);
}

#[gpui_kit::test]
fn a_segmented_control_is_a_labeled_radio_group_with_home_and_end(cx: &mut TestAppContext) {
    let (handle, _view) = open(Screen::Storage, 720.0, cx);
    click(handle, "scan-start", cx);
    let group = elements(handle, cx)
        .into_iter()
        .find(|node| id_of(node) == "layout-control")
        .expect("layout control");
    assert_eq!(group.role(), Some(Role::RadioGroup));
    assert_eq!(group.label(), Some("Chart layout"));
    for _ in 0..MAX_STOPS {
        press(handle, "tab", cx);
        if focused(handle, cx).is_some_and(|stop| stop.id == "layout-control") {
            break;
        }
    }
    assert_eq!(
        focused(handle, cx).map(|stop| stop.id).as_deref(),
        Some("layout-control")
    );
    let options = |cx: &mut TestAppContext| -> Vec<(String, Option<bool>)> {
        elements(handle, cx)
            .into_iter()
            .filter(|node| {
                node.role() == Some(Role::RadioButton) && id_of(node).starts_with("layout-")
            })
            .map(|node| (id_of(&node), node.checked()))
            .collect()
    };
    press(handle, "end", cx);
    let after_end = options(cx);
    assert!(after_end.len() > 1, "{after_end:?}");
    assert_eq!(
        after_end.last().map(|o| o.1),
        Some(Some(true)),
        "{after_end:?}"
    );
    press(handle, "home", cx);
    let after_home = options(cx);
    assert_eq!(
        after_home.first().map(|o| o.1),
        Some(Some(true)),
        "{after_home:?}"
    );
    assert_eq!(
        after_home.iter().filter(|o| o.1 == Some(true)).count(),
        1,
        "{after_home:?}"
    );
}

/// The menu of the status item is a native menu, which `AppKit` gives the
/// keyboard path. Each command has a title, and the order is fixed.
#[gpui_kit::test]
fn the_menu_bar_commands_have_titles_in_a_fixed_order(cx: &mut TestAppContext) {
    cx.update(gpui_kit::init);
    let model: Entity<AppModel> = cx.update(|cx| {
        cx.new(|cx| {
            AppModel::new(
                Arc::new(
                    FixtureSource::new(FixtureScenario::Healthy).with_actions(ActionScript::Accept),
                ),
                cx,
            )
        })
    });
    cx.run_until_parked();
    let view = cx.update(|cx| status_view(model.read(cx), SystemTime::now()));
    assert_ne!(view.label.trim(), "");
    let commands: Vec<(&str, MenuCommand)> = view
        .rows
        .iter()
        .filter_map(|row| match row {
            MenuRow::Command { title, command, .. } => Some((*title, *command)),
            _ => None,
        })
        .collect();
    for (title, command) in &commands {
        assert!(!title.trim().is_empty(), "{command:?}");
    }
    let order: Vec<MenuCommand> = commands.iter().map(|c| c.1).collect();
    assert!(order.len() >= 3, "{order:?}");
    assert_eq!(
        order[order.len() - 3..],
        [
            MenuCommand::OpenWindow,
            MenuCommand::About,
            MenuCommand::Quit
        ],
        "{order:?}"
    );
}
