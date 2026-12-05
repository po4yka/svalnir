#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test code fails by panicking"
)]

use gpui_kit::{
    AnyWindowHandle, AppContext as _, Bounds, Point, TestAppContext, px, size,
    test::TestWindowExt as _,
};
use std::sync::Arc;
use svalnir_gui::{
    app::open_main_window,
    data::fixture::{FixtureScenario, FixtureSource},
    shell::nav,
};

fn open(scenario: FixtureScenario, cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(9000.0))),
            Arc::new(FixtureSource::new(scenario)),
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

fn click(handle: AnyWindowHandle, id: &str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click(id.to_owned(), cx);
    })
    .unwrap();
    cx.run_until_parked();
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
fn the_duplicate_groups_keep_one_copy_and_open_a_trash_plan(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    assert!(label_of(handle, "duplicates-idle", cx).is_some());
    click(handle, "duplicates-find", cx);
    let summary = label_of(handle, "duplicates-summary", cx).expect("summary");
    assert!(summary.contains("6 groups of identical files"), "{summary}");
    assert!(summary.contains("unknown size for 1 group."), "{summary}");
    let group = label_of(handle, "duplicate-group-0", cx).expect("group");
    assert!(group.starts_with("2 copies of "), "{group}");
    assert!(group.ends_with(" returns"), "{group}");
    let downloads = label_of(handle, "duplicate-copy-0-0", cx).expect("copy");
    assert!(
        downloads.ends_with("/Downloads/macOS-installer.dmg"),
        "{downloads}"
    );
    assert_eq!(
        label_of(handle, "duplicates-off", cx).as_deref(),
        Some("Plan is off: Mark one or more copies.")
    );

    click(handle, "duplicate-copy-0-0-box", cx);
    let marked = label_of(handle, "duplicate-copy-0-0", cx).expect("copy");
    assert!(
        marked.starts_with("Marked for the Trash plan: "),
        "{marked}"
    );
    click(handle, "duplicate-copy-0-1-box", cx);
    let kept = label_of(handle, "duplicate-copy-0-1", cx).expect("copy");
    assert!(!kept.starts_with("Marked"), "the last copy stays: {kept}");
    assert_eq!(
        label_of(handle, "duplicates-selection", cx).as_deref(),
        Some("1 copy is marked for a Trash plan.")
    );
    assert!(label_of(handle, "duplicates-off", cx).is_none());

    click(handle, "duplicates-review", cx);
    let object = label_of(handle, "confirm-object", cx).expect("object");
    assert!(
        object.starts_with("The Trash plan binds the 1 marked copy of the saved duplicate result"),
        "{object}"
    );
    let estimate = label_of(handle, "confirm-estimate", cx).expect("estimate");
    assert!(
        estimate.starts_with("A move to the Trash reclaims no capacity"),
        "{estimate}"
    );
    assert_eq!(
        label_of(handle, "confirm-ok", cx).as_deref(),
        Some("Move 1 entry to the Trash")
    );
    click(handle, "confirm-ok", cx);
    let state = label_of(handle, "duplicates-plan-state", cx).expect("state line");
    assert!(state.starts_with("Running: "), "{state}");
}

#[gpui_kit::test]
fn marking_all_but_the_suggested_copies_keeps_one_copy_of_each_group(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Healthy, cx);
    click(handle, "duplicates-find", cx);
    click(handle, "duplicates-mark-all", cx);
    assert_eq!(
        label_of(handle, "duplicates-selection", cx).as_deref(),
        Some("7 copies are marked for a Trash plan.")
    );
    let suggested = label_of(handle, "duplicate-copy-0-1", cx).expect("copy");
    assert!(!suggested.starts_with("Marked"), "{suggested}");
    click(handle, "duplicates-clear", cx);
    assert_eq!(
        label_of(handle, "duplicates-selection", cx).as_deref(),
        Some("No copy is marked for a Trash plan.")
    );
}

#[gpui_kit::test]
fn a_failed_detection_says_why(cx: &mut TestAppContext) {
    let handle = open(FixtureScenario::Unavailable, cx);
    click(handle, "duplicates-find", cx);
    let failed = label_of(handle, "duplicates-failed", cx);
    let refused = failed.is_some_and(|text| text.starts_with("The detection did not run: "));
    assert!(refused);
}
