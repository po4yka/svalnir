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

fn open(cx: &mut TestAppContext) -> AnyWindowHandle {
    cx.update(gpui_kit::init);
    cx.update(nav::bind_keys);
    let (handle, _view) = cx.update(|cx| {
        open_main_window(
            Bounds::new(Point::default(), size(px(1120.0), px(4000.0))),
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
    handle
}

fn label_of(handle: AnyWindowHandle, id: &str, cx: &mut TestAppContext) -> Option<String> {
    let mut label: Option<String> = None;
    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        label = window
            .try_find(id.to_owned())
            .map(|node| node.label().unwrap_or_default().to_owned());
    })
    .unwrap();
    label
}

fn click(handle: AnyWindowHandle, id: &'static str, cx: &mut TestAppContext) {
    cx.update_window(handle, |_, window, cx| window.click(id, cx))
        .unwrap();
    cx.run_until_parked();
}

fn row_names(handle: AnyWindowHandle, cx: &mut TestAppContext) -> Vec<String> {
    (0..30)
        .map_while(|index| label_of(handle, &format!("kinds-row-{index}"), cx))
        .map(|label| label.split(',').next().unwrap_or_default().to_owned())
        .collect()
}

#[gpui_kit::test]
fn the_filters_of_the_kind_view_select_the_rows(cx: &mut TestAppContext) {
    let handle = open(cx);
    assert!(label_of(handle, "kinds-idle", cx).is_some());
    click(handle, "scan-start", cx);

    let totals = label_of(handle, "kinds-totals", cx).expect("totals");
    assert!(totals.starts_with("Video: 415 files · "), "{totals}");
    assert!(totals.contains(" allocated · ") && totals.ends_with(" logical"));
    assert_eq!(
        row_names(handle, cx),
        ["talk-2026.mov", "trip-iceland.mp4", "screen-recording.mov"]
    );
    let caption = label_of(handle, "kinds-caption", cx).expect("caption");
    assert!(
        caption.contains("412 more files of this kind are not kept"),
        "{caption}"
    );

    assert_eq!(
        label_of(handle, "kinds-folder-0", cx).as_deref(),
        Some("Movies")
    );
    click(handle, "kinds-folder-1", cx);
    assert_eq!(row_names(handle, cx), ["screen-recording.mov"]);

    click(handle, "kinds-folder-all", cx);
    click(handle, "kinds-age-year", cx);
    assert_eq!(row_names(handle, cx), ["trip-iceland.mp4"]);
    click(handle, "kinds-age-month", cx);
    assert_eq!(row_names(handle, cx), ["trip-iceland.mp4"]);
    click(handle, "kinds-age-any", cx);

    click(handle, "kinds-kind-installer_image", cx);
    let totals = label_of(handle, "kinds-totals", cx).expect("totals");
    assert!(
        totals.starts_with("Installer images: 6 files · "),
        "{totals}"
    );
    assert_eq!(
        row_names(handle, cx),
        ["Xcode_17.xip", "ubuntu-26.04.iso", "Docker.dmg"]
    );

    click(handle, "kinds-filter", cx);
    cx.update_window(handle, |_, window, cx| window.input("UBU", cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(row_names(handle, cx), ["ubuntu-26.04.iso"]);
    cx.update_window(handle, |_, window, cx| window.input("x", cx))
        .unwrap();
    cx.run_until_parked();
    assert_eq!(row_names(handle, cx), Vec::<String>::new());
    assert!(label_of(handle, "kinds-empty", cx).is_some());
}
