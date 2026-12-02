//! The keyboard focus of `DESIGN.md` section 9: the focus ring, and the
//! reveal of a focus stop that is outside the visible part of the content.
//!
//! GPUI does not scroll a container to the element that gets the keyboard
//! focus. A focus stop therefore carries a probe ([`probe`] or
//! [`probe_within`]): while the stop has the focus, the probe records its
//! bounds at each prepaint. The main window reads the record before the
//! next frame and scrolls the content when the stop is outside the visible
//! part ([`reveal_offset`]).

use crate::theme::tokens::{Tokens, to_hsla};
use gpui_kit::{
    AnyElement, App, Bounds, Div, ElementId, FocusHandle, Global, InteractiveElement as _,
    IntoElement, ParentElement as _, Pixels, RenderOnce, ScrollHandle, SharedString, Styled as _,
    Window, canvas, div, point, px,
};

/// The space between a stop and its focus ring, and the ring width.
const RING_OFFSET: f32 = 2.0;
const RING_WIDTH: f32 = 2.0;

/// The focus ring of a stop that has the keyboard focus: a 2 px frame in
/// `brand`, 2 px outside the stop, drawn over it. `radius` is the corner of
/// the stop (`None` for a full pill or circle). GPUI draws a box shadow as a
/// filled shape, which fills a stop with no background, so the ring is a
/// frame and not a shadow. The stop must be a positioned parent
/// (`relative`) and must not clip its children.
#[must_use]
pub fn focus_frame(
    handle: &FocusHandle,
    window: &Window,
    tokens: &Tokens,
    radius: Option<Pixels>,
) -> Option<Div> {
    (handle.is_focused(window) && window.last_input_was_keyboard()).then(|| {
        let out: Pixels = px(-(RING_OFFSET + RING_WIDTH));
        let frame = div()
            .absolute()
            .top(out)
            .left(out)
            .right(out)
            .bottom(out)
            .border(px(RING_WIDTH))
            .border_color(to_hsla(tokens.brand));
        match radius {
            Some(radius) => frame.rounded(radius + px(RING_OFFSET + RING_WIDTH)),
            None => frame.rounded_full(),
        }
    })
}

/// The last focus stop that a probe saw with the focus, and its bounds in
/// window coordinates.
#[derive(Debug, Default)]
pub struct FocusedStop(Option<(FocusHandle, Bounds<Pixels>)>);

impl Global for FocusedStop {}

impl FocusedStop {
    /// The handle and the bounds of the focused stop of the last frame.
    #[must_use]
    pub fn get(cx: &App) -> Option<(FocusHandle, Bounds<Pixels>)> {
        cx.try_global::<Self>().and_then(|stop| stop.0.clone())
    }
}

fn record(handle: &FocusHandle, bounds: Bounds<Pixels>, window: &mut Window, cx: &mut App) {
    let stop: &mut FocusedStop = cx.default_global::<FocusedStop>();
    let changed: bool = stop
        .0
        .as_ref()
        .is_none_or(|(old, old_bounds)| old != handle || *old_bounds != bounds);
    if changed {
        stop.0 = Some((handle.clone(), bounds));
        // The window reads the record before the next frame. A refresh in
        // prepaint does nothing, so the next frame asks for it.
        window.on_next_frame(|window, _| window.refresh());
    }
}

/// A probe that fills its parent and records the bounds of the parent while
/// `handle` has the focus. Put it as the first child of the focus stop, so
/// that a probe of an element inside the stop is recorded after it.
pub fn probe(handle: &FocusHandle) -> impl IntoElement {
    let handle: FocusHandle = handle.clone();
    canvas(
        move |bounds, window, cx| {
            if handle.is_focused(window) {
                record(&handle, bounds, window, cx);
            }
        },
        |_, (), _, _| {},
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

/// A probe that records the bounds of its parent while the focus is on
/// `handle` or on an element inside it: for a component of `gpui-kit` that
/// keeps its focus handle to itself.
pub fn probe_within(handle: &FocusHandle) -> impl IntoElement {
    let handle: FocusHandle = handle.clone();
    canvas(
        move |bounds, window, cx| {
            if handle.contains_focused(window, cx) {
                record(&handle, bounds, window, cx);
            }
        },
        |_, (), _, _| {},
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

/// A component of `gpui-kit` that keeps its focus handle to itself, such
/// as a checkbox or an icon button, in a box with a probe: the box tracks
/// a focus scope of its own (not a focus stop), and the probe records the
/// bounds of the box while the focus is in it. `key` must be unique in the
/// window, for example the element ID of the component.
#[derive(IntoElement)]
pub struct Revealed {
    key: SharedString,
    child: AnyElement,
    fixed: bool,
}

impl std::fmt::Debug for Revealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Revealed")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Revealed {
    /// Puts `child` in a box with a probe.
    pub fn new(key: impl Into<SharedString>, child: impl IntoElement) -> Self {
        Self {
            key: key.into(),
            child: child.into_any_element(),
            fixed: false,
        }
    }

    /// Keeps the box at the size of its child, for a control that must not
    /// shrink next to a long value (the copy control).
    #[must_use]
    pub const fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }
}

impl RenderOnce for Revealed {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let handle: FocusHandle = window
            .use_keyed_state(
                ElementId::from(SharedString::from(format!("{}-reveal", self.key))),
                cx,
                |_, cx| cx.focus_handle(),
            )
            .read(cx)
            .clone();
        let block = div().track_focus(&handle).relative().flex();
        let block = if self.fixed {
            block.flex_shrink_0()
        } else {
            block.min_w_0()
        };
        block.child(probe_within(&handle)).child(self.child)
    }
}

/// The reveal of the focused stop in one scroll container.
#[derive(Debug, Default)]
pub struct Revealer {
    /// The stop that the container was last scrolled to.
    revealed: Option<FocusHandle>,
}

impl Revealer {
    /// One step before a frame: scrolls `scroll` so that the focus stop
    /// that has the focus inside `scope` is in the visible part. It scrolls
    /// one time for each stop that gets the focus, so a later scroll with
    /// the pointer stays.
    pub fn step(&mut self, scope: &FocusHandle, scroll: &ScrollHandle, window: &Window, cx: &App) {
        let Some((handle, bounds)) = FocusedStop::get(cx) else {
            return;
        };
        if !handle.contains_focused(window, cx) {
            self.revealed = None;
            return;
        }
        if !scope.contains_focused(window, cx) || self.revealed.as_ref() == Some(&handle) {
            return;
        }
        // Only the keyboard focus scrolls: a scroll after a click could move
        // the control away from the pointer before the button comes up.
        if !window.last_input_was_keyboard() {
            self.revealed = Some(handle);
            return;
        }
        let view: Bounds<Pixels> = scroll.bounds();
        if view.size.height <= px(0.0) {
            // The container has no layout yet; the next frame tries again.
            return;
        }
        self.revealed = Some(handle);
        let offset = scroll.offset();
        if let Some(y) = reveal_offset(
            (f32::from(bounds.top()), f32::from(bounds.bottom())),
            (f32::from(view.top()), f32::from(view.bottom())),
            f32::from(offset.y),
            f32::from(scroll.max_offset().y),
        ) {
            scroll.set_offset(point(offset.x, px(y)));
        }
    }
}

/// The space that a revealed stop keeps from the edge of the visible part.
pub const REVEAL_MARGIN: f32 = 16.0;

/// The vertical scroll offset that shows the stop with `top` and `bottom`
/// (window coordinates) in the visible part from `view_top` to
/// `view_bottom`, or `None` when no scroll is necessary. `offset` is the
/// current offset (zero or negative) and `max` the largest scroll
/// distance. A stop that is taller than the visible part shows its top at
/// the margin.
#[must_use]
pub fn reveal_offset(
    (top, bottom): (f32, f32),
    (view_top, view_bottom): (f32, f32),
    offset: f32,
    max: f32,
) -> Option<f32> {
    let low: f32 = view_top + REVEAL_MARGIN;
    let high: f32 = view_bottom - REVEAL_MARGIN;
    let next: f32 = if top < view_top || ((bottom - top) > (high - low) && top > low) {
        offset + (low - top)
    } else if bottom > view_bottom {
        offset - (bottom - high)
    } else {
        return None;
    };
    let next: f32 = next.clamp(-max.max(0.0), 0.0);
    ((next - offset).abs() > 0.5).then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_in_the_visible_part_does_not_scroll() {
        assert_eq!(
            reveal_offset((100.0, 130.0), (50.0, 600.0), 0.0, 1000.0),
            None
        );
    }

    #[test]
    fn a_stop_below_scrolls_up_to_the_margin() {
        let next = reveal_offset((700.0, 730.0), (50.0, 600.0), 0.0, 1000.0).unwrap();
        assert!((next - -146.0).abs() < 1e-3, "{next}");
    }

    #[test]
    fn a_stop_above_scrolls_down_to_the_margin() {
        let next = reveal_offset((10.0, 40.0), (50.0, 600.0), -300.0, 1000.0).unwrap();
        assert!((next - -244.0).abs() < 1e-3, "{next}");
    }

    #[test]
    fn the_offset_stays_in_the_scroll_range() {
        assert_eq!(
            reveal_offset((10.0, 40.0), (50.0, 600.0), -20.0, 1000.0),
            Some(0.0)
        );
        assert_eq!(
            reveal_offset((900.0, 930.0), (50.0, 600.0), -990.0, 1000.0),
            Some(-1000.0)
        );
    }

    #[test]
    fn a_tall_stop_shows_its_top() {
        let next = reveal_offset((300.0, 1200.0), (50.0, 600.0), 0.0, 2000.0).unwrap();
        assert!((next - -234.0).abs() < 1e-3, "{next}");
    }
}
