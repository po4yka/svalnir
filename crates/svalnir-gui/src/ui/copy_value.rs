//! The copy control of a mono value that a person uses in a terminal: a
//! target ID, a PID, an executable path, an operation ID, a plan ID, and a
//! plan digest (`DESIGN.md` §4, "Copy control").
//!
//! The control is a `ghost` icon button. It writes the value as plain text
//! to the pasteboard through the desktop port of [`crate::platform`], and
//! shows a check mark for two seconds after a copy. A failure shows an
//! error toast with the reason. The accessible label names the value and
//! the value itself, for example "Copy the PID 812".

use gpui_kit::{
    AnyElement, App, ElementId, Entity, IntoElement, ParentElement as _, RenderOnce, SharedString,
    Styled as _, Window,
    component::{
        IconName, Sizable as _, WindowExt as _,
        button::{Button, ButtonVariants as _},
        h_flex,
        notification::Notification,
    },
};
use std::time::Duration;

/// How long the check mark shows after a copy.
pub const COPIED_FOR: Duration = Duration::from_secs(2);

/// The accessible label of a copy control: what the value is and the value.
#[must_use]
pub fn copy_label(noun: &str, value: &str) -> String {
    format!("Copy the {noun} {value}")
}

/// The copy control of one value.
#[derive(Debug, IntoElement)]
pub struct CopyButton {
    id: ElementId,
    noun: &'static str,
    value: SharedString,
}

impl CopyButton {
    /// A control with the element id `id` that copies `value`, which is a
    /// `noun`, for example "operation ID".
    pub fn new(
        id: impl Into<ElementId>,
        noun: &'static str,
        value: impl Into<SharedString>,
    ) -> Self {
        Self {
            id: id.into(),
            noun,
            value: value.into(),
        }
    }
}

impl RenderOnce for CopyButton {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let copied: Entity<bool> = window.use_keyed_state(self.id.clone(), cx, |_, _| false);
        let shown: bool = *copied.read(cx);
        let value: SharedString = self.value.clone();
        let noun: &'static str = self.noun;
        let key: SharedString = SharedString::from(self.id.to_string());
        let button = Button::new(self.id)
            .ghost()
            .xsmall()
            .icon(if shown {
                IconName::Check
            } else {
                IconName::Copy
            })
            .tooltip(format!("Copy the {noun}"))
            .accessibility_label(copy_label(noun, &self.value))
            .on_click(move |_, window, cx| {
                cx.stop_propagation();
                match crate::platform::copy_text(&value, cx) {
                    Ok(()) => {
                        copied.update(cx, |state, cx| {
                            *state = true;
                            cx.notify();
                        });
                        let copied: Entity<bool> = copied.clone();
                        cx.spawn(async move |cx| {
                            cx.background_executor().timer(COPIED_FOR).await;
                            // A control that is gone keeps no state.
                            copied.update(cx, |state, cx| {
                                *state = false;
                                cx.notify();
                            });
                        })
                        .detach();
                    }
                    Err(reason) => window.push_notification(
                        Notification::error(format!("The {noun} was not copied: {reason}.")),
                        cx,
                    ),
                }
            });
        // The content scrolls to the control when it gets the focus.
        crate::ui::focus::Revealed::new(key, button).fixed()
    }
}

/// `content` with the copy control at its right.
pub fn with_copy(content: impl IntoElement, button: CopyButton) -> AnyElement {
    h_flex()
        .gap_1()
        .items_center()
        .min_w_0()
        .child(content)
        .child(button)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_label_names_the_value_and_gives_it() {
        assert_eq!(copy_label("PID", "812"), "Copy the PID 812");
        assert_eq!(
            copy_label("plan digest", "sha256:ab"),
            "Copy the plan digest sha256:ab"
        );
    }
}
