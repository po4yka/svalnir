//! The process detail dialog (`GUI-01`, `GUI-09`; `DESIGN.md` §7): the
//! executables of one process of Memory or of one group of Applications,
//! with their hard protection and the configured protections that cover
//! them, "Protect this executable" and "Remove protection", and, for one
//! process, "Show command line".
//!
//! A protection control makes a configuration document that differs from
//! the revision in effect in one entry of
//! `[protections].protected_executable_paths` and activates it, as `config
//! apply` does. A hard protection has no control and shows its reason. The
//! command line is read for the process generation of the detail when the
//! user asks, and only this dialog shows it.

use super::{
    applications::{protection_pill, protection_reason},
    common::{body_line, caption, fact_with_copy, inset},
    controls::{footer, slot_status},
};
use crate::{
    actions::{
        Action, Slot,
        detail::{
            CommandLineState, DetailSubject, ExecutableRow, ProcessDetail, ProtectionControl,
        },
    },
    data::store::{AppModel, DetailState},
    theme::tokens::{self, Tokens},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::action_status,
        pill::StatusPill,
    },
};
use gpui_kit::{
    AnyElement, App, Entity, IntoElement, ParentElement as _, SharedString, Styled as _,
    TestSupportExt as _, Window,
    component::{ActiveTheme as _, WindowExt as _, dialog::Dialog, h_flex, v_flex},
    div,
    prelude::*,
};

/// The statement of the dialog about a protection.
pub const PROTECTION_NOTE: &str = "A protected executable is not a target of a manual or an automatic stop. Each change is a new configuration revision that differs from the revision in effect in this one entry.";

/// The statement of the dialog about the command line.
pub const COMMAND_LINE_NOTE: &str = "The command line is read now for this process generation only. The window shows it here, and Svalnir does not store it, log it, or use it as a policy input.";

/// The sentence of a row whose control is off: the hard protection and its
/// reason, or the path that the configuration cannot hold.
#[must_use]
pub fn control_note(row: &ExecutableRow) -> Option<String> {
    match row.control() {
        ProtectionControl::None(reason) => Some(match row.hard {
            crate::data::records::Protection::Unknown { .. } => format!(
                "The hard protection is not known: {reason}. No protection control is offered."
            ),
            _ => format!("A hard protection applies: {reason}. It has no remove control."),
        }),
        ProtectionControl::NotWritable => Some(
            "The configuration cannot hold this path: it is not an absolute path of valid UTF-8 text."
                .to_owned(),
        ),
        _ => None,
    }
}

fn executable_block(
    row: &ExecutableRow,
    index: usize,
    model: &Entity<AppModel>,
    state: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let (pill, tone) = protection_pill(row.hard);
    let mut block = v_flex()
        .gap(tokens::SPACE_2)
        .child(fact_with_copy(
            &format!("detail-executable-{index}"),
            "Executable",
            row.label.clone(),
            "executable path",
            mono,
            tokens,
        ))
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(caption(
                    SharedString::from(format!("detail-hard-label-{index}")),
                    "Hard protection",
                    tokens,
                ))
                .child(
                    StatusPill::new(pill, tone)
                        .id(SharedString::from(format!("detail-hard-{index}"))),
                ),
        );
    if let Some(reason) = protection_reason(row.hard) {
        block = block.child(caption(
            SharedString::from(format!("detail-hard-reason-{index}")),
            reason,
            tokens,
        ));
    }
    if row.configured.is_empty() {
        block = block.child(caption(
            SharedString::from(format!("detail-configured-none-{index}")),
            "No entry of the protected executable paths covers this executable.",
            tokens,
        ));
    }
    for (entry_index, entry) in row.configured.iter().enumerate() {
        block = block.child(caption(
            SharedString::from(format!("detail-configured-{index}-{entry_index}")),
            format!("Configured protection: {entry} covers this executable."),
            tokens,
        ));
    }
    if let Some(note) = control_note(row) {
        block = block.child(caption(
            SharedString::from(format!("detail-control-note-{index}")),
            note,
            tokens,
        ));
    }
    let button = |id: String, label: &'static str, accessible: String, path: String, add: bool| {
        let sender: Entity<AppModel> = model.clone();
        let slot = Slot::Protection(path.clone());
        let busy: bool = state.actions.is_busy(&slot);
        let mut column = v_flex().gap(tokens::SPACE_1).items_start().child(
            ActionButton::new(SharedString::from(id.clone()), label)
                .accessible_label(accessible)
                .variant(ButtonVariant::Secondary)
                .loading(busy)
                .on_click(move |_, _, cx| {
                    let action = Action::Protect {
                        path: path.clone(),
                        add,
                    };
                    sender.update(cx, |model, cx| model.run_action(action, cx));
                }),
        );
        if let Some(line) = slot_status(format!("{id}-state"), state, &slot, tokens) {
            column = column.child(line);
        }
        column.into_any_element()
    };
    match row.control() {
        ProtectionControl::Protect(path) => {
            block = block.child(button(
                format!("detail-protect-{index}"),
                "Protect this executable",
                format!("Protect this executable {path}"),
                path,
                true,
            ));
        }
        ProtectionControl::Remove(entries) => {
            for (entry_index, entry) in entries.into_iter().enumerate() {
                block = block.child(button(
                    format!("detail-remove-{index}-{entry_index}"),
                    "Remove protection",
                    format!("Remove protection {entry}"),
                    entry,
                    false,
                ));
            }
        }
        ProtectionControl::None(_) | ProtectionControl::NotWritable => {}
    }
    inset(block, tokens)
}

fn command_line_block(
    detail: &ProcessDetail,
    model: &Entity<AppModel>,
    line: Option<&CommandLineState>,
    mono: &SharedString,
    tokens: &Tokens,
) -> Option<AnyElement> {
    detail.generation?;
    let reader: Entity<AppModel> = model.clone();
    let mut block = v_flex().gap(tokens::SPACE_2).child(
        ActionButton::new("detail-command-line", "Show command line")
            .accessible_label("Show the command line of this process")
            .variant(ButtonVariant::Quiet)
            .loading(matches!(line, Some(CommandLineState::Reading)))
            .on_click(move |_, _, cx| {
                reader.update(cx, AppModel::read_command_line);
            }),
    );
    match line {
        None | Some(CommandLineState::Reading) => {}
        Some(CommandLineState::Read { line, truncated }) => {
            block = block.child(inset(
                div()
                    .id("detail-command-line-value")
                    .test_support()
                    .aria_label(format!("Command line: {line}"))
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .child(line.clone()),
                tokens,
            ));
            if *truncated {
                block = block.child(caption(
                    "detail-command-line-truncated",
                    "Partial: the argument area is longer than the bound of the read.",
                    tokens,
                ));
            }
        }
        Some(CommandLineState::Unavailable(reason)) => {
            block = block.child(caption(
                "detail-command-line-unavailable",
                reason.clone(),
                tokens,
            ));
        }
    }
    block = block.child(caption(
        "detail-command-line-note",
        COMMAND_LINE_NOTE,
        tokens,
    ));
    Some(block.into_any_element())
}

/// Opens the detail dialog of `subject` and reads its detail in the
/// background.
pub fn open_detail(
    model: &Entity<AppModel>,
    subject: DetailSubject,
    window: &mut Window,
    cx: &mut App,
) {
    let title: String = subject.title();
    model.update(cx, |model, cx| model.open_detail(subject, cx));
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let close_model: Entity<AppModel> = model.clone();
        let footer_model: Entity<AppModel> = model.clone();
        let state: &AppModel = model.read(cx);
        let body: AnyElement = match &state.detail_dialog.detail {
            None | Some((_, DetailState::Reading)) => body_line(
                "detail-reading",
                "Reading the process and the configuration in effect.",
                true,
                tokens,
            ),
            Some((_, DetailState::Failed(failed))) => {
                action_status("detail-failed", failed, tokens)
            }
            Some((_, DetailState::Ready(detail))) => {
                let mut body = v_flex().gap(tokens::SPACE_3);
                if detail.executables.is_empty() {
                    body = body.child(body_line(
                        "detail-no-executable",
                        "The reading has no executable evidence for this process or group.",
                        true,
                        tokens,
                    ));
                }
                for (index, row) in detail.executables.iter().enumerate() {
                    body = body.child(executable_block(row, index, &model, state, &mono, tokens));
                }
                if let Some(note) = &detail.note {
                    body = body.child(caption("detail-note", note.clone(), tokens));
                }
                body = body.child(caption("detail-protection-note", PROTECTION_NOTE, tokens));
                if let Some(block) = command_line_block(
                    detail,
                    &model,
                    state.detail_dialog.command_line.as_ref(),
                    &mono,
                    tokens,
                ) {
                    body = body.child(block);
                }
                body.into_any_element()
            }
        };
        dialog
            .title(title.clone())
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_detail);
            })
            .child(body)
            .footer(footer(vec![
                ActionButton::new("detail-close", "Close")
                    .first_stop()
                    .variant(ButtonVariant::Secondary)
                    .fit()
                    .on_click(move |_, window, cx| {
                        footer_model.update(cx, AppModel::close_detail);
                        window.close_dialog(cx);
                    })
                    .into_any_element(),
            ]))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::records::{Protection, ProtectionReason};

    #[test]
    fn a_hard_protected_row_says_why_and_has_no_control() {
        let row = ExecutableRow {
            label: "/usr/bin/python3".to_owned(),
            path: Some("/usr/bin/python3".to_owned()),
            hard: Protection::Protected {
                reason: ProtectionReason::SystemLocation,
            },
            configured: Vec::new(),
        };
        assert_eq!(
            control_note(&row).as_deref(),
            Some(
                "A hard protection applies: The executable is in a system location. It has no remove control."
            )
        );
        let plain = ExecutableRow {
            hard: Protection::NotProtected,
            ..row
        };
        assert_eq!(control_note(&plain), None);
    }
}
