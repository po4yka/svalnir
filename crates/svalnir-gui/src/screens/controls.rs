//! The controls that change state, and their confirmations (`DESIGN.md`
//! §4 and §7).
//!
//! A confirmation names the object and the consequence, and binds what it
//! shows: the enable binds the revision and the action classes that the
//! dialog shows, the rearm binds the generation, and the stop binds the
//! plan whose processes the dialog lists. The cancel button is the first
//! focus stop, so the `danger` button is never the default. Escape cancels;
//! a click on the backdrop does not.

use crate::{
    actions::{
        Action, ActionState, Proposal, SessionStop, Slot, StopProposal, StopScope,
        live::policy_label,
    },
    data::store::{AppModel, PruneDraft},
    screens::common::{body_line, caption, problem_lines, until},
    theme::tokens::{self, Tokens, to_hsla},
    ui::copy_value::{CopyButton, with_copy},
    ui::focus::Revealer,
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::action_status,
        pill::MonoTag,
    },
};
use gpui_kit::{
    AnyElement, App, Entity, FocusHandle, InteractiveElement as _, IntoElement, ParentElement as _,
    Role, ScrollHandle, SharedString, StatefulInteractiveElement as _, Styled as _,
    TestSupportExt as _, Window,
    component::{
        ActiveTheme as _, WindowExt as _, checkbox::Checkbox, dialog::Dialog, h_flex, v_flex,
    },
    div, point, px,
};
use std::{sync::Arc, time::SystemTime};
use svalnir_agent::client::GroupMembership;
use svalnir_core::{action::ActionClass, policy::PolicyId};

/// The height of the list of bound processes in a stop confirmation. A
/// longer list scrolls: with the pointer, and from the keyboard when the
/// list has focus.
pub const TARGET_LIST_HEIGHT: f32 = 240.0;

/// The height of one row of the list, for a step of an arrow key.
const TARGET_ROW_STEP: f32 = 40.0;

/// The scroll offset after `key` on a list whose offset is `offset` (0 at
/// the top, negative below it, as GPUI counts it) and whose largest scroll
/// is `max`. `None` for a key that does not scroll.
#[must_use]
pub fn list_scroll(key: &str, offset: f32, max: f32, line: f32, page: f32) -> Option<f32> {
    let next: f32 = match key {
        "down" => offset - line,
        "up" => offset + line,
        "pagedown" | "space" => offset - page,
        "pageup" => offset + page,
        "home" => 0.0,
        "end" => -max,
        _ => return None,
    };
    Some(next.clamp(-max.max(0.0), 0.0))
}

/// The state line of `slot`, when it has a state.
pub fn slot_status(
    id: impl Into<SharedString>,
    model: &AppModel,
    slot: &Slot,
    tokens: &Tokens,
) -> Option<AnyElement> {
    model
        .actions
        .state(slot)
        .map(|state| action_status(id, state, tokens))
}

/// A button that sends `action` through the model.
pub fn action_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    model: &Entity<AppModel>,
    action: Action,
    busy: bool,
) -> ActionButton {
    let model: Entity<AppModel> = model.clone();
    ActionButton::new(id, label)
        .variant(variant)
        .loading(busy)
        .on_click(move |_, _, cx| {
            let action: Action = action.clone();
            model.update(cx, |model, cx| model.run_action(action, cx));
        })
}

/// What an action class lets an automatic intervention do, as a phrase.
#[must_use]
pub const fn class_phrase(class: &ActionClass) -> &'static str {
    match class {
        ActionClass::EvictRegenerableData => "remove approved regenerable data",
        ActionClass::RequestApplicationExit => "ask an application to quit",
        ActionClass::ForceApplicationExit => "force an application to quit",
        ActionClass::MoveToTrash => "move files to the Trash",
        ActionClass::RestoreFromTrash => "restore files to their original paths",
        ActionClass::DeleteSelectedFiles => "delete files permanently",
        ActionClass::RunOwnerOperation => "run the cleanup command of a producer",
        ActionClass::Unrecognized(_) => "act with a different action class",
    }
}

/// The consequence sentence of an enable with `classes`.
#[must_use]
pub fn enable_consequence(classes: &[ActionClass]) -> String {
    if classes.is_empty() {
        return "An eligible incident then proceeds with no further question.".to_owned();
    }
    let phrases: Vec<&str> = classes.iter().map(class_phrase).collect();
    format!(
        "An eligible incident then proceeds with no further question. The guard can {}.",
        phrases.join(", and ")
    )
}

/// The button row of a dialog. A row that is wider than the dialog wraps,
/// and a button that is wider than the dialog shrinks and truncates its
/// label (the buttons use [`ActionButton::fit`]).
pub(crate) fn footer(children: Vec<AnyElement>) -> AnyElement {
    h_flex()
        .id("confirm-footer")
        .test_support()
        .w_full()
        .min_w_0()
        .flex_wrap()
        .justify_end()
        .gap(tokens::SPACE_2)
        .children(children)
        .into_any_element()
}

fn cancel_button(model: Option<Entity<AppModel>>) -> AnyElement {
    ActionButton::new("confirm-cancel", "Cancel")
        .first_stop()
        .variant(ButtonVariant::Secondary)
        .fit()
        .on_click(move |_, window, cx| {
            if let Some(model) = &model {
                model.update(cx, AppModel::close_stop);
            }
            window.close_dialog(cx);
        })
        .into_any_element()
}

fn confirm_button(
    id: &'static str,
    label: String,
    variant: ButtonVariant,
    model: Entity<AppModel>,
    action: Action,
) -> AnyElement {
    ActionButton::new(id, label)
        .variant(variant)
        .fit()
        .on_click(move |_, window, cx| {
            let action: Action = action.clone();
            model.update(cx, |model, cx| model.run_action(action, cx));
            window.close_dialog(cx);
        })
        .into_any_element()
}

/// Opens the confirmation of the enable of `policy` for `revision` with
/// `classes`.
pub fn open_enable(
    model: &Entity<AppModel>,
    policy: PolicyId,
    revision: String,
    classes: Vec<ActionClass>,
    schedule: Option<String>,
    window: &mut Window,
    cx: &mut App,
) {
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let name: String = policy_label(policy);
        let mut tags = h_flex().flex_wrap().gap(tokens::SPACE_1);
        for class in &classes {
            tags = tags.child(MonoTag::new(
                SharedString::from(format!("confirm-class-{}", class.as_str())),
                class.as_str().to_owned(),
            ));
        }
        let action = Action::Enable {
            policy,
            revision: revision.clone(),
            classes: classes.clone(),
        };
        dialog
            .title(format!("Enable the {name}"))
            .overlay_closable(false)
            .close_button(false)
            .child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(body_line(
                        "confirm-object",
                        format!("Revision {revision} is in effect. The grant covers these action classes:"),
                        false,
                        tokens,
                    ))
                    .child(tags)
                    .children(schedule.as_ref().map(|text| body_line("confirm-scheduled-eviction", text.clone(), false, tokens)))
                    .child(body_line(
                        "confirm-consequence",
                        enable_consequence(&classes),
                        false,
                        tokens,
                    )),
            )
            .footer(footer(vec![
                cancel_button(None),
                confirm_button(
                    "confirm-ok",
                    format!("Enable the {name}"),
                    ButtonVariant::Primary,
                    model.clone(),
                    action,
                ),
            ]))
    });
}

/// Opens the confirmation of the rearm of `incident`.
pub fn open_rearm(
    model: &Entity<AppModel>,
    policy: PolicyId,
    incident: String,
    generation: u64,
    window: &mut Window,
    cx: &mut App,
) {
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let action = Action::Rearm {
            policy,
            incident: incident.clone(),
            generation,
        };
        dialog
            .title(format!("Rearm incident {incident}"))
            .overlay_closable(false)
            .close_button(false)
            .child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(body_line(
                        "confirm-object",
                        format!(
                            "Incident {incident} of the {}: budget generation {generation} ends, and a new generation starts with no usage.",
                            policy_label(policy)
                        ),
                        false,
                        tokens,
                    ))
                    .child(body_line(
                        "confirm-consequence",
                        "The guard can then act again for this incident. The usage of the earlier generation stays in the history. A rearm does not end a cooldown.",
                        false,
                        tokens,
                    )),
            )
            .footer(footer(vec![
                cancel_button(None),
                confirm_button(
                    "confirm-ok",
                    "Rearm".to_owned(),
                    ButtonVariant::Secondary,
                    model.clone(),
                    action,
                ),
            ]))
    });
}

/// The list of the processes that the plans bind: each bound target with
/// its PID, its name, and the identity evidence of the plan. The list has
/// a bounded height and scrolls; it is a focus stop, and the arrow keys,
/// Page Up, Page Down, Space, Home, and End scroll it.
fn target_list(
    proposal: &StopProposal,
    scroll: &ScrollHandle,
    focus: &FocusHandle,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let count: usize = proposal.targets.len();
    let key_scroll: ScrollHandle = scroll.clone();
    let mut list = div()
        .id("confirm-targets")
        .role(Role::List)
        .test_support()
        .aria_label(format!(
            "{count} bound processes. The arrow keys, Page Up, Page Down, Space, Home, and End scroll the list."
        ))
        .track_focus(focus)
        .track_scroll(scroll)
        .overflow_y_scroll()
        .max_h(px(TARGET_LIST_HEIGHT))
        .w_full()
        .rounded(tokens::INSET_RADIUS)
        .bg(to_hsla(tokens.inset_tint))
        // A scroll list clips its children, so its ring is its own edge;
        // the edge is always there, so the layout does not move.
        .border_2()
        .border_color(gpui_kit::Hsla::transparent_black())
        .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
        .on_key_down(move |event, window, cx| {
            let offset = key_scroll.offset();
            let max: f32 = f32::from(key_scroll.max_offset().y);
            let page: f32 = (TARGET_LIST_HEIGHT - TARGET_ROW_STEP).max(TARGET_ROW_STEP);
            if let Some(y) = list_scroll(
                event.keystroke.key.as_str(),
                f32::from(offset.y),
                max,
                TARGET_ROW_STEP,
                page,
            ) {
                key_scroll.set_offset(point(offset.x, px(y)));
                window.refresh();
                cx.stop_propagation();
            }
        });
    for target in &proposal.targets {
        let evidence: String = target.evidence();
        list = list.child(
            v_flex()
                .id(SharedString::from(format!("confirm-target-{}", target.pid)))
                .role(Role::ListItem)
                .test_support()
                .aria_label(format!("PID {}, {}: {evidence}", target.pid, target.name))
                .px(tokens::SPACE_2)
                .py(tokens::SPACE_1)
                .child(with_copy(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_CAPTION)
                        .child(format!("PID {}  {}", target.pid, target.name)),
                    CopyButton::new(
                        SharedString::from(format!("confirm-copy-pid-{}", target.pid)),
                        "PID",
                        target.pid.to_string(),
                    ),
                ))
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_OVERLINE)
                        .text_color(to_hsla(tokens.muted_foreground))
                        .child(evidence),
                )
                .children(target.executable.clone().map(|path| {
                    h_flex()
                        .gap_1()
                        .items_center()
                        .text_size(tokens::TEXT_OVERLINE)
                        .text_color(to_hsla(tokens.muted_foreground))
                        .child("Executable path")
                        .child(CopyButton::new(
                            SharedString::from(format!("confirm-copy-executable-{}", target.pid)),
                            "executable path",
                            path,
                        ))
                })),
        );
    }
    list.into_any_element()
}

/// The label of the membership toggle of a stop confirmation of a group:
/// the processes that macOS attributes to the application from outside its
/// bundle, with their count in the reading of the plans.
#[must_use]
pub fn membership_toggle_label(outside: usize) -> String {
    format!("Include processes started by the app outside its bundle ({outside})")
}

/// The object sentence of a stop confirmation of a group, which names the
/// membership of the plans.
#[must_use]
pub fn group_stop_sentence(proposal: &StopProposal) -> String {
    let count: usize = proposal.targets.len();
    let processes: &str = if count == 1 { "process" } else { "processes" };
    let members: &str = match proposal.membership {
        GroupMembership::Attributed => {
            "the application, its bundle helpers, and the processes that it started outside its bundle"
        }
        GroupMembership::Bundle if proposal.outside > 0 => {
            "the application and its bundle helpers only"
        }
        GroupMembership::Bundle => "the members of the group",
    };
    format!(
        "The plans bind {count} {processes} of {}: {members}, each with the identity evidence below. A process that starts later is not in the plans, and a process whose evidence changed is not signaled.",
        proposal.name
    )
}

/// The body of a stop confirmation with ready plans: the object, the bound
/// processes, the attributed members that the plans leave out, the toggle
/// of the membership when the reading has such members, the consequence,
/// and the expiry.
fn stop_body(
    proposal: &StopProposal,
    model: &Entity<AppModel>,
    now: SystemTime,
    (scroll, focus): (&ScrollHandle, &FocusHandle),
    (mono, tokens): (&SharedString, &Tokens),
) -> AnyElement {
    let mut body = v_flex()
        .gap(tokens::SPACE_2)
        .child(body_line(
            "confirm-object",
            group_stop_sentence(proposal),
            false,
            tokens,
        ))
        .child(target_list(proposal, scroll, focus, mono, tokens));
    for (index, note) in proposal.notes.iter().enumerate() {
        body = body.child(caption(
            SharedString::from(format!("confirm-note-{index}")),
            note.clone(),
            tokens,
        ));
    }
    // The toggle makes new plans from a new reading; the dialog then shows
    // and sends only those plans.
    if proposal.outside > 0 {
        let toggle_model: Entity<AppModel> = model.clone();
        let (instance, name): (String, String) = (proposal.instance.clone(), proposal.name.clone());
        let label: String = membership_toggle_label(proposal.outside);
        body = body.child(
            Checkbox::new("confirm-include-attributed")
                .label(label.clone())
                .accessibility_label(format!(
                    "{label}. A change makes new plans from a new reading of the processes."
                ))
                .checked(proposal.membership == GroupMembership::Attributed)
                .on_click(move |value, _, cx| {
                    let membership: GroupMembership = if *value {
                        GroupMembership::Attributed
                    } else {
                        GroupMembership::Bundle
                    };
                    toggle_model.update(cx, |model, cx| {
                        model.set_stop_membership(&instance, &name, membership, cx);
                    });
                }),
        );
    }
    body.child(body_line(
            "confirm-consequence",
            "Quit asks each process to exit. Force quit ends each process at once. Unsaved data of the processes can be lost. A stop has no undo.",
            false,
            tokens,
        ))
        .child(caption(
            "confirm-expiry",
            until(proposal.expires_at, now).map_or_else(
                || "The plans expire now.".to_owned(),
                |left| format!("The plans expire {left}."),
            ),
            tokens,
        ))
        .into_any_element()
}

/// Opens the stop confirmation of the group `instance`, and makes its
/// plans in the background. The dialog shows the processes that the plans
/// bind; it removes the stop buttons when the plans expire. While a stop
/// confirmation is open, it opens no second one.
pub fn open_stop(
    model: &Entity<AppModel>,
    instance: &str,
    name: &str,
    window: &mut Window,
    cx: &mut App,
) {
    let (instance, name): (String, String) = (instance.to_owned(), name.to_owned());
    if !model.update(cx, |model, cx| model.prepare_stop(&instance, &name, cx)) {
        return;
    }
    let model: Entity<AppModel> = model.clone();
    // The list keeps its scroll position and its focus handle while the
    // dialog is open.
    let scroll: ScrollHandle = ScrollHandle::new();
    let focus: FocusHandle = cx.focus_handle().tab_stop(true);
    let revealer: std::rc::Rc<std::cell::RefCell<Revealer>> = std::rc::Rc::default();
    window.open_dialog(cx, move |dialog: Dialog, window, cx| {
        // The list scrolls to a copy control in it that gets the focus.
        revealer.borrow_mut().step(&focus, &scroll, window, cx);
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let now: SystemTime = SystemTime::now();
        let close_model: Entity<AppModel> = model.clone();
        let dialog = dialog
            .title(format!("Stop {name}"))
            .overlay_closable(false)
            .close_button(false)
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_stop);
            });
        let proposal: Option<Proposal> = model
            .read(cx)
            .actions
            .stop
            .as_ref()
            .filter(|(open, _)| *open == instance)
            .map(|(_, proposal)| proposal.clone());
        match proposal {
            None | Some(Proposal::Preparing) => dialog
                .child(body_line(
                    "confirm-preparing",
                    "Reading the processes and making the plans. Nothing is recorded yet.",
                    true,
                    tokens,
                ))
                .footer(footer(vec![cancel_button(Some(model.clone()))])),
            Some(Proposal::Failed(state)) => dialog
                .child(action_status("confirm-failed", &state, tokens))
                .footer(footer(vec![cancel_button(Some(model.clone()))])),
            Some(Proposal::Ready(proposal)) if proposal.expired(now) => {
                let again: Entity<AppModel> = model.clone();
                let (instance, name) = (instance.clone(), name.clone());
                dialog
                    .child(body_line(
                        "confirm-expired",
                        "The plans expired, so they cannot be sent. Make new plans from a new reading of the processes.",
                        false,
                        tokens,
                    ))
                    .footer(footer(vec![
                        cancel_button(Some(model.clone())),
                        ActionButton::new("confirm-again", "Make new plans")
                            .variant(ButtonVariant::Secondary)
                            .fit()
                            .on_click(move |_, _, cx| {
                                again.update(cx, |model, cx| model.renew_stop(&instance, &name, cx));
                            })
                            .into_any_element(),
                    ]))
            }
            Some(Proposal::Ready(proposal)) => {
                let quit = Action::Stop {
                    proposal: Arc::clone(&proposal),
                    force: false,
                };
                let force = Action::Stop {
                    proposal: Arc::clone(&proposal),
                    force: true,
                };
                dialog
                    .child(stop_body(
                        &proposal,
                        &model,
                        now,
                        (&scroll, &focus),
                        (&mono, tokens),
                    ))
                    .footer(footer(vec![
                        cancel_button(Some(model.clone())),
                        confirm_button(
                            "confirm-ok",
                            format!("Quit {name}"),
                            ButtonVariant::Secondary,
                            model.clone(),
                            quit,
                        ),
                        confirm_button(
                            "confirm-force",
                            format!("Force quit {name}"),
                            ButtonVariant::Danger,
                            model.clone(),
                            force,
                        ),
                    ]))
            }
        }
    });
}

/// The object sentence and the consequence sentence of a stop of
/// coding-agent session processes.
#[must_use]
pub fn session_stop_sentences(proposal: &StopProposal) -> (String, &'static str) {
    let count: usize = proposal.targets.len();
    let processes: &str = if count == 1 { "process" } else { "processes" };
    match proposal.scope {
        StopScope::EndSession { .. } => (
            format!(
                "The plans end {} by hand: they bind {count} {processes}, the agent of the session and its attached processes, each with the identity evidence below. A process that starts later is not in the plans, and a process whose evidence changed is not signaled.",
                proposal.name
            ),
            "Quit asks each process to exit. Force quit ends each process at once. The work in progress of the session and unsaved data of the processes are lost. A stop has no undo.",
        ),
        _ => (
            format!(
                "The plans bind {count} {processes}: leftovers of closed coding-agent sessions, each with the identity evidence below. The agent reads the session facts and the identity of each one again before its signal.",
            ),
            "Quit asks each process to exit. Force quit ends each process at once. Unsaved data of the processes can be lost. A stop has no undo.",
        ),
    }
}

/// The label of the quit or the force-quit button of a stop of session
/// processes, for example "Quit 2 leftovers" or "Force quit the session
/// alpha".
#[must_use]
pub fn session_stop_label(proposal: &StopProposal, force: bool) -> String {
    let verb: &str = if force { "Force quit" } else { "Quit" };
    if let StopScope::EndSession { .. } = proposal.scope {
        return format!("{verb} {}", proposal.name);
    }
    let count: usize = proposal.targets.len();
    format!(
        "{verb} {count} {}",
        if count == 1 { "leftover" } else { "leftovers" }
    )
}

/// Whether the stop buttons of `proposal` are on: the end of a session that
/// can have work in progress needs the explicit consent of the user.
#[must_use]
pub const fn session_stop_permitted(proposal: &StopProposal, consent: bool) -> bool {
    match proposal.scope {
        StopScope::EndSession { busy: true } => consent,
        _ => true,
    }
}

/// Opens the stop confirmation of a stop of coding-agent session processes
/// (`SES-08`, `SES-09`), and makes its plans in the background. The dialog
/// lists the processes that the plans bind and names each process of the
/// selection that they do not bind. The end of a session whose record does
/// not say `idle` states that work in progress is lost and needs a checked
/// consent before its buttons are on. While a stop confirmation is open,
/// it opens no second one.
pub fn open_session_stop(
    model: &Entity<AppModel>,
    stop: SessionStop,
    title: String,
    window: &mut Window,
    cx: &mut App,
) {
    if !model.update(cx, |model, cx| model.prepare_session_stop(&stop, cx)) {
        return;
    }
    let key: String = stop.key();
    let model: Entity<AppModel> = model.clone();
    let scroll: ScrollHandle = ScrollHandle::new();
    let focus: FocusHandle = cx.focus_handle().tab_stop(true);
    let revealer: std::rc::Rc<std::cell::RefCell<Revealer>> = std::rc::Rc::default();
    window.open_dialog(cx, move |dialog: Dialog, window, cx| {
        revealer.borrow_mut().step(&focus, &scroll, window, cx);
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let now: SystemTime = SystemTime::now();
        let close_model: Entity<AppModel> = model.clone();
        let dialog = dialog
            .title(title.clone())
            .overlay_closable(false)
            .close_button(false)
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_stop);
            });
        let book = &model.read(cx).actions;
        let consent: bool = book.busy_consent;
        let proposal: Option<Proposal> = book
            .stop
            .as_ref()
            .filter(|(open, _)| *open == key)
            .map(|(_, proposal)| proposal.clone());
        match proposal {
            None | Some(Proposal::Preparing) => dialog
                .child(body_line(
                    "confirm-preparing",
                    "Reading the processes and the sessions and making the plans. Nothing is recorded yet.",
                    true,
                    tokens,
                ))
                .footer(footer(vec![cancel_button(Some(model.clone()))])),
            Some(Proposal::Failed(state)) => dialog
                .child(action_status("confirm-failed", &state, tokens))
                .footer(footer(vec![cancel_button(Some(model.clone()))])),
            Some(Proposal::Ready(proposal)) if proposal.expired(now) => {
                let again: Entity<AppModel> = model.clone();
                let stop: SessionStop = stop.clone();
                dialog
                    .child(body_line(
                        "confirm-expired",
                        "The plans expired, so they cannot be sent. Make new plans from a new reading of the processes.",
                        false,
                        tokens,
                    ))
                    .footer(footer(vec![
                        cancel_button(Some(model.clone())),
                        ActionButton::new("confirm-again", "Make new plans")
                            .variant(ButtonVariant::Secondary)
                            .fit()
                            .on_click(move |_, _, cx| {
                                again.update(cx, |model, cx| model.renew_session_stop(&stop, cx));
                            })
                            .into_any_element(),
                    ]))
            }
            Some(Proposal::Ready(proposal)) => {
                let body: AnyElement = session_stop_body(
                    &proposal,
                    &model,
                    consent,
                    (&scroll, &focus),
                    (&mono, tokens),
                    now,
                );
                dialog
                    .child(body)
                    .footer(footer(session_stop_buttons(&proposal, &model, consent)))
            }
        }
    });
}

/// The body of a ready stop confirmation of session processes: the object,
/// the bound processes, the notes, the consequence, the busy consent, and
/// the expiry.
fn session_stop_body(
    proposal: &StopProposal,
    model: &Entity<AppModel>,
    consent: bool,
    (scroll, focus): (&ScrollHandle, &FocusHandle),
    (mono, tokens): (&SharedString, &Tokens),
    now: SystemTime,
) -> AnyElement {
    let (object, consequence) = session_stop_sentences(proposal);
    let mut body = v_flex()
        .gap(tokens::SPACE_2)
        .child(body_line("confirm-object", object, false, tokens))
        .child(target_list(proposal, scroll, focus, mono, tokens));
    for (index, note) in proposal.notes.iter().enumerate() {
        body = body.child(caption(
            SharedString::from(format!("confirm-note-{index}")),
            note.clone(),
            tokens,
        ));
    }
    body = body.child(body_line("confirm-consequence", consequence, false, tokens));
    if let StopScope::EndSession { busy: true } = proposal.scope {
        let consent_model: Entity<AppModel> = model.clone();
        body = body
            .children(problem_lines(
                "confirm-busy",
                &[
                    "The session can have work in progress. Its work in progress is lost."
                        .to_owned(),
                ],
                tokens,
            ))
            .child(
                Checkbox::new("confirm-busy-consent")
                    .label("End the session and lose its work in progress")
                    .checked(consent)
                    .on_click(move |value, _, cx| {
                        let value: bool = *value;
                        consent_model.update(cx, |model, cx| model.set_busy_consent(value, cx));
                    }),
            );
    }
    body.child(caption(
        "confirm-expiry",
        until(proposal.expires_at, now).map_or_else(
            || "The plans expire now.".to_owned(),
            |left| format!("The plans expire {left}."),
        ),
        tokens,
    ))
    .into_any_element()
}

/// The buttons of a ready stop confirmation of session processes: Cancel,
/// then the quit and the force-quit buttons, which are off until the
/// consent of a busy session is checked.
fn session_stop_buttons(
    proposal: &Arc<StopProposal>,
    model: &Entity<AppModel>,
    consent: bool,
) -> Vec<AnyElement> {
    let permitted: bool = session_stop_permitted(proposal, consent);
    let button = |id: &'static str, force: bool, variant: ButtonVariant| {
        let action = Action::Stop {
            proposal: Arc::clone(proposal),
            force,
        };
        let sender: Entity<AppModel> = model.clone();
        ActionButton::new(id, session_stop_label(proposal, force))
            .variant(variant)
            .fit()
            .disabled(!permitted)
            .on_click(move |_, window, cx| {
                let action: Action = action.clone();
                sender.update(cx, |model, cx| model.run_action(action, cx));
                window.close_dialog(cx);
            })
            .into_any_element()
    };
    vec![
        cancel_button(Some(model.clone())),
        button("confirm-ok", false, ButtonVariant::Secondary),
        button("confirm-force", true, ButtonVariant::Danger),
    ]
}

/// Opens a dialog with the full state line of `slot`, for a screen that
/// shows the short line in a dense row. The keyboard reaches the full text
/// through the button that opens it. The dialog reads the state at each
/// frame, so a state that changes while it is open shows the new state.
pub fn open_state_detail(
    model: &Entity<AppModel>,
    slot: Slot,
    title: String,
    window: &mut Window,
    cx: &mut App,
) {
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let state: Option<ActionState> = model.read(cx).actions.state(&slot).cloned();
        let body: AnyElement = match state {
            Some(state) => action_status("state-detail-line", &state, tokens),
            None => body_line("state-detail-none", "No request was sent.", true, tokens),
        };
        dialog.title(title.clone()).child(body).footer(footer(vec![
            ActionButton::new("state-detail-close", "Close")
                .variant(ButtonVariant::Secondary)
                .fit()
                .on_click(|_, window, cx| window.close_dialog(cx))
                .into_any_element(),
        ]))
    });
}

/// Whether a state is a refusal or an unavailable agent: the control shows
/// it and takes a new request.
#[must_use]
pub const fn is_final_refusal(state: &ActionState) -> bool {
    matches!(
        state,
        ActionState::Refused { .. } | ActionState::Unavailable(_)
    )
}

/// Opens the confirmation of a deletion of the history before `before`
/// (`HIST-01`). The dialog shows the count of `history prune` and asks its
/// question; nothing is deleted until the `danger` button is pressed. With
/// nothing to delete, it has no delete button.
pub fn open_prune(
    model: &Entity<AppModel>,
    before: svalnir_core::time::WallTime,
    label: &'static str,
    window: &mut Window,
    cx: &mut App,
) {
    model.update(cx, |model, cx| model.prepare_prune(before, cx));
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let close_model: Entity<AppModel> = model.clone();
        let cancel_model: Entity<AppModel> = model.clone();
        let cancel: AnyElement = ActionButton::new("confirm-cancel", "Cancel")
            .first_stop()
            .variant(ButtonVariant::Secondary)
            .fit()
            .on_click(move |_, window, cx| {
                cancel_model.update(cx, AppModel::close_prune);
                window.close_dialog(cx);
            })
            .into_any_element();
        let dialog = dialog
            .title(format!("Delete the history older than {label}"))
            .overlay_closable(false)
            .close_button(false)
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_prune);
            });
        let object: AnyElement = body_line(
            "confirm-object",
            format!("The settled records from before {before} are deleted from the journal and the catalog store of this user."),
            false,
            tokens,
        );
        let draft: Option<PruneDraft> = model
            .read(cx)
            .prune_dialog
            .as_ref()
            .filter(|(open, _)| *open == before)
            .map(|(_, draft)| draft.clone());
        match draft {
            None | Some(PruneDraft::Counting) => dialog
                .child(
                    v_flex()
                        .gap(tokens::SPACE_2)
                        .child(object)
                        .child(body_line("confirm-counting", "Counting the records…", true, tokens)),
                )
                .footer(footer(vec![cancel])),
            Some(PruneDraft::Failed(state)) => dialog
                .child(
                    v_flex()
                        .gap(tokens::SPACE_2)
                        .child(object)
                        .child(action_status("confirm-failed", &state, tokens)),
                )
                .footer(footer(vec![cancel])),
            Some(PruneDraft::Ready(count)) if count.is_empty() => dialog
                .child(
                    v_flex().gap(tokens::SPACE_2).child(object).child(body_line(
                        "confirm-empty",
                        "Nothing to delete: no settled record is older than this time.",
                        false,
                        tokens,
                    )),
                )
                .footer(footer(vec![cancel])),
            Some(PruneDraft::Ready(count)) => {
                let mut lines = v_flex().gap(tokens::SPACE_1);
                for (index, line) in crate::actions::prune_lines(&count).into_iter().enumerate() {
                    lines = lines.child(body_line(
                        SharedString::from(format!("confirm-count-{index}")),
                        line,
                        false,
                        tokens,
                    ));
                }
                dialog
                    .child(
                        v_flex()
                            .gap(tokens::SPACE_2)
                            .child(object)
                            .child(lines)
                            .child(body_line(
                                "confirm-consequence",
                                crate::actions::PRUNE_QUESTION,
                                false,
                                tokens,
                            )),
                    )
                    .footer(footer(vec![
                        cancel,
                        confirm_button(
                            "confirm-ok",
                            "Delete the records".to_owned(),
                            ButtonVariant::Danger,
                            model.clone(),
                            Action::PruneHistory { before },
                        ),
                    ]))
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_enable_consequence_names_each_class() {
        let text = enable_consequence(&[
            ActionClass::RequestApplicationExit,
            ActionClass::ForceApplicationExit,
        ]);
        assert_eq!(
            text,
            "An eligible incident then proceeds with no further question. The guard can ask an application to quit, and force an application to quit."
        );
    }

    #[test]
    fn the_stop_confirmation_of_a_group_names_its_membership() {
        use crate::actions::StopTarget;
        let target = |pid: i32| StopTarget {
            pid,
            name: format!("p{pid}"),
            start_time: 1,
            uid: 501,
            executable: None,
            file: None,
            signature: None,
        };
        let mut proposal = StopProposal {
            instance: "app-1".to_owned(),
            name: "Editor".to_owned(),
            targets: vec![target(10), target(11)],
            expires_at: SystemTime::UNIX_EPOCH,
            quit: None,
            force: None,
            scope: StopScope::Group,
            notes: Vec::new(),
            membership: GroupMembership::Bundle,
            outside: 2,
        };
        assert_eq!(
            membership_toggle_label(proposal.outside),
            "Include processes started by the app outside its bundle (2)"
        );
        assert!(
            group_stop_sentence(&proposal).starts_with(
                "The plans bind 2 processes of Editor: the application and its bundle helpers only,"
            ),
            "{}",
            group_stop_sentence(&proposal)
        );
        proposal.membership = GroupMembership::Attributed;
        proposal.targets.extend([target(20), target(21)]);
        assert!(
            group_stop_sentence(&proposal).contains(
                "4 processes of Editor: the application, its bundle helpers, and the processes that it started outside its bundle"
            ),
            "{}",
            group_stop_sentence(&proposal)
        );
        // A group with no member outside the bundle, as a managed job.
        proposal.membership = GroupMembership::Bundle;
        proposal.outside = 0;
        assert!(group_stop_sentence(&proposal).contains(": the members of the group,"));
    }

    #[test]
    fn the_keys_scroll_the_list_inside_its_bounds() {
        let max: f32 = 400.0;
        assert_eq!(list_scroll("down", 0.0, max, 40.0, 200.0), Some(-40.0));
        assert_eq!(list_scroll("up", 0.0, max, 40.0, 200.0), Some(0.0));
        assert_eq!(
            list_scroll("pagedown", -300.0, max, 40.0, 200.0),
            Some(-400.0)
        );
        assert_eq!(list_scroll("pageup", -100.0, max, 40.0, 200.0), Some(0.0));
        assert_eq!(list_scroll("end", 0.0, max, 40.0, 200.0), Some(-400.0));
        assert_eq!(list_scroll("home", -250.0, max, 40.0, 200.0), Some(0.0));
        assert_eq!(list_scroll("a", -250.0, max, 40.0, 200.0), None);
        // A list that fits has nothing to scroll.
        assert_eq!(list_scroll("down", 0.0, 0.0, 40.0, 200.0), Some(0.0));
    }

    #[test]
    fn a_refusal_takes_a_new_request() {
        assert!(is_final_refusal(&ActionState::refused("plan_expired")));
        assert!(!is_final_refusal(&ActionState::Pending));
    }
}
