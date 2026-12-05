//! The "Coding-agent sessions" section of the Applications screen
//! (`SES-07`, `SES-08`, `SES-09`; `DESIGN.md` §11, Applications).
//!
//! One inset card for each session: closed sessions first, then open ones
//! with the longest idle first, then unknown ones. A card has the project
//! name or the working directory, the state, the session record of an open
//! session, and the processes with a marker with their footprint. A closed
//! card has "Stop leftovers…", an open card has "End session…", and the
//! header has "Stop all leftovers…". Each control opens the stop
//! confirmation (`DESIGN.md` §7), and the window has at most one.

use super::common::{
    Shown, ago, body_line, bytes_text, caption, card, cell, failed_body, head, inset, mono_text,
    skeleton_rows, stale_line, wide_table,
};
use super::controls::{open_session_stop, open_state_detail};
use crate::{
    actions::{SessionStop, Slot},
    data::{
        model::Measured,
        sessions::{RecordLine, SessionCard, SessionsSnapshot, kind_label},
        store::AppModel,
    },
    shell::nav::{NavLayout, Section},
    theme::tokens::{self, Tokens},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::action_status_short,
        copy_value::{CopyButton, with_copy},
        pill::{MonoTag, StatusPill, Tone},
        provenance::ProvenanceLine,
        surface::ShellHeader,
    },
};
use gpui_kit::{
    AnyElement, Entity, FontWeight, IntoElement, ParentElement as _, SharedString, Styled as _,
    TestSupportExt as _,
    component::{
        IconName, Sizable as _, h_flex,
        table::{Table, TableBody, TableHeader, TableRow},
        v_flex,
    },
    div,
    prelude::*,
};
use std::time::SystemTime;
use svalnir_core::session::SessionState;

/// The statement of the section about the attribution.
pub const SESSIONS_NOTE: &str = "A session marker is an environment variable that a coding agent gives to the processes that it starts; only its name is read. The attribution is evidence for a person before a stop, not a policy input. The footprint sum of a session is not the memory that a stop returns.";

/// The pill text and tone of a session state.
#[must_use]
pub const fn state_pill(state: SessionState) -> (&'static str, Tone) {
    match state {
        SessionState::Closed => ("Closed", Tone::Warning),
        SessionState::Open => ("Open", Tone::Brand),
        SessionState::Unknown => ("Not known", Tone::Neutral),
    }
}

/// The record line of a card at `now`, for example "Idle since 95 min ago".
#[must_use]
pub fn record_text(card: &SessionCard, now: SystemTime) -> String {
    match &card.record {
        RecordLine::NotApplicable => match card.state {
            SessionState::Closed => {
                "The agent exited. These processes continue to run with no session.".to_owned()
            }
            _ => "A fact of the session is not known, so no process here is a leftover.".to_owned(),
        },
        RecordLine::Status { text, busy, since } => {
            let mut line: String = match since {
                Some(since) => format!("Status {text}, set {}", ago(*since, now)),
                None => format!("Status {text}"),
            };
            if *busy {
                line.push_str(". An end of the session loses its work in progress");
            }
            line.push('.');
            line
        }
        RecordLine::Missing(reason) => format!("No status: {reason}"),
    }
}

/// The accessible sentence of a session card.
#[must_use]
pub fn card_label(card: &SessionCard, now: SystemTime) -> String {
    let footprint: String = match (&card.footprint, card.unmeasured) {
        (Measured::Unavailable(reason), _) => format!("footprint sum not available: {reason}"),
        (Measured::Value(_), 0) => format!(
            "sum of attributed process footprints {}",
            bytes_text(&card.footprint)
        ),
        (Measured::Value(_), missing) => format!(
            "sum of attributed process footprints {}, partial: {missing} of {} processes have no value",
            bytes_text(&card.footprint),
            card.processes.len()
        ),
    };
    format!(
        "{}, {}, {}, {} processes, {footprint}. {}",
        card.title(),
        kind_label(card.kind),
        state_pill(card.state).0,
        card.processes.len(),
        record_text(card, now)
    )
}

/// The stop of a card: the leftovers of a closed set, or the end of an open
/// session. `None` for an unknown set.
#[must_use]
pub fn card_stop(card: &SessionCard) -> Option<SessionStop> {
    match card.state {
        SessionState::Closed => Some(SessionStop::Leftovers {
            session: Some(card.id.clone()),
        }),
        SessionState::Open => Some(SessionStop::End {
            session: card.id.clone(),
            title: card.title(),
        }),
        SessionState::Unknown => None,
    }
}

/// Why the control of a card is off, when it is.
#[must_use]
pub fn control_off_reason(card: &SessionCard, dialog_open: bool) -> Option<&'static str> {
    if dialog_open {
        return Some("A stop confirmation is open, so each stop control is off until it closes.");
    }
    (card.state == SessionState::Closed && card.stoppable() == 0).then_some(
        "No leftover of this set is a target: each one is attributed to an application or is not in the reading.",
    )
}

fn process_table(
    card: &SessionCard,
    index: usize,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let rows = card.processes.iter().map(|row| {
        TableRow::new()
            .id(SharedString::from(format!(
                "session-{index}-process-{}",
                row.pid
            )))
            .child(cell(
                with_copy(
                    mono_text(row.pid.to_string(), mono, true, tokens),
                    CopyButton::new(
                        SharedString::from(format!("session-{index}-copy-pid-{}", row.pid)),
                        "PID",
                        row.pid.to_string(),
                    ),
                ),
                2,
                true,
            ))
            .child(cell(
                mono_text(
                    row.name.clone().unwrap_or_else(|| "\u{2014}".to_owned()),
                    mono,
                    false,
                    tokens,
                ),
                3,
                false,
            ))
            .child(cell(row.attribution, 2, false))
            .child(cell(if row.leftover { "Yes" } else { "No" }, 2, false))
            .child(cell(
                mono_text(bytes_text(&row.footprint), mono, true, tokens),
                2,
                true,
            ))
    });
    let table = Table::new()
        .small()
        .accessibility_label(format!("Processes of the session {}", card.title()))
        .child(
            TableHeader::new().child(
                TableRow::new()
                    .child(head("PID", 2, true, tokens))
                    .child(head("Process", 3, false, tokens))
                    .child(head("Attribution", 2, false, tokens))
                    .child(head("Leftover", 2, false, tokens))
                    .child(head("Footprint", 2, true, tokens)),
            ),
        )
        .child(TableBody::new().children(rows));
    wide_table(format!("session-{index}-processes-table"), 11, table)
}

/// The control of a card and the state of its last stop.
fn card_control(
    card: &SessionCard,
    index: usize,
    entity: &Entity<AppModel>,
    model: &AppModel,
    tokens: &Tokens,
) -> Option<AnyElement> {
    let stop: SessionStop = card_stop(card)?;
    let slot = Slot::Stop(stop.key());
    let busy: bool = model.actions.is_busy(&slot);
    let off: Option<&str> = control_off_reason(card, model.actions.stop_open().is_some());
    let (label, accessible, title): (&str, String, String) = match card.state {
        SessionState::Closed => (
            "Stop leftovers…",
            format!("Stop leftovers of {}…", card.title()),
            format!("Stop the leftovers of {}", kind_label(card.kind)),
        ),
        _ => (
            "End session…",
            format!("End session {}…", card.title()),
            format!("End the session {}", card.title()),
        ),
    };
    let opener: Entity<AppModel> = entity.clone();
    let mut column = v_flex().gap(tokens::SPACE_1).items_start().child(
        ActionButton::new(SharedString::from(format!("session-{index}-stop")), label)
            .accessible_label(accessible)
            .variant(ButtonVariant::Quiet)
            .loading(busy)
            .disabled(off.is_some())
            .on_click(move |_, window, cx| {
                open_session_stop(&opener, stop.clone(), title.clone(), window, cx);
            }),
    );
    if let Some(reason) = off.filter(|_| !busy) {
        column = column.child(caption(
            SharedString::from(format!("session-{index}-stop-off")),
            reason,
            tokens,
        ));
    }
    if let Some(state) = model.actions.state(&slot) {
        let detail_model: Entity<AppModel> = entity.clone();
        let detail_slot: Slot = slot.clone();
        let detail_title: String = format!("Last stop of {}", card.title());
        column = column.child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_start()
                .gap(tokens::SPACE_2)
                .child(div().flex_1().min_w_0().child(action_status_short(
                    SharedString::from(format!("session-{index}-stop-state")),
                    state,
                    tokens,
                )))
                .child(
                    ActionButton::new(
                        SharedString::from(format!("session-{index}-stop-details")),
                        "Details",
                    )
                    .accessible_label(format!("Details of the last stop of {}", card.title()))
                    .variant(ButtonVariant::Quiet)
                    .on_click(move |_, window, cx| {
                        open_state_detail(
                            &detail_model,
                            detail_slot.clone(),
                            detail_title.clone(),
                            window,
                            cx,
                        );
                    }),
                ),
        );
    }
    Some(column.into_any_element())
}

/// One session card: an inset with the header line, the record line, the
/// working directory, the processes, and the control.
fn session_card(
    card: &SessionCard,
    index: usize,
    (now, stale): (SystemTime, bool),
    entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let (pill_text, tone) = state_pill(card.state);
    let mut footprint = h_flex()
        .gap(tokens::SPACE_1)
        .items_center()
        .child(mono_text(bytes_text(&card.footprint), mono, stale, tokens));
    if matches!(card.footprint, Measured::Value(_)) && card.unmeasured > 0 {
        footprint = footprint.child(MonoTag::new(
            SharedString::from(format!("session-{index}-partial")),
            "partial",
        ));
    }
    let mut content = v_flex()
        .id(SharedString::from(format!("session-{index}")))
        .test_support()
        .aria_label(card_label(card, now))
        .gap(tokens::SPACE_2)
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .gap(tokens::SPACE_2)
                .child(
                    h_flex()
                        .min_w_0()
                        .items_center()
                        .gap(tokens::SPACE_2)
                        .child(
                            div()
                                .min_w_0()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(tokens::TEXT_BODY)
                                .child(card.title()),
                        )
                        .child(
                            StatusPill::new(pill_text, tone)
                                .id(SharedString::from(format!("session-{index}-state"))),
                        )
                        .child(MonoTag::new(
                            SharedString::from(format!("session-{index}-kind")),
                            kind_label(card.kind),
                        )),
                )
                .child(footprint),
        )
        .child(caption(
            SharedString::from(format!("session-{index}-record")),
            record_text(card, now),
            tokens,
        ));
    if let Some(directory) = &card.directory {
        content = content.child(
            div()
                .id(SharedString::from(format!("session-{index}-directory")))
                .test_support()
                .aria_label(format!("Working directory {directory}"))
                .font_family(mono.clone())
                .text_size(tokens::TEXT_CAPTION)
                .child(directory.clone()),
        );
    }
    if card.processes.is_empty() {
        content = content.child(caption(
            SharedString::from(format!("session-{index}-no-process")),
            "No process with a marker.",
            tokens,
        ));
    } else {
        content = content.child(process_table(card, index, mono, tokens));
    }
    for row in &card.processes {
        if let Some(reason) = row.not_stopped_reason() {
            content = content.child(caption(
                SharedString::from(format!("session-{index}-not-stopped-{}", row.pid)),
                format!(
                    "PID {}: {reason}; a stop of leftovers does not stop it.",
                    row.pid
                ),
                tokens,
            ));
        }
    }
    if let Some(control) = card_control(card, index, entity, model, tokens) {
        content = content.child(control);
    }
    inset(content, tokens)
}

pub fn anchored(nav: &NavLayout, card: AnyElement) -> AnyElement {
    div()
        .id(Section::Sessions.id())
        .test_support()
        .relative()
        .flex()
        .flex_col()
        .child(nav.marker(Section::Sessions))
        .child(card)
        .into_any_element()
}

/// The "Coding-agent sessions" card of the Applications screen.
pub fn sessions_card(
    sessions: &Shown<SessionsSnapshot>,
    entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let now: SystemTime = SystemTime::now();
    let mut header: ShellHeader =
        ShellHeader::new(IconName::SquareTerminal, "Coding-agent sessions")
            .subtitle("Processes that coding agents started, closed sessions first");
    let body: AnyElement = match sessions {
        Shown::Loading => skeleton_rows(4),
        Shown::Failed(reason) => failed_body("sessions-value", reason, tokens),
        Shown::Data { value, stale_age } => {
            let all = SessionStop::Leftovers { session: None };
            let slot = Slot::Stop(all.key());
            let opener: Entity<AppModel> = entity.clone();
            let stoppable: usize = value.stoppable();
            header = header.aside(
                ActionButton::new("sessions-stop-all", "Stop all leftovers…")
                    .accessible_label(format!("Stop all leftovers… ({stoppable} leftovers)"))
                    .variant(ButtonVariant::Secondary)
                    .loading(model.actions.is_busy(&slot))
                    .disabled(stoppable == 0 || model.actions.stop_open().is_some())
                    .on_click(move |_, window, cx| {
                        open_session_stop(
                            &opener,
                            all.clone(),
                            "Stop all leftovers".to_owned(),
                            window,
                            cx,
                        );
                    }),
            );
            let mut body = v_flex().gap(tokens::SPACE_3);
            if let Some(state) = model.actions.state(&slot) {
                body = body.child(action_status_short(
                    "sessions-stop-all-state",
                    state,
                    tokens,
                ));
            }
            if value.cards.is_empty() {
                body = body.child(body_line(
                    "sessions-empty",
                    "The reading has no process with the marker of a coding agent.",
                    true,
                    tokens,
                ));
            }
            for (index, session) in value.cards.iter().enumerate() {
                body = body.child(session_card(
                    session,
                    index,
                    (now, stale_age.is_some()),
                    entity,
                    model,
                    mono,
                    tokens,
                ));
            }
            if value.unreadable > 0 {
                body = body.child(caption(
                    "sessions-unreadable",
                    format!(
                        "The marker or the start time of {} processes of this user is not known; they can be processes of a session that the section does not show.",
                        value.unreadable
                    ),
                    tokens,
                ));
            }
            if !value.complete {
                body = body.child(caption(
                    "sessions-partial",
                    "Partial: a process of this user could not be read, so no process is known to be a leftover of a kind with an unknown agent.",
                    tokens,
                ));
            }
            body = body.child(caption("sessions-note", SESSIONS_NOTE, tokens));
            if let Some(age) = stale_age {
                body = body.child(stale_line("sessions-stale", age, tokens));
            }
            body = body.child(
                ProvenanceLine::new(value.source, value.captured_at, "sessions of this user")
                    .id("sessions-provenance"),
            );
            body.into_any_element()
        }
    };
    card(header, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::fixture::FixtureScenario;
    use crate::data::sessions::fixture;
    use std::time::Duration;

    fn healthy() -> SessionsSnapshot {
        fixture(
            FixtureScenario::Healthy,
            SystemTime::UNIX_EPOCH + Duration::from_hours(500_000),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn each_state_has_its_pill_and_unknown_is_not_open() {
        assert_eq!(state_pill(SessionState::Closed), ("Closed", Tone::Warning));
        assert_eq!(state_pill(SessionState::Open), ("Open", Tone::Brand));
        assert_eq!(
            state_pill(SessionState::Unknown),
            ("Not known", Tone::Neutral)
        );
    }

    #[test]
    fn the_fixture_orders_closed_then_the_longest_idle_then_busy_then_unknown() {
        let snapshot: SessionsSnapshot = healthy();
        let titles: Vec<String> = snapshot.cards.iter().map(SessionCard::title).collect();
        assert_eq!(
            titles,
            [
                "Closed sessions of Claude Code",
                "harbor-api",
                "ledger-web",
                "svalnir",
                "Sessions of Gemini CLI not known",
            ]
        );
        // The leftover that an application has is not counted.
        assert_eq!(snapshot.stoppable(), 2);
    }

    #[test]
    fn a_closed_card_stops_leftovers_and_an_open_card_ends_its_session() {
        let snapshot: SessionsSnapshot = healthy();
        assert_eq!(
            card_stop(&snapshot.cards[0]),
            Some(SessionStop::Leftovers {
                session: Some("ses-claude_code-closed".to_owned())
            })
        );
        assert!(matches!(
            card_stop(&snapshot.cards[1]),
            Some(SessionStop::End { .. })
        ));
        assert_eq!(card_stop(&snapshot.cards[4]), None);
        // While a dialog is open, each control is off and says why.
        assert!(control_off_reason(&snapshot.cards[0], true).is_some());
        assert_eq!(control_off_reason(&snapshot.cards[0], false), None);
    }

    #[test]
    fn the_record_line_of_a_busy_session_says_that_work_is_lost() {
        let snapshot: SessionsSnapshot = healthy();
        let busy = &snapshot.cards[3];
        assert!(busy.busy());
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        assert!(
            record_text(busy, now).contains("loses its work in progress"),
            "{}",
            record_text(busy, now)
        );
        assert!(card_label(busy, now).starts_with("svalnir, Claude Code, Open, 1 processes"));
    }
}
