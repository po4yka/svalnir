//! The Automation screen: the revision in effect, the recorded pause, and
//! each guard with its standing, its grant, and its thresholds. The pause
//! control, the enable and disable of a guard, and the rearm of an open
//! incident send their change to the agent (`crate::actions`).

use super::agent_state::{cooldown_facts, incident_block, span, span_left, threshold_text};
use super::common::{
    CardWidth, Shown, ago, body_line, caption, card, fact, failed_body, inset, problem_lines,
    screen, shown, skeleton_rows, stale_line, until,
};
use super::controls::{action_button, open_enable, open_rearm, slot_status};
use crate::{
    actions::{Action, Slot},
    data::{
        model::{GuardState, Measured},
        records::{
            AutomationSnapshot, CodingAgentsRow, ControllerSnapshot, CooldownSubject,
            FreshMeasurement, GrantRow, GuardDetail, IncidentRow, IncidentUsage, PauseKind,
            PauseRow, RevisionRow, StatusAge,
        },
        store::AppModel,
    },
    theme::tokens::{self, Tokens},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        pill::{MonoTag, StatusPill, Tone},
        surface::ShellHeader,
    },
};
use gpui_kit::{
    AnyElement, AppContext as _, Context, Entity, IntoElement, ParentElement, Render, SharedString,
    Styled, Window,
    component::{ActiveTheme as _, IconName, h_flex, v_flex},
};
use std::time::{Duration, SystemTime};
use svalnir_core::policy::PolicyId;

#[must_use]
pub(super) fn readiness(
    standing: GuardState,
    current: bool,
    detail: &'static str,
) -> (GuardState, &'static str) {
    if standing == GuardState::Active && !current {
        (
            GuardState::Blocked,
            "The grant is active. Current agent status is unavailable.",
        )
    } else {
        (standing, detail)
    }
}

#[must_use]
pub fn guard_pill(
    standing: GuardState,
    paused: bool,
    detail: &'static str,
) -> (&'static str, Tone, &'static str) {
    match (standing, paused) {
        (GuardState::Active, false) => ("Active", Tone::Positive, detail),
        (GuardState::Active, true) => (
            "Paused",
            Tone::Warning,
            "Automation is paused: the guard starts no new action until the pause ends.",
        ),
        (GuardState::Blocked, _) => ("Blocked", Tone::Warning, detail),
        (GuardState::Inactive, _) => ("Inactive", Tone::Neutral, detail),
    }
}

#[must_use]
pub const fn is_paused(pause: Option<&PauseRow>) -> bool {
    matches!(pause, Some(PauseRow::Paused { .. }))
}

/// The pill text, the tone, and the sentence of the pause at `now`, as the
/// agent decided it at `read_at`. `None` means that the authority record
/// was not read: the state is not known, which is not "not paused".
#[must_use]
pub fn pause_summary(
    pause: Option<&PauseRow>,
    read_at: SystemTime,
    now: SystemTime,
) -> (&'static str, Tone, String) {
    match pause {
        None => (
            "Unknown",
            Tone::Neutral,
            "The pause state was not read.".to_owned(),
        ),
        Some(PauseRow::NotPaused) => (
            "Not paused",
            Tone::Neutral,
            "No pause is recorded.".to_owned(),
        ),
        Some(PauseRow::Paused {
            since,
            kind,
            remaining,
            until: deadline,
        }) => {
            let started: String = since.map_or_else(
                || "at a time that is not recorded".to_owned(),
                |since| ago(since, now),
            );
            let sentence: String = match (kind, remaining) {
                (PauseKind::Indefinite, _) => {
                    format!("Automation was paused {started}. The pause has no end time.")
                }
                (PauseKind::Retained, _) => format!(
                    "Automation was paused {started}, in a different boot or clock of the agent. Its end cannot be established, so it stays until you resume."
                ),
                (PauseKind::Timed, Some(remaining)) => {
                    // The monotonic time that remained at the reading, less
                    // the time since the reading.
                    let left: Duration =
                        remaining.saturating_sub(now.duration_since(read_at).unwrap_or_default());
                    if left.as_secs() == 0 {
                        format!("Automation was paused {started}. The pause ends now.")
                    } else {
                        format!(
                            "Automation was paused {started}. The pause ends in {}.",
                            span_left(left)
                        )
                    }
                }
                (PauseKind::Timed, None) => match deadline.and_then(|time| until(time, now)) {
                    Some(text) => {
                        format!("Automation was paused {started}. The pause ends {text}.")
                    }
                    None => format!("Automation was paused {started}. The pause has an end time."),
                },
            };
            ("Paused", Tone::Warning, sentence)
        }
        Some(PauseRow::Expired { since }) => (
            "Pause ended",
            Tone::Neutral,
            format!(
                "A pause{} reached its end on the clock of the agent. It inhibits nothing, and the agent removes the record.",
                since.map_or_else(String::new, |since| format!(" from {}", ago(since, now)))
            ),
        ),
    }
}

/// The sentence about a fresh measurement after the end of a pause. `None`
/// when no pause ended.
#[must_use]
pub const fn measurement_sentence(measurement: FreshMeasurement) -> Option<&'static str> {
    match measurement {
        FreshMeasurement::NotNeeded => None,
        FreshMeasurement::Awaiting => {
            Some("Automatic work waits for a measurement that is newer than the end of the pause.")
        }
        FreshMeasurement::NotKnown => Some(
            "Whether the agent has a measurement that is newer than the end of the pause is not known: the journal does not record it.",
        ),
    }
}

/// The pill text and tone of a grant.
#[must_use]
pub const fn grant_pill(grant: &GrantRow) -> (&'static str, Tone) {
    if grant.revoked {
        ("Revoked", Tone::Negative)
    } else if grant.in_effect {
        ("In effect", Tone::Positive)
    } else {
        ("Not in effect", Tone::Warning)
    }
}

/// The text of the expiry of a grant at `now`.
#[must_use]
pub fn expiry_text(grant: &GrantRow, now: SystemTime) -> String {
    match grant.expires_at {
        None => "No expiry".to_owned(),
        Some(time) => until(time, now).unwrap_or_else(|| format!("Expired {}", ago(time, now))),
    }
}

/// The note below the fact of `[coding_agents].allow_changes`, for a state
/// that refuses or that the window did not read. Each state has its own
/// note: a key that the window did not read can be `true` for the command,
/// which reads the revision in effect at each apply.
#[must_use]
pub const fn coding_agents_note(row: CodingAgentsRow) -> Option<&'static str> {
    match row {
        CodingAgentsRow::Permitted | CodingAgentsRow::PermittedWithNoRevision => None,
        CodingAgentsRow::Refused => Some(
            "The configuration key [coding_agents].allow_changes of the revision in effect is false, so svalnir mcp cannot apply a plan. Only the user changes it, with svalnir config apply. The read-only tools and plan preparation still work.",
        ),
        CodingAgentsRow::NotKnown => Some(
            "This window could not read the configuration key [coding_agents].allow_changes. The command reads it from the revision in effect at each apply, and a key that it cannot read refuses the apply of svalnir mcp.",
        ),
    }
}

/// The value of the fact of `[coding_agents].allow_changes` and whether
/// the value is muted (not read).
#[must_use]
pub const fn coding_agents_text(row: CodingAgentsRow) -> (&'static str, bool) {
    match row {
        CodingAgentsRow::Permitted => ("Permitted", false),
        CodingAgentsRow::PermittedWithNoRevision => ("Permitted (default)", false),
        CodingAgentsRow::Refused => ("Refused", false),
        CodingAgentsRow::NotKnown => ("Not read", true),
    }
}

/// "Yes", "No", or an em dash for a value that is not known.
const fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "Yes",
        Some(false) => "No",
        None => "\u{2014}",
    }
}

/// The Automation screen entity.
#[derive(Debug)]
pub struct AutomationScreen {
    monitoring: Entity<super::first_run::monitoring::MonitoringCard>,
    model: Entity<AppModel>,
    activation: u64,
}

impl AutomationScreen {
    /// Creates the screen and observes the model.
    pub fn new(model: Entity<AppModel>, cx: &mut Context<Self>) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        let port = model.read(cx).first_run_port();
        Self {
            monitoring: cx.new(|_| super::first_run::monitoring::MonitoringCard::new(port)),
            model,
            activation: 1,
        }
    }

    /// Marks a new activation of the screen: the cards enter again.
    pub fn activate(&mut self, cx: &mut Context<Self>) {
        self.monitoring
            .update(cx, super::first_run::monitoring::MonitoringCard::refresh);
        self.activation += 1;
        cx.notify();
    }
}

/// The pause control: a resume while a pause is recorded, else a timed and
/// an open pause. With no authority record read, the control is absent.
fn pause_controls(
    pause: Option<&PauseRow>,
    entity: &Entity<AppModel>,
    model: &AppModel,
) -> Option<AnyElement> {
    let busy: bool = model.actions.is_busy(&Slot::Pause);
    let row = h_flex().gap(tokens::SPACE_2);
    match pause? {
        // An expired pause has a record that a resume removes.
        PauseRow::Paused { .. } | PauseRow::Expired { .. } => Some(
            row.child(action_button(
                "automation-resume",
                "Resume automation",
                ButtonVariant::Secondary,
                entity,
                Action::Resume,
                busy,
            ))
            .into_any_element(),
        ),
        PauseRow::NotPaused => Some(
            row.child(action_button(
                "automation-pause-hour",
                "Pause automation for 1 hour",
                ButtonVariant::Secondary,
                entity,
                Action::Pause {
                    duration: Some(PAUSE_HOUR),
                },
                busy,
            ))
            .child(action_button(
                "automation-pause-open",
                "Pause until resumed",
                ButtonVariant::Quiet,
                entity,
                Action::Pause { duration: None },
                busy,
            ))
            .into_any_element(),
        ),
    }
}

/// The length of the timed pause. The menu bar item uses it too.
pub const PAUSE_HOUR: Duration = Duration::from_secs(3600);

fn state_card(
    automation: &Shown<AutomationSnapshot>,
    entity: &Entity<AppModel>,
    model: &AppModel,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let mut header: ShellHeader = ShellHeader::new(IconName::Settings2, "Pause and revision")
        .subtitle("What the guards may do now");
    let body: AnyElement = match automation {
        Shown::Loading => skeleton_rows(4),
        Shown::Failed(reason) => failed_body("automation-value", reason, tokens),
        Shown::Data { value, stale_age } => {
            let stale: bool = stale_age.is_some();
            let (text, tone, sentence) =
                pause_summary(value.pause.as_ref(), value.captured_at, now);
            header = header.aside(StatusPill::new(text, tone).id("automation-pause-pill"));
            let mut body = v_flex().gap(tokens::SPACE_2);
            body = body.child(body_line("automation-pause", sentence, stale, tokens));
            if let Some(sentence) = measurement_sentence(value.measurement) {
                body = body.child(caption("automation-pause-measurement", sentence, tokens));
            }
            body = body
                .children(pause_controls(value.pause.as_ref(), entity, model))
                .children(slot_status(
                    "automation-pause-state",
                    model,
                    &Slot::Pause,
                    tokens,
                ));
            if let Some(revision) = &value.revision {
                body = body
                    .child(fact(
                        "automation-revision",
                        "Revision in effect",
                        revision.id.clone(),
                        mono,
                        stale,
                        tokens,
                    ))
                    .child(fact(
                        "automation-profile",
                        "Profile",
                        revision.profile.clone(),
                        mono,
                        stale,
                        tokens,
                    ))
                    .child(fact(
                        "automation-activated",
                        "Activated",
                        ago(revision.activated_at, now),
                        mono,
                        stale,
                        tokens,
                    ));
            } else {
                let text: &str = if value.pause.is_none() {
                    // The authority record was not read: the revision is not known.
                    "The revision in effect was not read."
                } else if value.journal_present {
                    "No policy revision is in effect. No guard can act."
                } else {
                    "No journal exists in the state directory, so no policy revision is in effect. No guard can act."
                };
                body = body.child(body_line("automation-no-revision", text, true, tokens));
            }
            let (switch, muted) = coding_agents_text(value.coding_agents);
            body = body.child(fact(
                "automation-coding-agents",
                "Changes from coding agents",
                switch,
                mono,
                stale || muted,
                tokens,
            ));
            // The note is for a state that refuses or that was not read: the
            // usual state needs no line of its own.
            if let Some(note) = coding_agents_note(value.coding_agents) {
                body = body.child(caption("automation-coding-agents-note", note, tokens));
            }
            body = body.children(problem_lines("automation", &value.problems, tokens));
            if let Some(age) = stale_age {
                body = body.child(stale_line("automation-stale", age, tokens));
            }
            body = body.child(caption(
                "automation-control-note",
                "A change goes to the agent through the operation journal. With no agent, the window writes a pause, a resume, or an enable or disable to the authority record directly, as the command-line client does, and refuses a rearm. A pause stops new automatic interventions; it does not stop an admitted operation.",
                tokens,
            ));
            body.into_any_element()
        }
    };
    card(header, body)
}

fn grant_block(
    guard: &GuardDetail,
    grant: &GrantRow,
    now: SystemTime,
    stale: bool,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let name: &str = guard.name;
    let (text, tone) = grant_pill(grant);
    let mut classes = h_flex().flex_wrap().gap(tokens::SPACE_1);
    for class in &grant.action_classes {
        classes = classes.child(MonoTag::new(
            SharedString::from(format!("automation-class-{name}-{class}")),
            class.clone(),
        ));
    }
    let mut block = v_flex()
        .gap(tokens::SPACE_2)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .justify_between()
                .child(caption(
                    SharedString::from(format!("automation-grant-title-{name}")),
                    "Action grant: the authorized action classes",
                    tokens,
                ))
                .child(
                    StatusPill::new(text, tone)
                        .id(SharedString::from(format!("automation-grant-{name}"))),
                ),
        )
        .child(classes);
    if grant.action_classes.is_empty() {
        block = block.child(caption(
            SharedString::from(format!("automation-no-class-{name}")),
            "The grant authorizes no action class.",
            tokens,
        ));
    }
    block = block
        .child(fact(
            SharedString::from(format!("automation-grant-id-{name}")),
            "Grant",
            grant.id.clone(),
            mono,
            stale,
            tokens,
        ))
        .child(fact(
            SharedString::from(format!("automation-grant-expiry-{name}")),
            "Expiry",
            expiry_text(grant, now),
            mono,
            stale,
            tokens,
        ));
    if !grant.rules.is_empty() {
        block = block.child(fact(
            SharedString::from(format!("automation-grant-rules-{name}")),
            "Rules",
            grant.rules.join(", "),
            mono,
            stale,
            tokens,
        ));
    }
    inset(block, tokens)
}

fn schedule_text(schedule: &svalnir_core::config::EvictionSchedule) -> String {
    use crate::data::records::ThresholdQuantity;
    let rules = schedule
        .approved_rules
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let interval = threshold_text(ThresholdQuantity::Nanoseconds(schedule.interval.get()));
    let quiet = threshold_text(ThresholdQuantity::Nanoseconds(schedule.quiet_period.get()));
    let bytes = threshold_text(ThresholdQuantity::Bytes(schedule.byte_limit.get()));
    let units = super::common::count(schedule.unit_limit.get(), "unit", "units");
    format!(
        "This schedule permits permanent removal every {interval}, even with free space. Each run can remove up to {units} and {bytes} after {quiet} of inactivity. The approved rules are {rules}."
    )
}

/// The enable or disable control of a guard. An enable needs a revision in
/// effect that gives the guard action classes.
fn guard_controls(
    guard: &GuardDetail,
    revision: Option<&RevisionRow>,
    entity: &Entity<AppModel>,
    model: &AppModel,
    tokens: &Tokens,
) -> AnyElement {
    let name: &str = guard.name;
    let policy = guard.policy;
    let busy: bool = model.actions.is_busy(&Slot::Guard(policy));
    let mut column = v_flex().gap(tokens::SPACE_2);
    let schedule = guard.schedule.as_ref().map(schedule_text);
    if let Some(text) = &schedule {
        column = column.child(body_line(
            "automation-scheduled-eviction",
            text.clone(),
            false,
            tokens,
        ));
    }
    if guard.enabled {
        column = column.child(
            h_flex().child(
                action_button(
                    SharedString::from(format!("automation-disable-{name}")),
                    "Disable",
                    ButtonVariant::Secondary,
                    entity,
                    Action::Disable { policy },
                    busy,
                )
                .accessible_label(format!("Disable the {name}")),
            ),
        );
    } else if let Some(revision) = revision.filter(|_| !guard.scope_classes.is_empty()) {
        let entity: Entity<AppModel> = entity.clone();
        let revision: String = revision.id.clone();
        let classes = guard.scope_classes.clone();
        column = column.child(
            h_flex().child(
                ActionButton::new(
                    SharedString::from(format!("automation-enable-{name}")),
                    "Enable…",
                )
                .accessible_label(format!("Enable the {name}…"))
                .variant(ButtonVariant::Secondary)
                .loading(busy)
                .on_click(move |_, window, cx| {
                    open_enable(
                        &entity,
                        policy,
                        revision.clone(),
                        classes.clone(),
                        schedule.clone(),
                        window,
                        cx,
                    );
                }),
            ),
        );
    } else {
        column = column.child(caption(
            SharedString::from(format!("automation-enable-note-{name}")),
            "The revision in effect gives this guard no action class, so it cannot be enabled. Activate a configuration that requests it.",
            tokens,
        ));
    }
    column
        .children(slot_status(
            SharedString::from(format!("automation-guard-state-{name}")),
            model,
            &Slot::Guard(policy),
            tokens,
        ))
        .into_any_element()
}

/// The open incidents that the rearm control offers, from the controller
/// reading of the agent (`observe::read_agent_records_at`), or the reason
/// that the control is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RearmOffer {
    /// The first controller reading is not done.
    Loading,
    /// The controller reading is current: each open incident of the guard
    /// with its budget generation and its usage.
    Ready(Vec<IncidentUsage>),
    /// The reading is stale, stopped, not known, or absent, so the control
    /// is off. `incidents` are the incidents that the window knows from an
    /// older reading or from the status record, with their generations;
    /// each shows a control that is off.
    Off {
        /// One sentence: why the control is off.
        reason: String,
        /// The known incidents: identity and generation.
        incidents: Vec<(String, u64)>,
    },
}

/// The rearm offer of `policy` from the controller reading. A reading is
/// current only when the window read it recently and the status record of
/// the agent is at most 90 s old: the agent then runs, and its open
/// incidents are those of the reading. `status` are the open incidents of
/// the last status record, which can be 30 s old.
#[must_use]
pub fn rearm_offer(
    policy: PolicyId,
    controller: &Shown<ControllerSnapshot>,
    status: &[IncidentRow],
) -> RearmOffer {
    let off = |reason: String, rows: &[IncidentUsage]| {
        let mut incidents: Vec<(String, u64)> = rows
            .iter()
            .filter(|incident| incident.policy == policy)
            .map(|incident| (incident.id.clone(), incident.generation))
            .collect();
        for row in status {
            if !incidents.iter().any(|(id, _)| *id == row.id) {
                incidents.push((row.id.clone(), row.generation));
            }
        }
        RearmOffer::Off { reason, incidents }
    };
    let (value, stale_age) = match controller {
        Shown::Loading => return RearmOffer::Loading,
        Shown::Failed(reason) => {
            return off(
                format!("Rearm is off: the state of the guards could not be read: {reason}"),
                &[],
            );
        }
        Shown::Data { value, stale_age } => (value, stale_age),
    };
    let rows = match &value.rows {
        Measured::Unavailable(reason) => {
            return off(
                format!(
                    "Rearm is off: the state of the guards has no record: {}",
                    super::common::clause(reason)
                ),
                &[],
            );
        }
        Measured::Value(rows) => rows,
    };
    if let Some(age) = stale_age {
        return off(
            format!(
                "Rearm is off: this window read the controller record {age}, so the open incidents are not known now."
            ),
            &rows.incidents,
        );
    }
    let reason: Option<String> = match value.status_age {
        StatusAge::Current => None,
        StatusAge::Stale { age } => Some(format!(
            "Rearm is off: the status of the agent is {} old, so the agent does not run or does not write, and the open incidents are not known now.",
            span(age)
        )),
        StatusAge::Stopped => Some(
            "Rearm is off: the agent recorded that it stopped, so no process decides a rearm."
                .to_owned(),
        ),
        StatusAge::Unknown => Some(
            "Rearm is off: the journal has no usable status record of the agent, so it is not known whether the agent runs."
                .to_owned(),
        ),
    };
    match reason {
        Some(reason) => off(reason, &rows.incidents),
        None => RearmOffer::Ready(
            rows.incidents
                .iter()
                .filter(|incident| incident.policy == policy)
                .cloned()
                .collect(),
        ),
    }
}

/// The open incidents of `guard` with their rearm controls, from the
/// controller reading.
fn rearm_rows(
    guard: &GuardDetail,
    controller: &Shown<ControllerSnapshot>,
    entity: &Entity<AppModel>,
    model: &AppModel,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    match rearm_offer(guard.policy, controller, &guard.incidents) {
        RearmOffer::Loading => vec![skeleton_rows(1)],
        RearmOffer::Ready(incidents) => incidents
            .iter()
            .map(|incident| {
                let usage: AnyElement =
                    incident_block("automation", incident, now, false, mono, tokens);
                incident_row(
                    guard,
                    (&incident.id, incident.generation),
                    true,
                    usage,
                    entity,
                    model,
                    mono,
                    tokens,
                )
            })
            .collect(),
        RearmOffer::Off { reason, incidents } => {
            let name: &str = guard.name;
            let mut rows: Vec<AnyElement> = incidents
                .iter()
                .map(|(id, generation)| {
                    let usage: AnyElement = caption(
                        SharedString::from(format!("automation-incident-usage-{id}")),
                        "The usage is not shown: the state of the guards is not current.",
                        tokens,
                    );
                    incident_row(
                        guard,
                        (id, *generation),
                        false,
                        usage,
                        entity,
                        model,
                        mono,
                        tokens,
                    )
                })
                .collect();
            rows.push(caption(
                SharedString::from(format!("automation-rearm-off-{name}")),
                reason,
                tokens,
            ));
            rows
        }
    }
}

/// One open incident with its rearm control. `enabled` is false when the
/// controller reading is not current: the control is off.
#[expect(
    clippy::too_many_arguments,
    reason = "a row builder takes the incident, its context, and the theme values"
)]
fn incident_row(
    guard: &GuardDetail,
    (id, generation): (&str, u64),
    enabled: bool,
    usage: AnyElement,
    entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let slot = Slot::Incident(id.to_owned());
    let busy: bool = model.actions.is_busy(&slot);
    let policy: PolicyId = guard.policy;
    let incident: String = id.to_owned();
    let opener: Entity<AppModel> = entity.clone();
    let rearm = ActionButton::new(
        SharedString::from(format!("automation-rearm-{id}")),
        "Rearm…",
    )
    .accessible_label(format!("Rearm incident {id}…"))
    .variant(ButtonVariant::Quiet)
    .loading(busy)
    .disabled(!enabled)
    .on_click(move |_, window, cx| {
        open_rearm(&opener, policy, incident.clone(), generation, window, cx);
    });
    let block = v_flex()
        .gap(tokens::SPACE_1)
        .child(fact(
            SharedString::from(format!("automation-incident-{id}")),
            "Open incident",
            format!("{id} · generation {generation}"),
            mono,
            !enabled,
            tokens,
        ))
        .child(h_flex().child(rearm))
        .children(slot_status(
            SharedString::from(format!("automation-incident-state-{id}")),
            model,
            &slot,
            tokens,
        ))
        .child(usage);
    inset(block, tokens)
}

/// The pass cooldowns of the disk guard from the controller record.
fn disk_cooldowns(
    controller: &Shown<ControllerSnapshot>,
    stale: bool,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let note = |text: String| vec![caption("automation-disk-cooldown-note", text, tokens)];
    let rows = match controller {
        Shown::Loading => return vec![skeleton_rows(1)],
        Shown::Failed(reason) => {
            return note(format!(
                "The pass cooldowns are not shown: {}",
                super::common::clause(reason)
            ));
        }
        Shown::Data { value, .. } => match &value.rows {
            Measured::Unavailable(reason) => {
                return note(format!(
                    "The pass cooldowns are not shown: {}",
                    super::common::clause(reason)
                ));
            }
            Measured::Value(rows) => rows,
        },
    };
    let facts: Vec<AnyElement> = cooldown_facts(
        "automation-disk",
        &rows.cooldowns,
        |subject| matches!(subject, CooldownSubject::DiskPass { .. }),
        stale,
        mono,
        tokens,
    );
    if facts.is_empty() {
        note("The controller record has no pass cooldown.".to_owned())
    } else {
        facts
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "a card builder takes the guard, its context, and the theme values"
)]
fn guard_card(
    guard: &GuardDetail,
    revision: Option<&RevisionRow>,
    controller: &Shown<ControllerSnapshot>,
    paused: bool,
    journal_present: bool,
    entity: &Entity<AppModel>,
    model: &AppModel,
    now: SystemTime,
    stale: bool,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let name: &str = guard.name;
    let current = !stale
        && matches!(&model.agent, crate::data::model::Loadable::Ready(agent)
        if matches!(agent.state, crate::data::model::AgentState::Reporting { .. }));
    let (standing, detail) = readiness(guard.standing, current, guard.detail);
    let (text, tone, detail) = guard_pill(standing, paused, detail);
    // The title is the guard name as words ("Disk guard"); `name` stays the
    // identifier of the element ids and of the CLI.
    let header: ShellHeader = ShellHeader::new(IconName::Settings, super::common::spaced(name))
        .subtitle(detail)
        .aside(
            StatusPill::new(text, tone).id(SharedString::from(format!("automation-guard-{name}"))),
        );
    let mut body = v_flex()
        .gap(tokens::SPACE_2)
        .child(fact(
            SharedString::from(format!("automation-enabled-{name}")),
            "Enabled by the user",
            yes_no(Some(guard.enabled)),
            mono,
            stale,
            tokens,
        ))
        .child(fact(
            SharedString::from(format!("automation-requested-{name}")),
            "Requested by the revision",
            yes_no(guard.requested),
            mono,
            stale,
            tokens,
        ))
        .child(guard_controls(guard, revision, entity, model, tokens));
    if journal_present {
        body = body.children(rearm_rows(
            guard, controller, entity, model, now, mono, tokens,
        ));
        if guard.policy == PolicyId::DiskGuard {
            if let Shown::Data { value, .. } = controller
                && let Some(decision) = &value.latest_scheduled_eviction
            {
                body = body.child(caption(
                    "automation-scheduled-cleanup",
                    format!("Scheduled cleanup · Last decision · {decision}"),
                    tokens,
                ));
            }
            body = body.children(disk_cooldowns(controller, stale, mono, tokens));
        }
    } else {
        body = body.child(caption(
            SharedString::from(format!("automation-rearm-off-{name}")),
            "Rearm is off: with no journal, the guard has no incident and no cooldown.",
            tokens,
        ));
    }
    body = match &guard.grant {
        Some(grant) => body.child(grant_block(guard, grant, now, stale, mono, tokens)),
        None => body.child(caption(
            SharedString::from(format!("automation-no-grant-{name}")),
            "The guard has no action grant, so it has no authorized action class.",
            tokens,
        )),
    };
    if !guard.thresholds.is_empty() {
        let mut list = v_flex().gap(tokens::SPACE_1).child(caption(
            SharedString::from(format!("automation-thresholds-title-{name}")),
            "Thresholds of the revision, each with the unit of its configuration field.",
            tokens,
        ));
        for threshold in &guard.thresholds {
            let key: &str = threshold.key.as_str();
            list = list.child(fact(
                SharedString::from(format!("automation-threshold-{name}-{key}")),
                key,
                threshold_text(threshold.value),
                mono,
                stale,
                tokens,
            ));
        }
        body = body.child(inset(list, tokens));
    }
    card(header, body)
}

impl Render for AutomationScreen {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let entity: Entity<AppModel> = self.model.clone();
        let model: &AppModel = self.model.read(cx);
        let now: SystemTime = SystemTime::now();
        let automation = shown(&model.automation, now, |automation| automation.captured_at);
        let controller = shown(&model.controller, now, |controller| controller.captured_at);
        let mut cards: Vec<(CardWidth, AnyElement)> = vec![(
            CardWidth::Full,
            state_card(&automation, &entity, model, now, &mono, tokens),
        )];
        if let Shown::Data { value, stale_age } = &automation {
            for guard in &value.guards {
                cards.push((
                    CardWidth::Share,
                    guard_card(
                        guard,
                        value.revision.as_ref(),
                        &controller,
                        is_paused(value.pause.as_ref()),
                        value.journal_present,
                        &entity,
                        model,
                        now,
                        stale_age.is_some(),
                        &mono,
                        tokens,
                    ),
                ));
            }
        }
        cards.push((CardWidth::Full, self.monitoring.clone().into_any_element()));
        screen("Automation", cards, self.activation, cx.reduce_motion())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
    }

    #[test]
    fn a_schedule_confirmation_names_the_limits_quiet_period_and_rules() {
        let config = svalnir_core::config::parse_and_validate(
            "schema_version=1\n[disk_guard]\nenabled=true\napproved_rules=['example.cache']\n[disk_guard.schedule]\ninterval='7d'\nquiet_period='6h'\nbyte_limit='1GiB'\nunit_limit=4\napproved_rules=['example.cache']"
        ).result.unwrap();
        let text = schedule_text(config.disk_guard().schedule.as_ref().unwrap());
        for part in [
            "permanent removal",
            "7 d",
            "6 h",
            "1 GiB",
            "4 units",
            "example.cache",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }

    fn grant(revoked: bool, in_effect: bool, expires_at: Option<SystemTime>) -> GrantRow {
        GrantRow {
            id: "g".to_owned(),
            action_classes: Vec::new(),
            rules: Vec::new(),
            granted_at: SystemTime::UNIX_EPOCH,
            expires_at,
            revoked,
            in_effect,
        }
    }

    #[test]
    fn a_pause_that_was_not_read_is_unknown_and_not_not_paused() {
        let (text, tone, _) = pause_summary(None, now(), now());
        assert_eq!((text, tone), ("Unknown", Tone::Neutral));
        let (text, _, sentence) = pause_summary(Some(&PauseRow::NotPaused), now(), now());
        assert_eq!(text, "Not paused");
        assert_eq!(sentence, "No pause is recorded.");
    }

    fn paused(kind: PauseKind, remaining: Option<Duration>) -> PauseRow {
        PauseRow::Paused {
            since: Some(now() - Duration::from_mins(10)),
            remaining,
            until: remaining.map(|remaining| now() + remaining),
            kind,
        }
    }

    #[test]
    fn a_pause_states_its_start_and_its_end_on_the_clock_of_the_agent() {
        let (text, tone, sentence) =
            pause_summary(Some(&paused(PauseKind::Indefinite, None)), now(), now());
        assert_eq!((text, tone), ("Paused", Tone::Warning));
        assert_eq!(
            sentence,
            "Automation was paused 10 min ago. The pause has no end time."
        );
        let timed = paused(PauseKind::Timed, Some(Duration::from_mins(20)));
        let (_, _, sentence) = pause_summary(Some(&timed), now(), now());
        assert_eq!(
            sentence,
            "Automation was paused 10 min ago. The pause ends in 20 min."
        );
        // The time since the reading counts down the monotonic remainder.
        let (_, _, sentence) = pause_summary(Some(&timed), now(), now() + Duration::from_mins(5));
        assert!(
            sentence.ends_with("The pause ends in 15 min."),
            "{sentence}"
        );
        let (_, _, sentence) = pause_summary(Some(&timed), now(), now() + Duration::from_mins(30));
        assert!(sentence.ends_with("The pause ends now."), "{sentence}");
        let (text, _, sentence) =
            pause_summary(Some(&paused(PauseKind::Retained, None)), now(), now());
        assert_eq!(text, "Paused");
        assert!(sentence.contains("stays until you resume"), "{sentence}");
    }

    #[test]
    fn an_expired_pause_inhibits_nothing() {
        let expired = PauseRow::Expired {
            since: Some(now() - Duration::from_hours(2)),
        };
        let (text, tone, _) = pause_summary(Some(&expired), now(), now());
        assert_eq!((text, tone), ("Pause ended", Tone::Neutral));
        assert_eq!(measurement_sentence(FreshMeasurement::NotNeeded), None);
        assert!(measurement_sentence(FreshMeasurement::NotKnown).is_some());
        assert!(measurement_sentence(FreshMeasurement::Awaiting).is_some());
    }

    #[test]
    fn the_coding_agent_switch_names_each_state_and_mutes_an_unknown_one() {
        assert_eq!(
            coding_agents_text(CodingAgentsRow::Permitted),
            ("Permitted", false)
        );
        assert_eq!(
            coding_agents_text(CodingAgentsRow::PermittedWithNoRevision),
            ("Permitted (default)", false)
        );
        assert_eq!(
            coding_agents_text(CodingAgentsRow::Refused),
            ("Refused", false)
        );
        assert_eq!(
            coding_agents_text(CodingAgentsRow::NotKnown),
            ("Not read", true)
        );
    }

    #[test]
    fn a_refused_and_an_unread_switch_have_different_notes() {
        assert_eq!(coding_agents_note(CodingAgentsRow::Permitted), None);
        assert_eq!(
            coding_agents_note(CodingAgentsRow::PermittedWithNoRevision),
            None
        );
        let refused: &str = coding_agents_note(CodingAgentsRow::Refused).unwrap();
        assert!(refused.contains("is false"), "{refused}");
        assert!(!refused.contains("could not read"), "{refused}");
        let unread: &str = coding_agents_note(CodingAgentsRow::NotKnown).unwrap();
        assert!(unread.contains("could not read"), "{unread}");
        assert!(!unread.contains("is false"), "{unread}");
    }

    #[test]
    fn a_grant_pill_has_three_states() {
        assert_eq!(grant_pill(&grant(true, false, None)).0, "Revoked");
        assert_eq!(grant_pill(&grant(false, true, None)).0, "In effect");
        assert_eq!(grant_pill(&grant(false, false, None)).0, "Not in effect");
    }

    #[test]
    fn the_expiry_is_none_remaining_or_passed() {
        assert_eq!(expiry_text(&grant(false, true, None), now()), "No expiry");
        assert_eq!(
            expiry_text(
                &grant(false, true, Some(now() + Duration::from_hours(48))),
                now()
            ),
            "in 2 d"
        );
        assert_eq!(
            expiry_text(
                &grant(false, false, Some(now() - Duration::from_hours(3))),
                now()
            ),
            "Expired 3 h ago"
        );
    }

    fn data(snapshot: ControllerSnapshot, stale_age: Option<&str>) -> Shown<ControllerSnapshot> {
        Shown::Data {
            value: std::sync::Arc::new(snapshot),
            stale_age: stale_age.map(str::to_owned),
        }
    }

    fn controller_of(scenario: crate::data::fixture::FixtureScenario) -> ControllerSnapshot {
        use crate::data::DataSource as _;
        crate::data::fixture::FixtureSource::new(scenario).controller()
    }

    fn status_incident() -> Vec<IncidentRow> {
        vec![IncidentRow {
            id: "inc-status".to_owned(),
            generation: 4,
        }]
    }

    #[test]
    fn an_old_agent_reading_cannot_light_an_active_guard() {
        assert_eq!(
            readiness(GuardState::Active, false, "active").0,
            GuardState::Blocked
        );
        assert_eq!(
            readiness(GuardState::Active, true, "active").0,
            GuardState::Active
        );
        assert_eq!(
            readiness(GuardState::Inactive, false, "off").0,
            GuardState::Inactive
        );
    }

    #[test]
    fn a_current_reading_offers_the_incidents_of_the_controller_not_of_the_status() {
        use crate::data::fixture::FixtureScenario;
        let shown = data(controller_of(FixtureScenario::Pressure), None);
        let offer = rearm_offer(PolicyId::MemoryGuard, &shown, &status_incident());
        let RearmOffer::Ready(incidents) = offer else {
            panic!("not ready: {offer:?}");
        };
        let ids: Vec<(&str, u64)> = incidents
            .iter()
            .map(|incident| (incident.id.as_str(), incident.generation))
            .collect();
        assert_eq!(ids, vec![("inc-fixture-memory-1", 2)]);
        // An incident of the other guard is not offered.
        assert_eq!(
            rearm_offer(PolicyId::DiskGuard, &shown, &[]),
            RearmOffer::Ready(Vec::new())
        );
    }

    #[test]
    fn a_stale_status_turns_the_control_off_and_keeps_the_known_incidents() {
        use crate::data::fixture::FixtureScenario;
        let mut snapshot = controller_of(FixtureScenario::Pressure);
        snapshot.status_age = StatusAge::Stale {
            age: Duration::from_mins(12),
        };
        let offer = rearm_offer(
            PolicyId::MemoryGuard,
            &data(snapshot, None),
            &status_incident(),
        );
        let RearmOffer::Off { reason, incidents } = offer else {
            panic!("not off: {offer:?}");
        };
        assert!(reason.contains("12 min old"), "{reason}");
        assert_eq!(
            incidents,
            vec![
                ("inc-fixture-memory-1".to_owned(), 2),
                ("inc-status".to_owned(), 4)
            ]
        );
    }

    #[test]
    fn each_unusable_reading_turns_the_control_off_with_its_reason() {
        use crate::data::fixture::FixtureScenario;
        let stopped = ControllerSnapshot {
            status_age: StatusAge::Stopped,
            ..controller_of(FixtureScenario::Pressure)
        };
        let unknown = ControllerSnapshot {
            status_age: StatusAge::Unknown,
            ..controller_of(FixtureScenario::Pressure)
        };
        let cases: Vec<(Shown<ControllerSnapshot>, &str)> = vec![
            (
                Shown::Failed("disk error".to_owned()),
                "could not be read: disk error",
            ),
            (
                data(controller_of(FixtureScenario::AgentAbsent), None),
                "has no record: no journal exists",
            ),
            (
                data(controller_of(FixtureScenario::Pressure), Some("12 min ago")),
                "read the controller record 12 min ago",
            ),
            (data(stopped, None), "recorded that it stopped"),
            (data(unknown, None), "no usable status record"),
        ];
        for (shown, expected) in cases {
            let offer = rearm_offer(PolicyId::MemoryGuard, &shown, &status_incident());
            let RearmOffer::Off { reason, incidents } = offer else {
                panic!("not off: {offer:?}");
            };
            assert!(reason.starts_with("Rearm is off: "), "{reason}");
            assert!(reason.contains(expected), "{reason}");
            assert!(
                incidents.contains(&("inc-status".to_owned(), 4)),
                "{incidents:?}"
            );
        }
        assert_eq!(
            rearm_offer(PolicyId::MemoryGuard, &Shown::Loading, &[]),
            RearmOffer::Loading
        );
    }
}
