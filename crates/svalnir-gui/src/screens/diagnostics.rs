//! The Diagnostics screen: two labeled capability lists (the summary of
//! the agent from its status record, and the probes of this window), the
//! status record of the agent, a start-failure record, and the journal
//! file. The screen changes no state: a capability row with a privacy
//! cause has a button that opens the pane of System Settings for it.

use super::agent_state::span;
use super::common::{
    CardWidth, Shown, ago, body_line, bytes_text, caption, card, fact, failed_body, inset,
    problem_lines, screen, shown, skeleton_rows,
};
use crate::{
    data::{
        live::STATUS_FRESH,
        model::Measured,
        records::{
            AgentStatusRow, CapabilityLevel, CapabilityRow, DiagnosticsSnapshot, Need,
            StartFailureRow, Verdict,
        },
        store::AppModel,
    },
    platform::{SettingsPane, open_settings},
    theme::tokens::{self, Tokens, to_hsla},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        pill::{MonoTag, StatusPill, Tone},
        provenance::ProvenanceLine,
        surface::ShellHeader,
    },
};
use gpui_kit::{
    AnyElement, Context, Entity, FontWeight, IntoElement, ParentElement, Render, Role,
    SharedString, Styled, TestSupportExt as _, Window,
    component::{ActiveTheme as _, IconName, h_flex, v_flex},
    div,
    prelude::*,
};
use std::time::{Duration, SystemTime};
use svalnir_agent::client::report::{self, HostIdentity};

/// The capability summary of the agent from its status record, or the
/// reason that it is not shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentCapabilities {
    /// The status record is current and has the capability check of the
    /// start of the agent.
    Current {
        /// The verdict, as the agent wrote it: `ready`, `unverified`, or
        /// `blocked`.
        verdict: String,
        /// The required capabilities that the agent does not have.
        missing: Vec<String>,
        /// The age of the status record.
        age: Duration,
        /// The notification capability of the agent as one sentence, or
        /// `None` when the record has none.
        notifications: Option<String>,
        full_disk_access: Option<String>,
    },
    /// No current summary: one sentence with the reason.
    Unavailable(String),
}

/// The capability summary of the agent in `snapshot`. The summary is the
/// state of a running agent only when its status record is at most 90 s
/// old (three status intervals) and the agent did not record a stop.
#[must_use]
pub fn agent_capabilities(snapshot: &DiagnosticsSnapshot) -> AgentCapabilities {
    let status: &AgentStatusRow = match &snapshot.agent {
        Measured::Value(status) => status,
        Measured::Unavailable(reason) => {
            return AgentCapabilities::Unavailable(format!(
                "No agent capability summary: {}",
                super::common::clause(reason)
            ));
        }
    };
    let age: Duration = match snapshot.captured_at.duration_since(status.written_at) {
        Ok(age) => age,
        Err(ahead) if ahead.duration() <= STATUS_FRESH => Duration::ZERO,
        Err(_) => {
            return AgentCapabilities::Unavailable(
                "No agent capability summary: the status record has a time later than the clock of this window, so its age is not known.".to_owned(),
            );
        }
    };
    if age > STATUS_FRESH {
        return AgentCapabilities::Unavailable(format!(
            "No agent capability summary: the status record is {} old, so the agent does not run or does not write. The summary of that time is not the state of an agent now.",
            span(age)
        ));
    }
    if status.run_state == "stopped" {
        return AgentCapabilities::Unavailable(
            "No agent capability summary: the agent recorded that it stopped.".to_owned(),
        );
    }
    match &status.capability_verdict {
        Some(verdict) => AgentCapabilities::Current {
            verdict: verdict.clone(),
            missing: status.required_not_available.clone(),
            age,
            notifications: status.notifications.clone(),
            full_disk_access: status.full_disk_access.clone(),
        },
        None => AgentCapabilities::Unavailable(
            "No agent capability summary: the status record has no capability check of the agent."
                .to_owned(),
        ),
    }
}

/// The pill text and the tone of a verdict that the agent wrote as text.
/// A text that this build does not know is "Not known".
#[must_use]
pub fn agent_verdict_pill(verdict: &str) -> (&'static str, Tone) {
    match verdict {
        "ready" => verdict_pill(Verdict::Ready),
        "unverified" => verdict_pill(Verdict::Unverified),
        "blocked" => verdict_pill(Verdict::Blocked),
        _ => ("Not known", Tone::Warning),
    }
}

/// The pill text, the tone, and the icon of a capability state. Each state
/// has a different text, so the tone is not the only signal.
#[must_use]
pub fn level_pill(level: CapabilityLevel) -> (&'static str, Tone, IconName) {
    match level {
        CapabilityLevel::Available => ("Available", Tone::Positive, IconName::Check),
        CapabilityLevel::Denied => ("Denied", Tone::Negative, IconName::CircleX),
        CapabilityLevel::Unsupported => ("Not supported", Tone::Neutral, IconName::Minus),
        CapabilityLevel::Unknown => ("Unknown", Tone::Warning, IconName::TriangleAlert),
    }
}

/// The pill text and tone of a verdict.
#[must_use]
pub const fn verdict_pill(verdict: Verdict) -> (&'static str, Tone) {
    match verdict {
        Verdict::Ready => ("Ready", Tone::Positive),
        Verdict::Unverified => ("Not verified", Tone::Warning),
        Verdict::Blocked => ("Blocked", Tone::Negative),
    }
}

/// The sentence of a verdict.
#[must_use]
pub const fn verdict_sentence(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Ready => "Each required capability is available.",
        Verdict::Unverified => "A probe of a required capability gave no result.",
        Verdict::Blocked => "A required capability is denied or not supported.",
    }
}

/// The accessible sentence of one capability.
#[must_use]
pub fn capability_label(row: &CapabilityRow) -> String {
    let mut text: String = format!(
        "{}, {}, {}: {}",
        row.title,
        row.need.label(),
        level_pill(row.level).0,
        row.detail
    );
    if let Some(remediation) = &row.remediation {
        text = format!("{text} Fix: {remediation}");
    }
    text
}

/// The pane of System Settings that can fix `row`: a capability with a
/// privacy cause that is denied. `None` for each other row.
#[must_use]
pub fn settings_pane(row: &CapabilityRow) -> Option<SettingsPane> {
    (row.id == "privacy.full_disk_access" && row.level == CapabilityLevel::Denied)
        .then_some(SettingsPane::FullDiskAccess)
}

/// The number of capabilities that are not available, without the entries
/// that only inform.
#[must_use]
pub fn not_available_count(rows: &[CapabilityRow]) -> usize {
    rows.iter()
        .filter(|row| row.need != Need::Informational && row.level != CapabilityLevel::Available)
        .count()
}

/// The redacted problem report of `snapshot`: the versions, the capability
/// summary of this window and of the agent, and the agent state, with the
/// home directory, the account names, and the host names of `identity`
/// replaced ([`report::render`]). The window sends nothing.
#[must_use]
pub fn report_text(snapshot: &DiagnosticsSnapshot, identity: &HostIdentity) -> String {
    let mut versions: Vec<String> = vec![format!("svalnir-gui {}", snapshot.client_version)];
    let mut agent: Vec<String> = Vec::new();
    match &snapshot.agent {
        Measured::Value(row) => {
            versions.push(format!("svalnir-agent {}", row.agent_version));
            agent.push(format!("Run state: {}", row.run_state));
            agent.push(format!(
                "Policy revision: {}",
                row.revision.as_deref().unwrap_or("none (observation only)")
            ));
            if let Some(problem) = &row.policy_problem {
                agent.push(format!("Policy problem: {problem}"));
            }
            if let Some(verdict) = &row.capability_verdict {
                agent.push(format!("Capability verdict: {verdict}"));
            }
            if !row.required_not_available.is_empty() {
                agent.push(format!(
                    "Required and not available: {}",
                    row.required_not_available.join(", ")
                ));
            }
            if let Some(notifications) = &row.notifications {
                agent.push(format!("Notifications: {notifications}"));
            }
            if !row.degraded.is_empty() {
                agent.push(format!("Degraded: {}", row.degraded.join(", ")));
            }
            agent.push(format!(
                "Unclean stops: {}; restart backoff: {}",
                row.unclean_stops,
                if row.restart_backoff { "yes" } else { "no" }
            ));
        }
        Measured::Unavailable(reason) => {
            versions.push(String::from("svalnir-agent: unknown (no status record)"));
            agent.push(format!("No status record: {reason}"));
        }
    }
    if let Some(failure) = &snapshot.start_failure {
        agent.push(format!(
            "Start failure of version {}: {} ({})",
            failure.agent_version, failure.message, failure.code
        ));
    }
    let mut window: Vec<String> = vec![format!(
        "Subject: {}\nVerdict: {}",
        snapshot.subject,
        match snapshot.verdict {
            Verdict::Ready => "ready",
            Verdict::Unverified => "unverified",
            Verdict::Blocked => "blocked",
        }
    )];
    for row in &snapshot.capabilities {
        window.push(format!(
            "{}: {}. {}",
            row.id,
            level_pill(row.level).0,
            row.detail
        ));
    }
    window.push(format!(
        "Journal: {} ({})",
        snapshot
            .journal
            .path
            .as_ref()
            .map_or_else(|| "not known".to_owned(), |path| path.display().to_string()),
        if snapshot.journal.present {
            "exists"
        } else {
            "does not exist"
        }
    ));
    for problem in &snapshot.problems {
        window.push(format!("Problem: {problem}"));
    }
    report::render(
        &[
            ("Versions", versions.join("\n")),
            ("Agent status", agent.join("\n")),
            ("This window", window.join("\n")),
        ],
        identity,
    )
}

/// The Diagnostics screen entity.
#[derive(Debug)]
pub struct DiagnosticsScreen {
    model: Entity<AppModel>,
    activation: u64,
    /// The reason that the last "Open System Settings" did not open the
    /// pane. `None` after a pane opened, and before the first press.
    settings_problem: Option<String>,
    /// The line after the last press of "Copy report". `None` before the
    /// first press.
    report_line: Option<String>,
}

impl DiagnosticsScreen {
    /// Creates the screen and observes the model.
    pub fn new(model: Entity<AppModel>, cx: &mut Context<Self>) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        Self {
            model,
            activation: 1,
            settings_problem: None,
            report_line: None,
        }
    }

    /// Marks a new activation of the screen: the cards enter again.
    pub fn activate(&mut self, cx: &mut Context<Self>) {
        self.activation += 1;
        cx.notify();
    }
}

/// The button that opens the pane of System Settings of a row. The press
/// opens a fixed URL only; the probes run again when the window becomes
/// active again.
fn settings_button(
    id: &str,
    pane: SettingsPane,
    screen: &Entity<DiagnosticsScreen>,
) -> ActionButton {
    let screen: Entity<DiagnosticsScreen> = screen.clone();
    ActionButton::new(
        SharedString::from(format!("diagnostics-open-settings-{id}")),
        "Open System Settings",
    )
    .variant(ButtonVariant::Secondary)
    .on_click(move |_, _, cx| {
        let problem: Option<String> = open_settings(pane, cx).err();
        screen.update(cx, |screen, cx| {
            screen.settings_problem = problem;
            cx.notify();
        });
    })
}

/// The button that copies the redacted problem report of the latest
/// diagnostics snapshot to the pasteboard. It writes nothing else.
fn copy_report_button(screen: &Entity<DiagnosticsScreen>) -> ActionButton {
    let screen: Entity<DiagnosticsScreen> = screen.clone();
    ActionButton::new("diagnostics-copy-report", "Copy report")
        .variant(ButtonVariant::Secondary)
        .fit()
        .on_click(move |_, _, cx| {
            let snapshot: Option<std::sync::Arc<DiagnosticsSnapshot>> = screen
                .read(cx)
                .model
                .read(cx)
                .diagnostics
                .value()
                .cloned();
            let line: String = match snapshot {
                Some(snapshot) => {
                    let text: String = report_text(&snapshot, &HostIdentity::of_process());
                    let lines: usize = text.lines().count();
                    cx.write_to_clipboard(gpui_kit::ClipboardItem::new_string(text));
                    format!(
                        "Copied a report of {lines} lines. Paste it in a text editor and review it before you share it."
                    )
                }
                None => "No report was copied: the diagnostics are not read yet.".to_owned(),
            };
            screen.update(cx, |screen, cx| {
                screen.report_line = Some(line);
                cx.notify();
            });
        })
}

fn capability_row(
    row: &CapabilityRow,
    screen: &Entity<DiagnosticsScreen>,
    problem: Option<&str>,
    tokens: &Tokens,
) -> AnyElement {
    let (text, tone, icon) = level_pill(row.level);
    let id: &str = &row.id;
    let mut block = v_flex()
        .id(SharedString::from(format!("diagnostics-capability-{id}")))
        .test_support()
        .aria_label(capability_label(row))
        .gap(tokens::SPACE_1)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(tokens::TEXT_BODY)
                        .font_weight(FontWeight::MEDIUM)
                        .child(row.title.clone()),
                )
                .child(MonoTag::new(
                    SharedString::from(format!("diagnostics-id-{id}")),
                    row.id.clone(),
                ))
                .child(
                    StatusPill::new(text, tone)
                        .icon(icon)
                        .id(SharedString::from(format!("diagnostics-level-{id}"))),
                ),
        )
        .child(
            div()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(format!("{}. {}", row.need.label(), row.detail)),
        );
    if row.level != CapabilityLevel::Available {
        block = block.child(
            div()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(format!("Enables: {}", row.enables)),
        );
    }
    if let Some(remediation) = &row.remediation {
        block = block.child(caption(
            SharedString::from(format!("diagnostics-fix-{id}")),
            format!("Fix: {remediation}"),
            tokens,
        ));
    }
    if let Some(pane) = settings_pane(row) {
        // The caption wraps on its own line below the button, so a narrow
        // card does not cut it.
        block = block.child(
            v_flex()
                .gap(tokens::SPACE_1)
                .items_start()
                .child(settings_button(id, pane, screen))
                .child(caption(
                    SharedString::from(format!("diagnostics-settings-note-{id}")),
                    format!(
                        "Opens Privacy & Security > {} in System Settings. Svalnir changes no permission. The window probes again when it becomes active.",
                        pane.title()
                    ),
                    tokens,
                )),
        );
        if let Some(problem) = problem {
            block = block.child(caption(
                SharedString::from(format!("diagnostics-settings-problem-{id}")),
                format!("Problem: {problem}. Open System Settings yourself."),
                tokens,
            ));
        }
    }
    inset(block, tokens)
}

/// The label of one of the two capability lists.
fn list_title(id: &'static str, text: &'static str, tokens: &Tokens) -> AnyElement {
    div()
        .id(id)
        .role(Role::Heading)
        .test_support()
        .aria_label(text)
        .text_size(tokens::TEXT_DATA)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(to_hsla(tokens.foreground))
        .child(text)
        .into_any_element()
}

/// The list "Agent": the capability summary of the status record of the
/// agent, with its age, or the reason that it is not shown.
fn agent_list(value: &DiagnosticsSnapshot, mono: &SharedString, tokens: &Tokens) -> AnyElement {
    let mut list = v_flex()
        .gap(tokens::SPACE_1)
        .child(list_title("diagnostics-list-agent", "Agent", tokens))
        .child(caption(
            "diagnostics-agent-scope",
            "The agent reports its startup checks and the latest Full Disk Access probe.",
            tokens,
        ));
    match agent_capabilities(value) {
        AgentCapabilities::Unavailable(reason) => {
            list = list.child(body_line(
                "diagnostics-agent-summary-none",
                reason,
                true,
                tokens,
            ));
        }
        AgentCapabilities::Current {
            verdict,
            missing,
            age,
            notifications,
            full_disk_access,
        } => {
            let (text, tone) = agent_verdict_pill(&verdict);
            list = list
                .child(
                    h_flex()
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .child(StatusPill::new(text, tone).id("diagnostics-agent-verdict"))
                        .child(fact(
                            "diagnostics-agent-summary-age",
                            "Status record written",
                            format!("{} ago", span(age)),
                            mono,
                            false,
                            tokens,
                        )),
                )
                .child(body_line(
                    "diagnostics-agent-summary",
                    if missing.is_empty() {
                        "The agent has each required capability.".to_owned()
                    } else {
                        format!(
                            "The agent does not have {} required {}:",
                            missing.len(),
                            if missing.len() == 1 {
                                "capability"
                            } else {
                                "capabilities"
                            }
                        )
                    },
                    false,
                    tokens,
                ));
            for id in &missing {
                list = list.child(
                    h_flex()
                        .id(SharedString::from(format!(
                            "diagnostics-agent-missing-{id}"
                        )))
                        .test_support()
                        .aria_label(format!("{id}: not available to the agent"))
                        .gap(tokens::SPACE_2)
                        .child(MonoTag::new(
                            SharedString::from(format!("diagnostics-agent-missing-tag-{id}")),
                            id.clone(),
                        ))
                        .child(StatusPill::new("Not available", Tone::Negative)),
                );
            }
            list = list.child(body_line(
                "diagnostics-agent-notifications",
                notifications.map_or_else(
                    || "Notifications: the status record has no notification capability of the agent.".to_owned(),
                    |detail| format!("Notifications: {detail}"),
                ),
                false,
                tokens,
            ));
            list = list.child(body_line(
                "diagnostics-agent-access",
                format!(
                    "Agent Full Disk Access probe: {}. This result applies only to the tested locations. Check the installed svalnir-agent separately from the window.",
                    full_disk_access.as_deref().unwrap_or("no current result"),
                ),
                false,
                tokens,
            ));
        }
    }
    inset(list, tokens)
}

fn capabilities_card(
    diagnostics: &Shown<DiagnosticsSnapshot>,
    screen: &Entity<DiagnosticsScreen>,
    problem: Option<&str>,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let header: ShellHeader =
        ShellHeader::new(IconName::Inspector, "Capabilities").subtitle("The agent and this window");
    let body: AnyElement = match diagnostics {
        Shown::Loading => skeleton_rows(6),
        Shown::Failed(reason) => failed_body("diagnostics-value", reason, tokens),
        Shown::Data { value, .. } => {
            let (text, tone) = verdict_pill(value.verdict);
            let missing: usize = not_available_count(&value.capabilities);
            let mut window_list = v_flex()
                .gap(tokens::SPACE_2)
                .child(
                    h_flex()
                        .gap(tokens::SPACE_2)
                        .items_center()
                        .child(list_title("diagnostics-list-window", "This window", tokens))
                        .child(StatusPill::new(text, tone).id("diagnostics-verdict")),
                )
                .child(body_line(
                    "diagnostics-verdict-sentence",
                    format!(
                        "{} {missing} of {} capabilities that the product uses are not available.",
                        verdict_sentence(value.verdict),
                        value
                            .capabilities
                            .iter()
                            .filter(|row| row.need != Need::Informational)
                            .count()
                    ),
                    false,
                    tokens,
                ));
            for row in &value.capabilities {
                window_list = window_list.child(capability_row(row, screen, problem, tokens));
            }
            if value.capabilities.is_empty() {
                window_list = window_list.child(body_line(
                    "diagnostics-empty",
                    "The report has no capability.",
                    true,
                    tokens,
                ));
            }
            window_list = window_list
                .child(caption(
                    "diagnostics-scope",
                    format!(
                        "{}. The probes of this window are not the capabilities of the agent, which runs as a different process.",
                        value.subject
                    ),
                    tokens,
                ))
                .child(
                    ProvenanceLine::new("capability probes", value.captured_at, "this process")
                        .id("diagnostics-provenance"),
                );
            v_flex()
                .gap(tokens::SPACE_3)
                .child(agent_list(value, mono, tokens))
                .child(window_list)
                .into_any_element()
        }
    };
    card(header, body)
}

fn start_failure_block(
    failure: &StartFailureRow,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let when: String = failure.failed_at.map_or_else(
        || "at a time that is not known".to_owned(),
        |time| ago(time, now),
    );
    inset(
        v_flex()
            .gap(tokens::SPACE_2)
            .child(
                h_flex()
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .justify_between()
                    .child(body_line(
                        "diagnostics-start-failure",
                        format!("The agent did not start {when}: {}.", failure.message),
                        false,
                        tokens,
                    ))
                    .child(
                        StatusPill::new("Start failed", Tone::Negative)
                            .icon(IconName::CircleX)
                            .id("diagnostics-start-failure-pill"),
                    ),
            )
            .child(fact(
                "diagnostics-start-failure-code",
                "Reason",
                failure.code.clone(),
                mono,
                false,
                tokens,
            ))
            .child(fact(
                "diagnostics-start-failure-version",
                "Agent version",
                failure.agent_version.clone(),
                mono,
                false,
                tokens,
            ))
            .child(caption(
                "diagnostics-start-failure-fix",
                "Fix: correct the cause, then start the agent again. The system does not restart the agent after this failure.",
                tokens,
            )),
        tokens,
    )
}

fn agent_facts(
    status: &AgentStatusRow,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let footprint: String = format!(
        "{} of {}",
        bytes_text(&status.footprint),
        bytes_text(&Measured::Value(status.budget))
    );
    let mut rows: Vec<AnyElement> = vec![
        fact(
            "diagnostics-agent-state",
            "Run state in the record",
            status.run_state,
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-written",
            "Record written",
            ago(status.written_at, now),
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-started",
            "Agent started",
            ago(status.started_at, now),
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-pid",
            "Process ID",
            status.process_id.to_string(),
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-revision",
            "Evaluates revision",
            status
                .revision
                .clone()
                .unwrap_or_else(|| "none: the agent only observes".to_owned()),
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-footprint",
            "Footprint of budget",
            footprint,
            mono,
            false,
            tokens,
        ),
        fact(
            "diagnostics-agent-unclean",
            "Stops in sequence that were not clean",
            status.unclean_stops.to_string(),
            mono,
            false,
            tokens,
        ),
    ];
    rows.extend(agent_notes(status, tokens));
    rows
}

/// The lines below the facts of the agent: each condition that limits it.
fn agent_notes(status: &AgentStatusRow, tokens: &Tokens) -> Vec<AnyElement> {
    let mut rows: Vec<AnyElement> = Vec::new();
    if let Some(problem) = &status.policy_problem {
        rows.push(caption(
            "diagnostics-agent-policy-problem",
            format!("Problem: the agent cannot use the authority record: {problem}."),
            tokens,
        ));
    }
    if !status.degraded.is_empty() {
        rows.push(caption(
            "diagnostics-agent-degraded",
            format!("Reduced function: {}.", status.degraded.join(", ")),
            tokens,
        ));
    }
    if status.restart_backoff {
        rows.push(caption(
            "diagnostics-agent-backoff",
            "The restart backoff inhibits automatic work.",
            tokens,
        ));
    }
    rows.push(caption(
        "diagnostics-agent-note",
        "The record is evidence of an agent at the time it was written. It does not show that an agent runs now.",
        tokens,
    ));
    rows
}

fn agent_card(
    diagnostics: &Shown<DiagnosticsSnapshot>,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let header: ShellHeader =
        ShellHeader::new(IconName::Cpu, "Agent").subtitle("Status record of the journal");
    let body: AnyElement = match diagnostics {
        Shown::Loading => skeleton_rows(4),
        Shown::Failed(reason) => failed_body("diagnostics-agent-value", reason, tokens),
        Shown::Data { value, .. } => {
            let mut body = v_flex().gap(tokens::SPACE_2);
            if let Some(failure) = &value.start_failure {
                body = body.child(start_failure_block(failure, now, mono, tokens));
            }
            body = match &value.agent {
                Measured::Value(status) => body.children(agent_facts(status, now, mono, tokens)),
                Measured::Unavailable(reason) => body.child(body_line(
                    "diagnostics-agent-none",
                    reason.clone(),
                    true,
                    tokens,
                )),
            };
            body.into_any_element()
        }
    };
    card(header, body)
}

fn journal_card(
    diagnostics: &Shown<DiagnosticsSnapshot>,
    screen: &Entity<DiagnosticsScreen>,
    report_line: Option<&str>,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let header: ShellHeader =
        ShellHeader::new(IconName::HardDrive, "Journal and client").subtitle("Read-only");
    let body: AnyElement = match diagnostics {
        Shown::Loading => skeleton_rows(3),
        Shown::Failed(reason) => failed_body("diagnostics-journal-value", reason, tokens),
        Shown::Data { value, .. } => {
            let journal = &value.journal;
            let mut body = v_flex()
                .gap(tokens::SPACE_2)
                .child(fact(
                    "diagnostics-journal-path",
                    "Journal file",
                    journal
                        .path
                        .as_ref()
                        .map_or_else(|| "\u{2014}".to_owned(), |path| path.display().to_string()),
                    mono,
                    false,
                    tokens,
                ))
                .child(fact(
                    "diagnostics-journal-present",
                    "Exists",
                    if journal.present { "Yes" } else { "No" },
                    mono,
                    false,
                    tokens,
                ))
                .child(fact(
                    "diagnostics-journal-size",
                    "Size and size limit",
                    format!(
                        "{} of {}",
                        bytes_text(&journal.size),
                        bytes_text(&journal.limit)
                    ),
                    mono,
                    false,
                    tokens,
                ))
                .child(fact(
                    "diagnostics-client-version",
                    "Version of this window",
                    value.client_version,
                    mono,
                    false,
                    tokens,
                ));
            body = body.children(problem_lines("diagnostics", &value.problems, tokens));
            body = body.child(caption(
                "diagnostics-read-only-note",
                "The reads of the window open the journal for reading only and make no file. Only an action that you start on the Automation, History, or Applications screen writes to the journal, and it first reads the coordinator lock to find the agent.",
                tokens,
            ));
            body = body.child(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .items_start()
                    .child(copy_report_button(screen))
                    .child(caption(
                        "diagnostics-report-note",
                        "Copies a problem report: the versions, the capabilities, and the agent state, with the home folder as ~ and the account name and the host name replaced. Svalnir sends nothing.",
                        tokens,
                    )),
            );
            if let Some(line) = report_line {
                body = body.child(caption("diagnostics-report-line", line.to_owned(), tokens));
            }
            body.into_any_element()
        }
    };
    card(header, body)
}

impl Render for DiagnosticsScreen {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let model: &AppModel = self.model.read(cx);
        let now: SystemTime = SystemTime::now();
        let diagnostics = shown(&model.diagnostics, now, |diagnostics| {
            diagnostics.captured_at
        });
        let screen_entity: Entity<Self> = cx.entity();
        let cards: Vec<(CardWidth, AnyElement)> = vec![
            (
                CardWidth::Full,
                capabilities_card(
                    &diagnostics,
                    &screen_entity,
                    self.settings_problem.as_deref(),
                    &mono,
                    tokens,
                ),
            ),
            (
                CardWidth::Share,
                agent_card(&diagnostics, now, &mono, tokens),
            ),
            (
                CardWidth::Share,
                journal_card(
                    &diagnostics,
                    &screen_entity,
                    self.report_line.as_deref(),
                    &mono,
                    tokens,
                ),
            ),
        ];
        screen("Diagnostics", cards, self.activation, cx.reduce_motion())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(need: Need, level: CapabilityLevel, remediation: Option<&str>) -> CapabilityRow {
        CapabilityRow {
            id: "privacy.full_disk_access".to_owned(),
            title: "Full Disk Access".to_owned(),
            need,
            level,
            detail: "A protected location refused the read.".to_owned(),
            enables: "A scan.".to_owned(),
            remediation: remediation.map(str::to_owned),
        }
    }

    /// The healthy fixture with the status record `edit` makes from its
    /// record, or with no record.
    fn snapshot_with(
        edit: impl FnOnce(AgentStatusRow, SystemTime) -> Measured<AgentStatusRow>,
    ) -> DiagnosticsSnapshot {
        use crate::data::{
            DataSource as _,
            fixture::{FixtureScenario, FixtureSource},
        };
        let mut snapshot = FixtureSource::new(FixtureScenario::Healthy).diagnostics();
        let Measured::Value(status) = snapshot.agent.clone() else {
            panic!("the healthy fixture has a status record");
        };
        snapshot.agent = edit(status, snapshot.captured_at);
        snapshot
    }

    #[test]
    fn a_current_status_record_gives_the_summary_of_the_agent() {
        let snapshot = snapshot_with(|mut status, now| {
            status.capability_verdict = Some("blocked".to_owned());
            status.full_disk_access = Some("denied".to_owned());
            status.required_not_available = vec!["privacy.full_disk_access".to_owned()];
            status.written_at = now - Duration::from_secs(30);
            Measured::Value(status)
        });
        assert_eq!(
            agent_capabilities(&snapshot),
            AgentCapabilities::Current {
                verdict: "blocked".to_owned(),
                missing: vec!["privacy.full_disk_access".to_owned()],
                age: Duration::from_secs(30),
                full_disk_access: Some("denied".to_owned()),
                notifications: Some(svalnir_agent::notify::DIALOG_DETAIL.to_owned()),
            }
        );
        assert_eq!(agent_verdict_pill("blocked"), ("Blocked", Tone::Negative));
        assert_eq!(agent_verdict_pill("other"), ("Not known", Tone::Warning));
    }

    #[test]
    fn an_inconclusive_agent_probe_does_not_reuse_the_previous_access_result() {
        for latest in [Some("available"), Some("unknown"), None] {
            let snapshot = snapshot_with(|mut status, _| {
                status.full_disk_access = latest.map(str::to_owned);
                Measured::Value(status)
            });
            let AgentCapabilities::Current {
                full_disk_access, ..
            } = agent_capabilities(&snapshot)
            else {
                panic!("the agent status record must remain current");
            };
            assert_eq!(full_disk_access.as_deref(), latest);
        }
    }

    #[test]
    fn an_old_stopped_future_or_empty_record_gives_no_summary() {
        type Edit = fn(AgentStatusRow, SystemTime) -> Measured<AgentStatusRow>;
        let cases: Vec<(Edit, &str)> = vec![
            (
                |_, _| Measured::Unavailable("No journal exists.".to_owned()),
                ": no journal exists.",
            ),
            (
                |mut status, now| {
                    status.written_at = now - Duration::from_secs(91);
                    Measured::Value(status)
                },
                "1 min old",
            ),
            (
                |mut status, now| {
                    status.written_at = now;
                    status.run_state = "stopped";
                    Measured::Value(status)
                },
                "recorded that it stopped",
            ),
            (
                |mut status, now| {
                    status.written_at = now + Duration::from_secs(600);
                    Measured::Value(status)
                },
                "later than the clock",
            ),
            (
                |mut status, now| {
                    status.written_at = now;
                    status.capability_verdict = None;
                    Measured::Value(status)
                },
                "no capability check",
            ),
        ];
        for (edit, expected) in cases {
            let summary = agent_capabilities(&snapshot_with(edit));
            let AgentCapabilities::Unavailable(reason) = summary else {
                panic!("a summary: {summary:?}");
            };
            assert!(
                reason.starts_with("No agent capability summary: "),
                "{reason}"
            );
            assert!(reason.contains(expected), "{reason}");
        }
    }

    #[test]
    fn each_capability_state_has_its_own_text_and_tone() {
        let texts: Vec<(&str, Tone)> = [
            CapabilityLevel::Available,
            CapabilityLevel::Denied,
            CapabilityLevel::Unsupported,
            CapabilityLevel::Unknown,
        ]
        .into_iter()
        .map(|level| {
            let (text, tone, _) = level_pill(level);
            (text, tone)
        })
        .collect();
        assert_eq!(
            texts,
            [
                ("Available", Tone::Positive),
                ("Denied", Tone::Negative),
                ("Not supported", Tone::Neutral),
                ("Unknown", Tone::Warning),
            ]
        );
    }

    #[test]
    fn an_unknown_capability_is_not_available() {
        let rows = [
            row(Need::Required, CapabilityLevel::Unknown, None),
            row(Need::Optional, CapabilityLevel::Denied, None),
            row(Need::Optional, CapabilityLevel::Available, None),
            row(Need::Informational, CapabilityLevel::Unsupported, None),
        ];
        assert_eq!(not_available_count(&rows), 2);
    }

    #[test]
    fn the_label_has_the_state_and_the_fix() {
        assert_eq!(
            capability_label(&row(
                Need::Optional,
                CapabilityLevel::Denied,
                Some("Add the component.")
            )),
            "Full Disk Access, Optional, Denied: A protected location refused the read. Fix: Add the component."
        );
    }

    #[test]
    fn only_a_denied_privacy_capability_has_a_settings_pane() {
        assert_eq!(
            settings_pane(&row(Need::Optional, CapabilityLevel::Denied, None)),
            Some(SettingsPane::FullDiskAccess)
        );
        for level in [
            CapabilityLevel::Available,
            CapabilityLevel::Unknown,
            CapabilityLevel::Unsupported,
        ] {
            assert_eq!(settings_pane(&row(Need::Optional, level, None)), None);
        }
        let mut other = row(Need::Required, CapabilityLevel::Denied, None);
        other.id = "user.home_directory".to_owned();
        assert_eq!(settings_pane(&other), None);
    }

    #[test]
    fn a_verdict_that_is_not_verified_is_a_warning() {
        assert_eq!(verdict_pill(Verdict::Ready), ("Ready", Tone::Positive));
        assert_eq!(
            verdict_pill(Verdict::Unverified),
            ("Not verified", Tone::Warning)
        );
        assert_eq!(verdict_pill(Verdict::Blocked), ("Blocked", Tone::Negative));
    }

    #[test]
    fn the_report_has_no_home_account_or_host_name() {
        use crate::data::records::JournalRow;
        use std::path::PathBuf;

        let home: PathBuf = PathBuf::from("/Users/fixture.account");
        let snapshot = DiagnosticsSnapshot {
            captured_at: SystemTime::UNIX_EPOCH,
            subject: "window of fixture.account on Fixture-Host".to_owned(),
            verdict: Verdict::Ready,
            capabilities: vec![row(Need::Required, CapabilityLevel::Available, None)],
            agent: Measured::Unavailable(
                "No journal exists in /Users/fixture.account/Library.".to_owned(),
            ),
            start_failure: None,
            journal: JournalRow {
                path: Some(home.join("Library/Application Support/Svalnir/operations.sqlite")),
                present: false,
                size: Measured::Unavailable("absent".to_owned()),
                limit: Measured::Unavailable("absent".to_owned()),
            },
            client_version: "1.2.3",
            problems: vec!["fixture-host.local is FIXTURE.ACCOUNT".to_owned()],
        };
        let identity = HostIdentity::new(
            vec![home],
            vec!["fixture.account".to_owned()],
            vec!["Fixture-Host.local".to_owned()],
        );
        let text: String = report_text(&snapshot, &identity);
        let lower: String = text.to_lowercase();
        assert!(!lower.contains("fixture.account"), "{text}");
        assert!(!lower.contains("fixture-host"), "{text}");
        assert!(!text.contains("/Users/"), "{text}");
        assert!(
            text.contains("Journal: ~/Library/Application Support/Svalnir/operations.sqlite"),
            "{text}"
        );
        assert!(text.contains("svalnir-gui 1.2.3"), "{text}");
        assert!(text.contains("svalnir-agent: unknown"), "{text}");
    }
}
