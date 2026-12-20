use super::{
    ActionButton, ActionState, AnyElement, AsyncApp, ButtonVariant, Context, Entity, FirstRunPort,
    IconName, IntoElement, ParentElement, PathPromptOptions, Render, ShellHeader, StatusPill,
    Styled, Tokens, Tone, Window, action_status, body_line, caption, card, h_flex, search_root_of,
    skeleton_rows, tokens, v_flex,
};
use crate::data::first_run::monitoring::Monitoring;
use gpui_kit::{component::ActiveTheme as _, prelude::*};
use std::{sync::Arc, time::Duration};
use svalnir_agent::client::{
    AgentPresence,
    service::{DefinitionState, ProgramProblem, ServiceRun},
};
use svalnir_core::config::MonitoringSchedule;

const DAY: Duration = Duration::from_hours(24);
const WEEK: Duration = Duration::from_hours(168);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ready,
    Confirm,
    Busy,
}

#[derive(Debug, Clone, Copy)]
enum Change {
    Read,
    Start,
    Save,
}

#[derive(Debug)]
pub(crate) struct MonitoringCard {
    port: Arc<dyn FirstRunPort>,
    pub(super) snapshot: Option<Monitoring>,
    draft: MonitoringSchedule,
    folder: Option<String>,
    mode: Mode,
    feedback: Option<ActionState>,
}

impl MonitoringCard {
    pub(crate) fn new(port: Arc<dyn FirstRunPort>) -> Self {
        Self {
            port,
            snapshot: None,
            draft: MonitoringSchedule::default(),
            folder: None,
            mode: Mode::Ready,
            feedback: None,
        }
    }

    pub(super) fn accept(&mut self, snapshot: Monitoring, cx: &mut Context<Self>) {
        if self.mode == Mode::Busy {
            return;
        }
        self.mode = Mode::Ready;
        if self.snapshot.as_ref().is_none_or(|old| {
            old.schedule != snapshot.schedule || old.revision != snapshot.revision
        }) {
            self.draft.clone_from(&snapshot.schedule);
            self.folder = self.draft.scan.as_ref().map(|(root, _)| root.clone());
        }
        self.snapshot = Some(snapshot);
        cx.notify();
    }

    pub(crate) fn refresh(&mut self, cx: &mut Context<Self>) {
        self.run(Change::Read, cx);
    }

    fn run(&mut self, change: Change, cx: &mut Context<Self>) {
        if self.mode == Mode::Busy {
            return;
        }
        let expected = self.snapshot.clone();
        match change {
            Change::Start
                if self.mode != Mode::Confirm
                    || !expected.as_ref().is_some_and(Monitoring::can_start) =>
            {
                return;
            }
            Change::Save
                if self.mode != Mode::Ready
                    || expected
                        .as_ref()
                        .is_none_or(|s| s.revision.is_none() || s.schedule == self.draft) =>
            {
                return;
            }
            _ => {}
        }
        self.mode = Mode::Busy;
        self.feedback = Some(ActionState::Pending);
        let draft = self.draft.clone();
        let port = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let (result, snapshot) = cx
                .background_spawn(async move {
                    let result = match (change, expected) {
                        (Change::Start, Some(previous)) => Some(port.start(&previous)),
                        (Change::Save, Some(previous)) => previous
                            .revision
                            .map(|revision| port.set_schedule(revision, &draft)),
                        _ => None,
                    };
                    (result, port.monitoring())
                })
                .await;
            if this
                .update(cx, |card, cx| {
                    card.mode = Mode::Ready;
                    card.feedback = result;
                    card.accept(snapshot, cx);
                })
                .is_err()
            {
                tracing::debug!("Monitoring view closed");
            }
        })
        .detach();
        cx.notify();
    }

    fn pick(&mut self, cx: &mut Context<Self>) {
        if self.mode != Mode::Ready {
            return;
        }
        let Some(home) = self.port.home() else {
            self.feedback = Some(ActionState::refused("home_directory_unavailable"));
            cx.notify();
            return;
        };
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Choose scan folder".into()),
        });
        self.mode = Mode::Busy;
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let selected = answer.await;
            if this
                .update(cx, |card, cx| {
                    card.mode = Mode::Ready;
                    match selected {
                        Ok(Ok(Some(paths))) => {
                            if let Some(root) =
                                paths.first().and_then(|path| search_root_of(path, &home))
                            {
                                card.select_folder(format!("~/{root}"));
                            } else {
                                card.feedback = Some(ActionState::Refused {
                                    code: "invalid_scan_folder".into(),
                                    reason: "Choose a folder inside your home folder.".into(),
                                });
                            }
                        }
                        Ok(Ok(None)) => {}
                        _ => {
                            card.feedback = Some(ActionState::refused("folder_picker_unavailable"));
                        }
                    }
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("Monitoring view closed while choosing a folder");
            }
        })
        .detach();
        cx.notify();
    }

    fn select_folder(&mut self, root: String) {
        let interval = self
            .draft
            .scan
            .as_ref()
            .map_or(DAY, |(_, interval)| *interval);
        self.folder = Some(root.clone());
        self.draft.scan = Some((root, interval));
        self.feedback = None;
    }

    fn controls(
        &self,
        entity: &Entity<Self>,
        snapshot: &Monitoring,
        tokens: &Tokens,
    ) -> AnyElement {
        let mut body = v_flex().gap(tokens::SPACE_2);
        let Some(status) = &snapshot.service else {
            return body_line(
                "monitoring-unavailable",
                "The service location is unavailable.",
                false,
                tokens,
            );
        };
        let (label, tone) = match (status.definition, status.run) {
            (DefinitionState::Missing, Some(ServiceRun::Absent)) => {
                ("Not installed", Tone::Neutral)
            }
            (_, Some(ServiceRun::Absent)) => ("Not registered", Tone::Warning),
            (_, Some(ServiceRun::NotRunning)) => ("Registered · stopped", Tone::Warning),
            (_, Some(ServiceRun::Running)) if snapshot.healthy() => {
                ("Registered · running", Tone::Positive)
            }
            (_, Some(ServiceRun::Running)) => ("Registered · check agent", Tone::Warning),
            (_, None) => ("Registration unknown", Tone::Warning),
        };
        let check = entity.clone();
        let mut row = h_flex()
            .flex_wrap()
            .items_center()
            .gap(tokens::SPACE_2)
            .child(StatusPill::new(label, tone).id("first-run-agent-installed"))
            .child(
                ActionButton::new("monitoring-refresh", "Check status")
                    .variant(ButtonVariant::Quiet)
                    .disabled(self.mode != Mode::Ready)
                    .on_click(move |_, _, cx| check.update(cx, Self::refresh)),
            );
        if snapshot.can_start() && self.mode != Mode::Confirm {
            let ask = entity.clone();
            let name = if status.definition == DefinitionState::Missing {
                "Install agent"
            } else {
                "Repair service"
            };
            row = row.child(
                ActionButton::new("monitoring-start", name)
                    .disabled(self.mode != Mode::Ready)
                    .on_click(move |_, _, cx| {
                        ask.update(cx, |card, cx| {
                            if card.mode == Mode::Ready {
                                card.mode = Mode::Confirm;
                                card.feedback = None;
                                cx.notify();
                            }
                        });
                    }),
            );
        }
        body = body
            .child(row)
            .child(caption("monitoring-status", diagnosis(snapshot), tokens));
        if self.mode == Mode::Confirm {
            let approve = entity.clone();
            let cancel = entity.clone();
            let policy = if snapshot.guards.is_empty() {
                "No guard is enabled.".into()
            } else {
                format!(
                    "The agent can resume these existing guards and perform their actions: {}.",
                    snapshot.guards.join(", ")
                )
            };
            let message = format!(
                "Start the agent now and at login for this account? {policy} This grants no new permissions."
            );
            let buttons = h_flex()
                .flex_wrap()
                .gap(tokens::SPACE_2)
                .child(
                    ActionButton::new("monitoring-cancel", "Cancel")
                        .variant(ButtonVariant::Secondary)
                        .on_click(move |_, _, cx| {
                            cancel.update(cx, |card, cx| {
                                card.mode = Mode::Ready;
                                cx.notify();
                            });
                        }),
                )
                .child(
                    ActionButton::new("monitoring-confirm", "Confirm and start").on_click(
                        move |_, _, cx| approve.update(cx, |card, cx| card.run(Change::Start, cx)),
                    ),
                );
            body = body
                .child(body_line("monitoring-confirmation", message, false, tokens))
                .child(buttons);
        }
        body.into_any_element()
    }

    fn scheduling(
        &self,
        entity: &Entity<Self>,
        snapshot: &Monitoring,
        tokens: &Tokens,
    ) -> AnyElement {
        let mut body = v_flex().gap(tokens::SPACE_2);
        if snapshot.revision.is_none() {
            return body_line(
                "monitoring-revision-error",
                "The active configuration could not be verified. Check Diagnostics before making changes.",
                false,
                tokens,
            );
        }
        let busy = self.mode != Mode::Ready;
        let choose = entity.clone();
        let save = entity.clone();
        let root = self.folder.as_deref().unwrap_or("No folder selected");
        body = body.child(body_line(
            "monitoring-folder",
            format!(
                "Folder scan · {} · {root}",
                interval_text(self.draft.scan.as_ref().map(|(_, duration)| *duration))
            ),
            false,
            tokens,
        ));
        let mut scans = h_flex().flex_wrap().gap(tokens::SPACE_2).child(
            ActionButton::new("monitoring-pick", "Choose folder…")
                .variant(ButtonVariant::Secondary)
                .disabled(busy)
                .on_click(move |_, _, cx| choose.update(cx, Self::pick)),
        );
        for (name, interval) in [("Off", None), ("Daily", Some(DAY)), ("Weekly", Some(WEEK))] {
            let edit = entity.clone();
            let selected = self.draft.scan.as_ref().map(|(_, d)| *d) == interval;
            scans = scans.child(
                ActionButton::new(format!("monitoring-scan-{name}"), name)
                    .accessible_label(format!("Folder scan {name}"))
                    .variant(variant(selected))
                    .disabled(busy || (interval.is_some() && self.folder.is_none()))
                    .on_click(move |_, _, cx| {
                        edit.update(cx, |card, cx| {
                            card.draft.scan = card.folder.clone().zip(interval);
                            card.feedback = None;
                            cx.notify();
                        });
                    }),
            );
        }
        let mut inspections = h_flex().flex_wrap().gap(tokens::SPACE_2);
        for (name, interval) in [
            ("Off", None),
            ("Hourly", Some(Duration::from_hours(1))),
            ("Daily", Some(DAY)),
            ("Weekly", Some(WEEK)),
        ] {
            let edit = entity.clone();
            inspections = inspections.child(
                ActionButton::new(format!("monitoring-inspect-{name}"), name)
                    .accessible_label(format!("Cleanup inspections {name}"))
                    .variant(variant(self.draft.inspection == interval))
                    .disabled(busy)
                    .on_click(move |_, _, cx| {
                        edit.update(cx, |card, cx| {
                            card.draft.inspection = interval;
                            card.feedback = None;
                            cx.notify();
                        });
                    }),
            );
        }
        let inspections_label = format!(
            "Cleanup inspections · {}",
            interval_text(self.draft.inspection)
        );
        let explanation = "Scans and inspections need a running agent. They do not delete files. Saving a new revision invalidates unused plans and grants no new permissions.";
        body.child(scans)
            .child(body_line(
                "monitoring-inspections",
                inspections_label,
                false,
                tokens,
            ))
            .child(inspections)
            .child(caption("monitoring-scope", explanation, tokens))
            .child(
                ActionButton::new("monitoring-save", "Save schedule")
                    .disabled(busy || snapshot.schedule == self.draft)
                    .on_click(move |_, _, cx| {
                        save.update(cx, |card, cx| card.run(Change::Save, cx));
                    }),
            )
            .into_any_element()
    }
}

const fn variant(selected: bool) -> ButtonVariant {
    if selected {
        ButtonVariant::Primary
    } else {
        ButtonVariant::Secondary
    }
}

fn interval_text(interval: Option<Duration>) -> String {
    match interval {
        None => "Off".into(),
        Some(d) if d == DAY => "Daily".into(),
        Some(d) if d == WEEK => "Weekly".into(),
        Some(d) if d == Duration::from_hours(1) => "Hourly".into(),
        Some(d) if d.as_millis().is_multiple_of(60_000) => {
            format!("Every {} min", d.as_secs() / 60)
        }
        Some(d) => format!("Every {} ms", d.as_millis()),
    }
}

fn diagnosis(snapshot: &Monitoring) -> String {
    let Some(status) = &snapshot.service else {
        return "Service unavailable.".into();
    };
    let definition = match status.definition {
        DefinitionState::Managed => "Definition verified.",
        DefinitionState::Missing => "No service definition.",
        DefinitionState::Unverified => {
            "Service definition unverified. Svalnir will not replace it."
        }
    };
    let coordinator = match status.coordinator {
        AgentPresence::Agent => "The agent holds the coordinator lock.",
        AgentPresence::OtherCoordinator => "A client is busy. Wait for it to finish.",
        AgentPresence::Absent => "No agent holds the coordinator lock.",
        AgentPresence::Unknown => "Coordinator status unknown.",
    };
    let problem = match (&status.program, status.disabled) {
        (_, Some(true)) => {
            "Enable Svalnir in System Settings → General → Login Items & Extensions."
        }
        (_, None) => "Login item status unknown.",
        (Err(ProgramProblem::Translocated), _) => "Move Svalnir to Applications with Finder.",
        (Err(ProgramProblem::Quarantined), _) => {
            "Check approval in System Settings → Privacy & Security."
        }
        (Err(ProgramProblem::NotTrusted), _) => {
            "The agent executable or its folder is not trusted."
        }
        (Err(ProgramProblem::NotFound), _) => {
            "The agent executable is missing. Check the application installation."
        }
        _ if status.run == Some(ServiceRun::Absent) => "",
        _ => "Login item enabled.",
    };
    format!("{definition} {coordinator} {problem}")
}

impl Render for MonitoringCard {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = Tokens::for_dark(cx.theme().is_dark());
        let entity = cx.entity();
        let Some(snapshot) = &self.snapshot else {
            return skeleton_rows(3);
        };
        let mut body = v_flex()
            .gap(tokens::SPACE_3)
            .child(self.controls(&entity, snapshot, tokens));
        if let Some(feedback) = &self.feedback {
            body = body.child(action_status("monitoring-result", feedback, tokens));
        }
        body = body.child(self.scheduling(&entity, snapshot, tokens));
        card(
            ShellHeader::new(IconName::Cpu, "Background monitoring"),
            body,
        )
    }
}
