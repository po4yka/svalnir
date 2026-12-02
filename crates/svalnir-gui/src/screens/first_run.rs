//! The first-run view (`SETUP-02`), which replaces an empty Overview when
//! no state directory exists or no agent is installed.
//!
//! The view has the steps of `svalnir setup`: the capabilities of the
//! window with the fix of each one that is not available, the project
//! folders with a folder picker, the state of the agent, and the link of
//! the CLI. Each write goes through the port of the source, which uses the
//! functions of the CLI. The user can leave the view at each step with
//! "Show Overview"; the window then shows Overview until it closes.

use super::common::{CardWidth, body_line, caption, card, inset, screen, skeleton_rows};
use super::diagnostics::{level_pill, settings_pane};
use super::overview::OverviewScreen;
use crate::{
    actions::ActionState,
    data::{
        first_run::{FirstRunPort, FirstRunSnapshot, LinkStep, search_root_of},
        records::CapabilityRow,
        store::AppModel,
    },
    platform::open_settings,
    theme::tokens::{self, Tokens},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::action_status,
        pill::{MonoTag, StatusPill, Tone},
        surface::ShellHeader,
    },
};
use gpui_kit::{
    AnyElement, AsyncApp, Context, Entity, IntoElement, ParentElement, PathPromptOptions, Render,
    SharedString, Styled, Window,
    component::{ActiveTheme as _, IconName, checkbox::Checkbox, h_flex, v_flex},
    div,
    prelude::*,
};
use std::{path::PathBuf, sync::Arc};

/// The state of the first-run view.
#[derive(Debug)]
pub struct FirstRunGate {
    overview: Entity<OverviewScreen>,
    model: Entity<AppModel>,
    port: Arc<dyn FirstRunPort>,
    /// The latest read of the steps. `None` until the first read ends.
    snapshot: Option<FirstRunSnapshot>,
    /// A read runs.
    reading: bool,
    /// The user left the view.
    dismissed: bool,
    /// The folders that the user picked in addition to the candidates.
    picked: Vec<String>,
    /// The folders that the user left out.
    left_out: Vec<String>,
    /// A picked folder that is not a search root, with the reason.
    pick_problem: Option<String>,
    /// The state of the control of the search roots.
    roots_state: Option<ActionState>,
    /// The state of the control of the link.
    link_state: Option<ActionState>,
    /// The reason that the last "Open System Settings" did not open the
    /// pane.
    settings_problem: Option<String>,
}

impl FirstRunGate {
    /// Creates the gate in front of `overview` and reads the steps.
    pub fn new(
        overview: Entity<OverviewScreen>,
        model: Entity<AppModel>,
        port: Arc<dyn FirstRunPort>,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        let mut gate = Self {
            overview,
            model,
            port,
            snapshot: None,
            reading: false,
            dismissed: false,
            picked: Vec::new(),
            left_out: Vec::new(),
            pick_problem: None,
            roots_state: None,
            link_state: None,
            settings_problem: None,
        };
        gate.read(cx);
        gate
    }

    /// Whether the view shows in place of Overview now.
    #[must_use]
    pub fn shows_first_run(&self) -> bool {
        !self.dismissed && self.snapshot.as_ref().is_some_and(FirstRunSnapshot::needed)
    }

    /// Reads the steps on a background thread.
    pub fn read(&mut self, cx: &mut Context<Self>) {
        if self.reading {
            return;
        }
        self.reading = true;
        let port: Arc<dyn FirstRunPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let snapshot = cx.background_spawn(async move { port.read() }).await;
            if this
                .update(cx, |gate, cx| {
                    gate.reading = false;
                    gate.snapshot = Some(snapshot);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the window closed before the read finished");
            }
        })
        .detach();
    }

    /// Leaves the view: Overview shows until the window closes.
    pub fn dismiss(&mut self, cx: &mut Context<Self>) {
        self.dismissed = true;
        cx.notify();
    }

    /// The folders that the search-root control sends.
    fn selected(&self) -> Vec<String> {
        let mut folders: Vec<String> = self
            .snapshot
            .as_ref()
            .map_or_else(Vec::new, FirstRunSnapshot::proposed_folders);
        for folder in &self.picked {
            if !folders.contains(folder) {
                folders.push(folder.clone());
            }
        }
        folders.retain(|folder| !self.left_out.contains(folder));
        folders
    }

    fn toggle(&mut self, folder: &str, include: bool, cx: &mut Context<Self>) {
        self.left_out.retain(|other| other != folder);
        if !include {
            self.left_out.push(folder.to_owned());
        }
        cx.notify();
    }

    /// Sends a write on a background thread, records its state, and reads
    /// the steps again.
    fn send(
        &mut self,
        write: impl FnOnce(&dyn FirstRunPort) -> ActionState + Send + 'static,
        store: fn(&mut Self, ActionState),
        cx: &mut Context<Self>,
    ) {
        store(self, ActionState::Pending);
        let port: Arc<dyn FirstRunPort> = Arc::clone(&self.port);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let state = cx
                .background_spawn(async move { write(port.as_ref()) })
                .await;
            if this
                .update(cx, |gate, cx| {
                    store(gate, state);
                    gate.read(cx);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the window closed before the write finished");
            }
        })
        .detach();
        cx.notify();
    }

    /// Adds the selected folders as search roots.
    pub fn add_roots(&mut self, cx: &mut Context<Self>) {
        let roots: Vec<String> = self.selected();
        if roots.is_empty() || matches!(self.roots_state, Some(ActionState::Pending)) {
            return;
        }
        self.send(
            move |port| port.add_search_roots(&roots),
            |gate, state| gate.roots_state = Some(state),
            cx,
        );
    }

    /// Makes the link of the CLI.
    pub fn link(&mut self, cx: &mut Context<Self>) {
        if matches!(self.link_state, Some(ActionState::Pending)) {
            return;
        }
        self.send(
            |port| port.link_cli(),
            |gate, state| gate.link_state = Some(state),
            cx,
        );
    }

    /// Opens the folder picker and adds each folder below the home
    /// directory to the selection.
    fn pick(&mut self, cx: &mut Context<Self>) {
        let Some(home) = self.port.home() else {
            self.pick_problem = Some("The home directory is not known.".to_owned());
            cx.notify();
            return;
        };
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: true,
            prompt: Some("Add".into()),
        });
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let Ok(Ok(Some(paths))) = answer.await else {
                return;
            };
            if this
                .update(cx, |gate, cx| {
                    gate.add_picked(&paths, &home);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the window closed before the picker ended");
            }
        })
        .detach();
    }

    /// Adds the picked `paths` below `home` to the selection. A path
    /// outside the home directory is not a search root.
    pub fn add_picked(&mut self, paths: &[PathBuf], home: &std::path::Path) {
        self.pick_problem = None;
        for path in paths {
            match search_root_of(path, home) {
                Some(root) => {
                    self.left_out.retain(|other| *other != root);
                    if !self.picked.contains(&root) {
                        self.picked.push(root);
                    }
                }
                None => {
                    self.pick_problem = Some(format!(
                        "{} is not a folder below the home directory, so it cannot be a search root.",
                        path.display()
                    ));
                }
            }
        }
    }
}

fn intro_card(
    entity: &Entity<FirstRunGate>,
    snapshot: &FirstRunSnapshot,
    tokens: &Tokens,
) -> AnyElement {
    let reason: &str = match (snapshot.state_directory, snapshot.agent_installed) {
        (false, false) => "Svalnir has no state directory and no installed agent yet.",
        (false, true) => "Svalnir has no state directory yet.",
        (true, false) => {
            "No agent is installed, so nothing watches the disk or the memory while no window is open."
        }
        (true, true) => "Each step is done.",
    };
    let check = entity.clone();
    let leave = entity.clone();
    let body = v_flex()
        .gap(tokens::SPACE_2)
        .child(body_line("first-run-reason", reason, false, tokens))
        .child(caption(
            "first-run-scope",
            "Each step is optional. The view enables no guard and no rule, registers no service, and makes no grant.",
            tokens,
        ))
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .child(
                    ActionButton::new("first-run-check", "Check again")
                        .variant(ButtonVariant::Secondary)
                        .on_click(move |_, _, cx| check.update(cx, FirstRunGate::read)),
                )
                .child(
                    ActionButton::new("first-run-leave", "Show Overview")
                        .variant(ButtonVariant::Quiet)
                        .on_click(move |_, _, cx| leave.update(cx, FirstRunGate::dismiss)),
                ),
        );
    card(
        ShellHeader::new(IconName::Settings, "First run").subtitle("Optional steps"),
        body,
    )
}

fn capability_row(
    row: &CapabilityRow,
    entity: &Entity<FirstRunGate>,
    problem: Option<&str>,
    tokens: &Tokens,
) -> AnyElement {
    let (text, tone, icon) = level_pill(row.level);
    let id: &str = &row.id;
    let mut block = v_flex()
        .gap(tokens::SPACE_1)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(div().flex_1().min_w_0().child(row.title.clone()))
                .child(
                    StatusPill::new(text, tone)
                        .icon(icon)
                        .id(SharedString::from(format!("first-run-level-{id}"))),
                ),
        )
        .child(caption(
            SharedString::from(format!("first-run-detail-{id}")),
            format!("{}. {}", row.need.label(), row.detail),
            tokens,
        ));
    if let Some(remediation) = &row.remediation {
        block = block.child(caption(
            SharedString::from(format!("first-run-fix-{id}")),
            format!("Fix: {remediation}"),
            tokens,
        ));
    }
    if let Some(pane) = settings_pane(row) {
        let gate = entity.clone();
        block = block.child(
            h_flex().child(
                ActionButton::new(
                    SharedString::from(format!("first-run-open-settings-{id}")),
                    "Open System Settings",
                )
                .variant(ButtonVariant::Secondary)
                .on_click(move |_, _, cx| {
                    let problem: Option<String> = open_settings(pane, cx).err();
                    gate.update(cx, |gate, cx| {
                        gate.settings_problem = problem;
                        cx.notify();
                    });
                }),
            ),
        );
        if let Some(problem) = problem {
            block = block.child(caption(
                SharedString::from(format!("first-run-settings-problem-{id}")),
                format!("Problem: {problem}. Open System Settings yourself."),
                tokens,
            ));
        }
    }
    inset(block, tokens)
}

fn capabilities_card(
    entity: &Entity<FirstRunGate>,
    snapshot: &FirstRunSnapshot,
    problem: Option<&str>,
    tokens: &Tokens,
) -> AnyElement {
    let mut body = v_flex().gap(tokens::SPACE_2);
    if snapshot.capabilities.is_empty() {
        body = body.child(body_line(
            "first-run-capabilities-ready",
            "Each capability that this window probes is available.",
            false,
            tokens,
        ));
    }
    for row in &snapshot.capabilities {
        body = body.child(capability_row(row, entity, problem, tokens));
    }
    body = body.child(caption(
        "first-run-capabilities-scope",
        "The probes of this window. The agent runs as a different process and probes its own; Diagnostics shows both.",
        tokens,
    ));
    card(
        ShellHeader::new(IconName::Inspector, "Capabilities").subtitle("Step 1"),
        body,
    )
}

fn folders_card(gate: &FirstRunGate, entity: &Entity<FirstRunGate>, tokens: &Tokens) -> AnyElement {
    let Some(snapshot) = &gate.snapshot else {
        return skeleton_rows(3);
    };
    let mut body = v_flex().gap(tokens::SPACE_2).child(caption(
        "first-run-folders-scope",
        "A search root tells the project rule where to look for generated project directories. It permits no removal.",
        tokens,
    ));
    if !snapshot.search_roots.is_empty() {
        body = body.child(body_line(
            "first-run-roots-in-effect",
            format!("In effect: {}", snapshot.search_roots.join(", ")),
            false,
            tokens,
        ));
    }
    let mut candidates: Vec<String> = snapshot.proposed_folders();
    for folder in &gate.picked {
        if !candidates.contains(folder) {
            candidates.push(folder.clone());
        }
    }
    if candidates.is_empty() {
        body = body.child(body_line(
            "first-run-folders-none",
            "No new project folder of the usual names is in the home directory. Choose a folder to add one.",
            true,
            tokens,
        ));
    }
    for folder in &candidates {
        let included: bool = !gate.left_out.contains(folder);
        let toggle = entity.clone();
        let name: String = folder.clone();
        body = body.child(crate::ui::focus::Revealed::new(
            format!("first-run-folder-{folder}"),
            Checkbox::new(SharedString::from(format!("first-run-folder-{folder}")))
                .label(format!("~/{folder}"))
                .checked(included)
                .on_click(move |value, _, cx| {
                    let value: bool = *value;
                    toggle.update(cx, |gate, cx| gate.toggle(&name, value, cx));
                }),
        ));
    }
    if let Some(problem) = &gate.pick_problem {
        body = body.child(caption(
            "first-run-pick-problem",
            format!("Problem: {problem}"),
            tokens,
        ));
    }
    let selected: usize = gate.selected().len();
    let pick = entity.clone();
    let add = entity.clone();
    body = body.child(
        h_flex()
            .gap(tokens::SPACE_2)
            .flex_wrap()
            .child(
                ActionButton::new("first-run-pick", "Choose a folder…")
                    .variant(ButtonVariant::Secondary)
                    .icon(IconName::Folder)
                    .on_click(move |_, _, cx| pick.update(cx, FirstRunGate::pick)),
            )
            .child(
                ActionButton::new(
                    "first-run-add-roots",
                    if selected == 1 {
                        "Add 1 search root".to_owned()
                    } else {
                        format!("Add {selected} search roots")
                    },
                )
                .variant(ButtonVariant::Primary)
                .disabled(selected == 0)
                .loading(matches!(gate.roots_state, Some(ActionState::Pending)))
                .on_click(move |_, _, cx| add.update(cx, FirstRunGate::add_roots)),
            ),
    );
    body = body.child(caption(
        "first-run-roots-consequence",
        "The button activates a new configuration revision through the path of `svalnir config apply`. It enables no guard and no rule.",
        tokens,
    ));
    if let Some(state) = &gate.roots_state {
        body = body.child(action_status("first-run-roots-state", state, tokens));
    }
    card(
        ShellHeader::new(IconName::Folder, "Project folders").subtitle("Step 2"),
        body,
    )
}

fn agent_card(
    model: &AppModel,
    snapshot: &FirstRunSnapshot,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let state: String = model.agent.value().map_or_else(
        || "The state of the agent is not read yet.".to_owned(),
        |agent| format!("Agent {}.", agent.state.predicate()),
    );
    let (pill, tone): (&str, Tone) = if snapshot.agent_installed {
        ("Installed", Tone::Positive)
    } else {
        ("Not installed", Tone::Warning)
    };
    let body = v_flex()
        .gap(tokens::SPACE_2)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(StatusPill::new(pill, tone).id("first-run-agent-installed"))
                .child(body_line("first-run-agent-state", state, false, tokens)),
        )
        .child(body_line(
            "first-run-agent-command",
            "To install the agent, run this command in Terminal. The window does not register the service.",
            false,
            tokens,
        ))
        .child(
            div()
                .font_family(mono.clone())
                .child(MonoTag::new("first-run-agent-install", "svalnir agent install")),
        )
        .child(caption(
            "first-run-agent-scope",
            "The agent starts in observation mode: it measures and makes no automatic intervention until you enable a guard on Automation.",
            tokens,
        ));
    card(
        ShellHeader::new(IconName::Cpu, "Agent").subtitle("Step 3"),
        body,
    )
}

fn link_card(
    gate: &FirstRunGate,
    snapshot: &FirstRunSnapshot,
    entity: &Entity<FirstRunGate>,
    tokens: &Tokens,
) -> AnyElement {
    let path: String = snapshot.link_path.as_ref().map_or_else(
        || "~/.local/bin/svalnir".to_owned(),
        |path| path.display().to_string(),
    );
    let (pill, tone, sentence): (&str, Tone, String) = match &snapshot.link {
        LinkStep::Absent => (
            "Not linked",
            Tone::Neutral,
            format!("No link is at {path}."),
        ),
        LinkStep::Linked => (
            "Linked",
            Tone::Positive,
            format!("{path} names the `svalnir` command of this installation."),
        ),
        LinkStep::Occupied(reason) => ("Occupied", Tone::Warning, reason.clone()),
        LinkStep::Unavailable(reason) => ("Unavailable", Tone::Neutral, reason.clone()),
    };
    let link = entity.clone();
    let mut body = v_flex().gap(tokens::SPACE_2).child(
        h_flex()
            .gap(tokens::SPACE_2)
            .items_center()
            .child(StatusPill::new(pill, tone).id("first-run-link-pill"))
            .child(body_line("first-run-link-state", sentence, false, tokens)),
    );
    if snapshot.link == LinkStep::Absent {
        body = body.child(
            h_flex().child(
                ActionButton::new("first-run-link", "Link the command")
                    .variant(ButtonVariant::Secondary)
                    .loading(matches!(gate.link_state, Some(ActionState::Pending)))
                    .on_click(move |_, _, cx| link.update(cx, FirstRunGate::link)),
            ),
        );
    }
    body = body.child(caption(
        "first-run-link-scope",
        "The link is a symbolic link in ~/.local/bin to the `svalnir` executable of the application. Svalnir never replaces a file that it did not make; `svalnir cli unlink` removes the link.",
        tokens,
    ));
    if let Some(state) = &gate.link_state {
        body = body.child(action_status("first-run-link-result", state, tokens));
    }
    card(
        ShellHeader::new(IconName::FileText, "Command-line tool").subtitle("Step 4"),
        body,
    )
}

impl Render for FirstRunGate {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.shows_first_run() {
            return div().child(self.overview.clone()).into_any_element();
        }
        let Some(snapshot) = self.snapshot.clone() else {
            return div().child(self.overview.clone()).into_any_element();
        };
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let entity: Entity<Self> = cx.entity();
        let model: &AppModel = self.model.read(cx);
        let cards: Vec<(CardWidth, AnyElement)> = vec![
            (CardWidth::Full, intro_card(&entity, &snapshot, tokens)),
            (
                CardWidth::Share,
                capabilities_card(&entity, &snapshot, self.settings_problem.as_deref(), tokens),
            ),
            (CardWidth::Share, folders_card(self, &entity, tokens)),
            (
                CardWidth::Share,
                agent_card(model, &snapshot, &mono, tokens),
            ),
            (
                CardWidth::Share,
                link_card(self, &snapshot, &entity, tokens),
            ),
        ];
        div()
            .id("first-run")
            .child(screen("Set up Svalnir", cards, 1, cx.reduce_motion()))
            .into_any_element()
    }
}
