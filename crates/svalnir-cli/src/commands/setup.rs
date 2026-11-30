//! `svalnir setup`: a guided first run.
//!
//! The command shows the capability report (Full Disk Access, the
//! notifications of the agent, and the state of the agent), the candidate
//! project folders that exist in the home directory, and a proposal of
//! `[cleanup.projects].search_roots`. On a terminal it asks one question;
//! an approval activates a new configuration revision through the path of
//! `config apply` ([`super::authority::activate_proposal`]). With no
//! terminal it prints the proposal and writes nothing.
//!
//! The command enables no guard and no rule, makes no grant, and registers
//! no service: the state of the agent names the command `svalnir agent
//! install`, which the user runs.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use svalnir_agent::capability::{self, CapabilityId, CapabilityReport, WorkerRole};
use svalnir_agent::client::setup::{
    SearchRootDocument, candidate_project_folders, with_search_roots,
};
use svalnir_core::config::ValidatedConfig;
use svalnir_core::digest::ContentDigest;
use svalnir_core::id::PolicyRevisionId;

use super::agent::{self, AgentSummary};
use super::authority::{self, Activation};
use super::config::{self as config_command, Proposal, SourceView};
use super::session;
use super::{CommandFailure, Invocation};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::seams::{Confirmation, ServiceHost};
use crate::text::{escape, put_line};

/// The built-in template, the base document when no revision is in effect.
const TEMPLATE_DOCUMENT: &str = "schema_version = 1\n";

/// One line of the capability report of `setup`.
#[derive(Debug, Clone, Serialize)]
struct CapabilityLine {
    /// `privacy.full_disk_access`, `agent.notifications`, or
    /// `service.background_agent`.
    id: &'static str,
    title: &'static str,
    /// `available`, `denied`, `unsupported`, `unknown`, or for the agent
    /// `running`, `not_running`, `client_coordinator`, `unknown`.
    state: String,
    detail: String,
    /// The fix, when one exists.
    remediation: Option<String>,
}

/// The search roots of the proposal.
#[derive(Debug, Clone, Serialize)]
struct SearchRootsView {
    /// The roots of the revision in effect.
    in_effect: Vec<String>,
    /// The roots that the proposal adds.
    proposed: Vec<String>,
}

/// The result of `setup`.
#[derive(Debug, Clone, Serialize)]
struct SetupView {
    capabilities: Vec<CapabilityLine>,
    /// The folders of the fixed list of usual names that exist in the home
    /// directory.
    project_folders: Vec<String>,
    search_roots: SearchRootsView,
    /// The revision in effect before the command, or `None`.
    revision_in_effect: Option<String>,
    /// The configuration document of the proposal, or `None` when the
    /// command proposes no change.
    proposal: Option<String>,
    /// A problem that prevented a proposal.
    problem: Option<String>,
    /// `not_needed`, `not_interactive`, `declined`, `activated`, or
    /// `not_proposed`.
    outcome: &'static str,
    /// The new revision when the outcome is `activated`.
    activated_revision: Option<String>,
    /// The command that registers the agent, when no agent runs.
    agent_install_command: Option<&'static str>,
    /// The guards and the rules that this command enabled: none.
    enabled: Vec<&'static str>,
    note: &'static str,
}

const SETUP_NOTE: &str = "`svalnir setup` enables no guard and no rule, makes no grant, and registers no service. A search root only tells the project rule where to look; it permits no removal.";

impl SetupView {
    fn render_steps(&self, out: &mut String) {
        out.push_str("1. Capabilities\n");
        for line in &self.capabilities {
            put_line!(
                out,
                "  {}: {} ({})",
                line.title,
                line.state,
                escape(&line.detail)
            );
            if let Some(fix) = &line.remediation {
                put_line!(out, "    Fix: {}", escape(fix));
            }
        }
        out.push_str("2. Project folders in the home directory\n");
        if self.project_folders.is_empty() {
            out.push_str("  none of the usual names exists\n");
        }
        for folder in &self.project_folders {
            put_line!(out, "  ~/{}", escape(folder));
        }
        out.push_str("3. Search roots of [cleanup.projects]\n");
        put_line!(
            out,
            "  In effect: {}",
            list_or_none(&self.search_roots.in_effect)
        );
        put_line!(
            out,
            "  Proposed: {}",
            list_or_none(&self.search_roots.proposed)
        );
        if let Some(problem) = &self.problem {
            put_line!(out, "  Problem: {}", escape(problem));
        }
        if let Some(document) = &self.proposal {
            put_line!(
                out,
                "  The new configuration revision, which replaces {}:",
                self.revision_in_effect
                    .as_deref()
                    .map_or_else(|| "no revision".to_owned(), |id| format!("revision {id}"))
            );
            for line in document.lines() {
                put_line!(out, "    {}", escape(line));
            }
        }
        out.push_str("4. Agent\n");
        match self.agent_install_command {
            Some(command) => put_line!(
                out,
                "  No agent runs. To register it, run `{command}`; this command does not run it."
            ),
            None => out.push_str("  An agent runs.\n"),
        }
    }

    fn render(&self) -> String {
        let mut out = String::new();
        self.render_steps(&mut out);
        put_line!(
            out,
            "\nResult: {}",
            match self.outcome {
                "activated" => format!(
                    "activated revision {}",
                    self.activated_revision.as_deref().unwrap_or("")
                ),
                "not_interactive" => "no terminal for the question; nothing was written".to_owned(),
                "declined" => "not approved; nothing was written".to_owned(),
                "not_needed" => "no new search root to propose; nothing was written".to_owned(),
                _ => "no proposal; nothing was written".to_owned(),
            }
        );
        put_line!(out, "{}", self.note);
        out
    }
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items
            .iter()
            .map(|item| escape(item))
            .collect::<Vec<String>>()
            .join(", ")
    }
}

/// The capability report of the process: Full Disk Access of this process,
/// the notifications of the agent from its status record, and the state
/// of the agent.
fn capability_lines(
    report: &CapabilityReport,
    summary: &AgentSummary,
    definition_present: Option<bool>,
) -> Vec<CapabilityLine> {
    let mut lines: Vec<CapabilityLine> = Vec::new();
    if let Some(entry) = report.entry(CapabilityId::FullDiskAccess) {
        lines.push(CapabilityLine {
            id: "privacy.full_disk_access",
            title: "Full Disk Access of this command",
            state: entry.state.to_string(),
            detail: entry.detail.clone(),
            remediation: entry.remediation.clone(),
        });
    }
    let (state, detail): (String, String) = match summary.notifications() {
        Some(notifications) => (
            notifications.state.to_string(),
            notifications.detail.clone(),
        ),
        None => (
            "unknown".to_owned(),
            "no status record of the agent has the notification capability".to_owned(),
        ),
    };
    lines.push(CapabilityLine {
        id: "agent.notifications",
        title: "Notifications of the agent",
        state,
        detail,
        remediation: None,
    });
    let running: bool = summary.state() == "running";
    lines.push(CapabilityLine {
        id: "service.background_agent",
        title: "Background agent",
        state: summary.state().to_owned(),
        detail: format!(
            "{} Service definition: {}.",
            summary.statement,
            match definition_present {
                Some(true) => "present",
                Some(false) => "absent",
                None => "not known",
            }
        ),
        remediation: (!running).then(|| "Run `svalnir agent install`.".to_owned()),
    });
    lines
}

/// The base document and the revision in effect: the text of the revision
/// in effect, or the built-in template when none is in effect. The read
/// makes no state directory and no journal.
fn base_document(
    environment: &Environment,
) -> Result<(String, Option<PolicyRevisionId>), ErrorBody> {
    let Some(journal) = session::open_existing_journal(environment)? else {
        return Ok((TEMPLATE_DOCUMENT.to_owned(), None));
    };
    let stored = session::read_authority(&journal)?;
    let Some(active) = stored.state.active.as_ref() else {
        return Ok((TEMPLATE_DOCUMENT.to_owned(), None));
    };
    let id: PolicyRevisionId = active.revision.revision_id.clone();
    let text: Option<String> = journal
        .policy_revision_source(&id)
        .map_err(|error| session::journal_error(&error))?;
    match text {
        Some(text) if ContentDigest::of_bytes(text.as_bytes()) == active.revision.content => {
            Ok((text, Some(id)))
        }
        _ => Err(ErrorBody::new(
            "revision_text_unavailable",
            ErrorFamily::Recording,
            ErrorStage::Storage,
            "the journal has no usable text of the revision in effect, so `setup` cannot propose a change of it; the command made no change",
        )
        .with_next_action(NextAction::None)),
    }
}

/// The proposal of `setup`: the folders that the revision in effect does
/// not have, the new document, and its validation.
struct Plan {
    in_effect: Vec<String>,
    proposed: Vec<String>,
    document: Option<String>,
    problem: Option<String>,
}

fn plan(base: &str, folders: &[String]) -> Plan {
    let in_effect: Vec<String> = match config_command::validated(&proposal_of(base.to_owned())) {
        Ok(config) => roots_of(&config),
        Err(error) => {
            return Plan {
                in_effect: Vec::new(),
                proposed: Vec::new(),
                document: None,
                problem: Some(format!(
                    "the configuration in effect is not valid: {}",
                    error.message
                )),
            };
        }
    };
    let proposed: Vec<String> = folders
        .iter()
        .filter(|folder| !svalnir_agent::client::setup::contains_root(&in_effect, folder))
        .cloned()
        .collect();
    if proposed.is_empty() {
        return Plan {
            in_effect,
            proposed,
            document: None,
            problem: None,
        };
    }
    let document: SearchRootDocument = match with_search_roots(base, &proposed) {
        Ok(document) => document,
        Err(error) => {
            return Plan {
                in_effect,
                proposed,
                document: None,
                problem: Some(error.to_string()),
            };
        }
    };
    // The proposal goes through the validation of `config apply` before
    // it is shown.
    if let Err(error) = config_command::validated(&proposal_of(document.text.clone())) {
        return Plan {
            in_effect,
            proposed,
            document: None,
            problem: Some(format!("the proposal is not valid: {}", error.message)),
        };
    }
    Plan {
        in_effect,
        proposed: document.added,
        document: Some(document.text),
        problem: None,
    }
}

fn roots_of(config: &ValidatedConfig) -> Vec<String> {
    config.cleanup().projects.search_roots.clone()
}

fn proposal_of(text: String) -> Proposal {
    Proposal {
        source: SourceView {
            kind: "setup_proposal",
            path: None,
            selected_by: "setup",
        },
        text,
    }
}

pub(crate) fn run(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let home: PathBuf = environment
        .home
        .clone()
        .filter(|home| home.is_absolute())
        .ok_or_else(|| {
            ErrorBody::new(
                "home_directory_unavailable",
                ErrorFamily::Native,
                ErrorStage::Dispatch,
                "the home directory of the user is not known; the command made no change",
            )
            .with_next_action(NextAction::None)
        })?;
    let report: CapabilityReport = match environment.state_directory() {
        Ok(state_directory) => capability::diagnose_in(WorkerRole::Cli, &state_directory),
        Err(_) => capability::diagnose(WorkerRole::Cli),
    };
    let summary: AgentSummary = agent::summary_or_problem(environment);
    let host: Arc<dyn ServiceHost> = environment.seams.service_host();
    let definition_present: Option<bool> =
        agent::definition_path(environment).map(|path| host.definition_exists(&path));
    let folders: Vec<String> = candidate_project_folders(&home);
    let (base, revision): (String, Option<PolicyRevisionId>) = base_document(environment)?;
    let plan: Plan = plan(&base, &folders);
    let running: bool = summary.state() == "running";
    let mut view = SetupView {
        capabilities: capability_lines(&report, &summary, definition_present),
        project_folders: folders,
        search_roots: SearchRootsView {
            in_effect: plan.in_effect,
            proposed: plan.proposed,
        },
        revision_in_effect: revision.as_ref().map(ToString::to_string),
        proposal: plan.document.clone(),
        problem: plan.problem,
        outcome: "not_proposed",
        activated_revision: None,
        agent_install_command: (!running).then_some("svalnir agent install"),
        enabled: Vec::new(),
        note: SETUP_NOTE,
    };
    if let Some(document) = plan.document {
        let interactive: bool = environment.seams.interactive();
        if interactive {
            // The steps go to the terminal before the question.
            let mut steps = String::new();
            view.render_steps(&mut steps);
            invocation.stderr.write_all(steps.as_bytes())?;
        }
        let question: String = format!(
            "Activate a new configuration revision with the search roots {}? It enables no guard and no rule.",
            list_or_none(&view.search_roots.proposed)
        );
        match environment.seams.confirm(invocation.stderr, &question) {
            Confirmation::NotInteractive => view.outcome = "not_interactive",
            Confirmation::Declined => view.outcome = "declined",
            Confirmation::Approved => {
                let (acknowledged, _changed): Activation =
                    authority::activate_proposal(proposal_of(document), revision, invocation)?;
                view.outcome = "activated";
                view.activated_revision =
                    Some(acknowledged.report.report.revision.revision_id.to_string());
            }
        }
    } else if view.problem.is_none() {
        view.outcome = "not_needed";
    }
    invocation.emit(Kind::Report, &view, SetupView::render)?;
    Ok(ExitStatus::Success)
}
