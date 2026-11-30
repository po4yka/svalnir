//! `svalnir uninstall`: the removal of each registered part of Svalnir.
//!
//! The command reads each part (the `LaunchAgent` definition and its
//! service, the processes of the GPUI client with the menu bar item, and
//! the link of the CLI), removes the parts that it can remove, and reads
//! each part again to confirm. Each change of a registered service and each
//! directory removal goes through [`ServiceHost`]. The command signals no
//! process: a running GPUI client is a part that stays, with its fix.
//!
//! The state directory and the log directory stay unless the user gives
//! `--remove-state` and approves a second question on a terminal that says
//! that the operation journal is lost. `--yes` does not answer it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use svalnir_agent::client::link::{self, LinkState};
use svalnir_agent::client::{AgentPresence, agent_presence};
use svalnir_agent::runtime::launch_agent::LAUNCH_AGENT_LABEL;
use svalnir_core::file::LosslessPath;

use super::agent::{self, approve, refuse_superuser, service_error};
use super::session;
use super::{CommandFailure, Invocation};
use crate::cli::UninstallArgs;
use crate::environment::Environment;
use crate::output::{ExitStatus, Kind};
use crate::seams::{Confirmation, ServiceHost};
use crate::text::{escape, put_line};

/// The time between two queries of the service manager after an unload.
const UNLOAD_QUERY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// The largest number of queries after an unload (about 5 s).
const UNLOAD_QUERY_LIMIT: u32 = 50;

/// One part of Svalnir on the host.
#[derive(Debug, Clone, Serialize)]
struct PartView {
    /// `launch_agent`, `status_item`, `cli_link`, `privileged_helper`,
    /// `login_item`, `state_directory`, or `log_directory`.
    part: &'static str,
    /// `present`, `absent`, `unknown`, or `not_in_this_build` before the
    /// command.
    before: &'static str,
    /// `removed`, `kept`, `stays`, `failed`, or `none`.
    action: &'static str,
    /// The state of the second read: `present`, `absent`, `unknown`, or
    /// `not_in_this_build`.
    after: &'static str,
    /// The path of the part, when it has one.
    path: Option<LosslessPath>,
    /// One sentence: why the part stays, or what was done.
    detail: String,
}

impl PartView {
    fn stays(&self) -> bool {
        self.after == "present" || self.after == "unknown"
    }
}

/// The result of `uninstall`.
#[derive(Debug, Clone, Serialize)]
struct UninstallView {
    parts: Vec<PartView>,
    /// The parts that are on the host after the command.
    remaining: Vec<&'static str>,
    note: &'static str,
}

const UNINSTALL_NOTE: &str = "The command removed only the parts that it lists as removed. It signaled no process. Remove the application bundle yourself after the command.";

impl UninstallView {
    fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("svalnir uninstall\n");
        for part in &self.parts {
            put_line!(
                out,
                "  {}: {} -> {} ({}){}",
                part.part,
                part.before,
                part.after,
                part.action,
                part.path
                    .as_ref()
                    .map_or_else(String::new, |path| format!(" {}", path.display_label()))
            );
            put_line!(out, "    {}", escape(&part.detail));
        }
        if self.remaining.is_empty() {
            out.push_str("No part of Svalnir remains on the host.\n");
        } else {
            put_line!(out, "Parts that remain: {}", self.remaining.join(", "));
        }
        put_line!(out, "\n{}", self.note);
        out
    }
}

fn presence(present: bool) -> &'static str {
    if present { "present" } else { "absent" }
}

fn lossless(path: &Path) -> Option<LosslessPath> {
    LosslessPath::from_path(path).ok()
}

/// What the command reads of each part.
#[derive(Debug, Clone)]
struct Reading {
    /// The definition file exists.
    definition: bool,
    /// The service manager has the service. `None` when the query failed.
    loaded: Option<bool>,
    /// The processes of the GPUI client. `None` when the query failed.
    clients: Option<Vec<u32>>,
    /// The state of the path of the link. `None` when it is not known.
    link: Option<LinkState>,
    state_directory: bool,
    log_directory: bool,
}

/// The inputs of the command that do not change.
struct Paths {
    uid: u32,
    home: PathBuf,
    definition: PathBuf,
    link: PathBuf,
    /// The executable that the link of `cli link` names, when known.
    link_target: Option<PathBuf>,
    state_directory: PathBuf,
    log_directory: Option<PathBuf>,
}

fn read(host: &dyn ServiceHost, paths: &Paths) -> Reading {
    Reading {
        definition: host.definition_exists(&paths.definition),
        loaded: host.is_loaded(paths.uid, LAUNCH_AGENT_LABEL).ok(),
        clients: host.client_processes(paths.uid).ok(),
        link: paths.link_target.as_ref().map_or_else(
            || {
                // With no known executable, only the absence is known.
                (paths.link.symlink_metadata().is_err()).then_some(LinkState::Absent)
            },
            |target| link::link_state(&paths.link, target).ok(),
        ),
        state_directory: paths.state_directory.symlink_metadata().is_ok(),
        log_directory: paths
            .log_directory
            .as_ref()
            .is_some_and(|path| path.symlink_metadata().is_ok()),
    }
}

impl Reading {
    fn service_present(&self) -> Option<bool> {
        match self.loaded {
            Some(loaded) => Some(loaded || self.definition),
            None if self.definition => Some(true),
            None => None,
        }
    }

    fn service_state(&self) -> &'static str {
        self.service_present().map_or("unknown", presence)
    }

    fn client_state(&self) -> &'static str {
        self.clients
            .as_ref()
            .map_or("unknown", |clients| presence(!clients.is_empty()))
    }

    fn link_state(&self) -> &'static str {
        match &self.link {
            Some(LinkState::Absent) => "absent",
            Some(LinkState::Linked | LinkState::Occupied(_)) => "present",
            None => "unknown",
        }
    }

    /// Whether the link of `cli link` is at its path.
    fn link_is_ours(&self) -> bool {
        self.link == Some(LinkState::Linked)
    }

    /// Whether the command has a part that it can remove now.
    fn has_removable_part(&self, remove_state: bool) -> bool {
        self.service_present() != Some(false)
            || self.link_is_ours()
            || (remove_state && (self.state_directory || self.log_directory))
    }
}

/// Waits until the service manager no longer has the service. The wait
/// has a bound. Returns whether the service is absent.
fn wait_until_unloaded(host: &dyn ServiceHost, uid: u32) -> bool {
    for query in 0..UNLOAD_QUERY_LIMIT {
        if query > 0 {
            host.pause(UNLOAD_QUERY_INTERVAL);
        }
        match host.is_loaded(uid, LAUNCH_AGENT_LABEL) {
            Ok(false) => return true,
            Ok(true) => {}
            Err(_) => return false,
        }
    }
    false
}

/// The result of the removal of the state and the log.
struct StateRemoval {
    action: &'static str,
    detail: String,
}

fn kept(detail: &str) -> StateRemoval {
    StateRemoval {
        action: "kept",
        detail: detail.to_owned(),
    }
}

/// Why the state directory must stay now, or `None` when no process holds
/// the coordinator lock of its journal.
fn lock_refusal(state_directory: &Path) -> Option<&'static str> {
    let journal: PathBuf = svalnir_agent::runtime::journal_path(state_directory);
    if !journal.exists() {
        return None;
    }
    match agent_presence(&journal) {
        AgentPresence::Absent => None,
        AgentPresence::Agent | AgentPresence::OtherCoordinator => Some(
            "a process holds the coordinator lock of the journal, so the state directory and the log stay",
        ),
        AgentPresence::Unknown => Some(
            "the coordinator lock of the journal cannot be read, so the state directory and the log stay",
        ),
    }
}

/// Why the state directory and the log must stay before the question, or
/// `None`.
fn state_refusal(paths: &Paths, service_absent: bool, before: &Reading) -> Option<&'static str> {
    if !service_absent {
        return Some(
            "the service of the agent is possibly loaded, so the state directory and the log stay; run the command again",
        );
    }
    // A running client can make the state directory again at its next
    // write, so the command removes nothing while one runs.
    if before
        .clients
        .as_ref()
        .is_none_or(|clients| !clients.is_empty())
    {
        return Some(
            "a GPUI client possibly runs and can write the state directory again, so the state directory and the log stay; quit it, then run the command again",
        );
    }
    // Only a private directory of this user is a state directory that the
    // command removes, so a wrong `SVALNIR_STATE_DIR` removes nothing.
    if paths.state_directory.symlink_metadata().is_ok()
        && !svalnir_agent::client::is_private_directory(&paths.state_directory)
    {
        return Some(
            "the state directory is not a private directory of this user (mode 0700), so it and the log stay",
        );
    }
    lock_refusal(&paths.state_directory)
}

/// Removes the state directory and the log directory after the second
/// question. The question states that the journal is lost; only an answer
/// on a terminal approves it. The coordinator lock is read again after the
/// answer, because a client can start an operation while the question
/// waits.
fn remove_state(
    invocation: &mut Invocation<'_>,
    host: &dyn ServiceHost,
    paths: &Paths,
    refusal: Option<&'static str>,
) -> StateRemoval {
    if let Some(reason) = refusal {
        return kept(reason);
    }
    let question: String = format!(
        "Remove the state directory {} and the log directory {}?\nThe operation journal is lost: the history of each operation, the authority record with each enabled guard and grant, the saved scans, and the plans. This cannot be undone.",
        paths.state_directory.display(),
        paths.log_directory.as_ref().map_or_else(
            || "(not known)".to_owned(),
            |path| path.display().to_string()
        )
    );
    match invocation
        .environment
        .seams
        .confirm(invocation.stderr, &question)
    {
        Confirmation::NotInteractive => kept(
            "the removal of the state directory needs an answer on a terminal, and the session has none; `--yes` does not answer it",
        ),
        Confirmation::Declined => kept("the removal of the state directory was not approved"),
        Confirmation::Approved => {
            if let Some(reason) = lock_refusal(&paths.state_directory) {
                return kept(reason);
            }
            let mut problems: Vec<String> = Vec::new();
            if let Err(failure) = host.remove_directory(&paths.state_directory) {
                problems.push(format!("state directory: {}", failure.detail));
            }
            if let Some(log) = &paths.log_directory
                && let Err(failure) = host.remove_directory(log)
            {
                problems.push(format!("log directory: {}", failure.detail));
            }
            if problems.is_empty() {
                StateRemoval {
                    action: "removed",
                    detail: "removed after the approval; the journal is lost".to_owned(),
                }
            } else {
                StateRemoval {
                    action: "failed",
                    detail: problems.join("; "),
                }
            }
        }
    }
}

/// What the command did to each part: the part, the action, and the
/// detail.
type Actions = Vec<(&'static str, &'static str, String)>;

/// Removes the service and the link, and the state after its question.
fn remove_parts(
    arguments: &UninstallArgs,
    invocation: &mut Invocation<'_>,
    host: &dyn ServiceHost,
    paths: &Paths,
    before: &Reading,
) -> (Actions, Option<StateRemoval>) {
    let mut actions: Actions = Vec::new();
    // The service: unload, then remove the definition, as `agent
    // uninstall` does. The service manager removes the service some time
    // after the unload returns, so the command waits for it before it
    // reads the parts again.
    let mut service_absent: bool = before.service_present() == Some(false);
    if !service_absent {
        let result = host
            .unload(paths.uid, LAUNCH_AGENT_LABEL)
            .and_then(|()| host.remove_definition(&paths.definition));
        actions.push(match result {
            Ok(()) => {
                service_absent = wait_until_unloaded(host, paths.uid);
                (
                    "launch_agent",
                    "removed",
                    "unloaded, and the definition removed".to_owned(),
                )
            }
            Err(failure) => (
                "launch_agent",
                "failed",
                format!("{} ({})", failure.detail, failure.step),
            ),
        });
    }
    if before.link_is_ours()
        && let Some(target) = &paths.link_target
    {
        actions.push(match link::remove_link(&paths.home, target) {
            Ok(_) => (
                "cli_link",
                "removed",
                "the link of `svalnir cli link` was removed".to_owned(),
            ),
            Err(error) => ("cli_link", "failed", error.to_string()),
        });
    }
    let state_removal: Option<StateRemoval> =
        (arguments.remove_state && (before.state_directory || before.log_directory)).then(|| {
            let refusal = state_refusal(paths, service_absent, before);
            remove_state(invocation, host, paths, refusal)
        });
    (actions, state_removal)
}

/// The view of each part from the two readings.
fn part_views(
    paths: &Paths,
    before: &Reading,
    after: &Reading,
    actions: &Actions,
    state_removal: Option<&StateRemoval>,
) -> Vec<PartView> {
    let action_of = |part: &'static str| {
        actions
            .iter()
            .find(|(name, _, _)| *name == part)
            .map(|(_, action, detail)| (*action, detail.clone()))
    };
    let mut parts: Vec<PartView> = Vec::new();
    let (action, detail) = action_of("launch_agent")
        .unwrap_or_else(|| ("none", "no service of the agent is registered".to_owned()));
    parts.push(PartView {
        part: "launch_agent",
        before: before.service_state(),
        action,
        after: after.service_state(),
        path: lossless(&paths.definition),
        detail,
    });
    parts.push(PartView {
        part: "status_item",
        before: before.client_state(),
        action: if after.client_state() == "absent" { "none" } else { "stays" },
        after: after.client_state(),
        path: None,
        detail: match &after.clients {
            Some(clients) if !clients.is_empty() => format!(
                "the GPUI client with the menu bar item runs (process {}); the command signals no process: choose Quit Svalnir in the menu of the item",
                clients
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<String>>()
                    .join(", ")
            ),
            Some(_) => "no GPUI client runs".to_owned(),
            None => "the process table cannot be read, so it is not known whether the GPUI client runs".to_owned(),
        },
    });
    let (action, detail) = action_of("cli_link").unwrap_or_else(|| match &before.link {
        Some(LinkState::Absent) => ("none", "no object is at the path of the link".to_owned()),
        Some(LinkState::Occupied(occupant)) => (
            "stays",
            format!("the path has {occupant}, which `svalnir cli link` did not make; it stays"),
        ),
        Some(LinkState::Linked) | None => (
            "stays",
            "the executable of this installation is not known, so the link is not compared; it stays".to_owned(),
        ),
    });
    parts.push(PartView {
        part: "cli_link",
        before: before.link_state(),
        action,
        after: after.link_state(),
        path: lossless(&paths.link),
        detail,
    });
    for part in ["privileged_helper", "login_item"] {
        parts.push(PartView {
            part,
            before: "not_in_this_build",
            action: "none",
            after: "not_in_this_build",
            path: None,
            detail: "this build installs no such part".to_owned(),
        });
    }
    let kept_detail = || {
        "it stays by default; `--remove-state` and a second approval on a terminal remove it, and the journal is then lost".to_owned()
    };
    let state = |present: bool, absent_detail: &str| -> (&'static str, String) {
        match state_removal {
            Some(removal) => (removal.action, removal.detail.clone()),
            None if present => ("kept", kept_detail()),
            None => ("none", absent_detail.to_owned()),
        }
    };
    let (state_action, state_detail) = state(before.state_directory, "no state directory exists");
    parts.push(PartView {
        part: "state_directory",
        before: presence(before.state_directory),
        action: state_action,
        after: presence(after.state_directory),
        path: lossless(&paths.state_directory),
        detail: state_detail,
    });
    let (log_action, log_detail) = state(before.log_directory, "no log directory exists");
    parts.push(PartView {
        part: "log_directory",
        before: presence(before.log_directory),
        action: log_action,
        after: presence(after.log_directory),
        path: paths.log_directory.as_deref().and_then(lossless),
        detail: log_detail,
    });
    parts
}

pub(crate) fn run(
    arguments: &UninstallArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    refuse_superuser()?;
    let environment: &Environment = invocation.environment;
    let host: Arc<dyn ServiceHost> = environment.seams.service_host();
    let home: PathBuf = environment
        .home
        .clone()
        .filter(|home| home.is_absolute())
        .ok_or_else(|| {
            service_error(
                "home_directory_unavailable",
                "the home directory of the user is not known, so the parts of Svalnir have no path; the command made no change",
            )
        })?;
    let uid: u32 = session::current_uid().get();
    let paths = Paths {
        uid,
        definition: agent::definition_path(environment).ok_or_else(|| {
            service_error(
                "home_directory_unavailable",
                "the home directory of the user is not known; the command made no change",
            )
        })?,
        link: link::link_path(&home),
        link_target: environment
            .seams
            .own_executable()
            .and_then(|own| link::cli_executable(&own, uid).ok()),
        state_directory: environment.state_directory()?,
        log_directory: environment
            .agent_log_path()
            .and_then(|log| log.parent().map(Path::to_path_buf)),
        home,
    };
    let before: Reading = read(host.as_ref(), &paths);
    let (actions, state_removal) = if before.has_removable_part(arguments.remove_state) {
        approve(
            invocation,
            arguments.yes,
            &format!(
                "Remove the parts of Svalnir from this host?\nThe service {LAUNCH_AGENT_LABEL} is unloaded and its definition removed, and the link {} is removed when it is the link of `svalnir cli link`. The state directory and the log stay unless you give `--remove-state` and approve a second question.",
                paths.link.display()
            ),
        )?;
        remove_parts(arguments, invocation, host.as_ref(), &paths, &before)
    } else {
        (Vec::new(), None)
    };
    let after: Reading = read(host.as_ref(), &paths);
    let parts: Vec<PartView> =
        part_views(&paths, &before, &after, &actions, state_removal.as_ref());

    let remaining: Vec<&'static str> = parts
        .iter()
        .filter(|part| part.stays())
        .map(|part| part.part)
        .collect();
    // A removal that the command attempted and the second read does not
    // confirm makes the result partial.
    let failed: bool = parts
        .iter()
        .any(|part| part.action == "failed" || (part.action == "removed" && part.stays()));
    let view = UninstallView {
        parts,
        remaining,
        note: UNINSTALL_NOTE,
    };
    invocation.emit_with_status(
        Kind::Report,
        &view,
        UninstallView::render,
        if failed {
            ExitStatus::Partial
        } else {
            ExitStatus::Success
        },
    )
}
