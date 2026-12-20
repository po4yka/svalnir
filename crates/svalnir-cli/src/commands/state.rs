//! `svalnir state set-aside`: the set-aside of a state directory that this
//! build does not read.
//!
//! The command moves the state directory to a name beside it, with the
//! version and the date, and removes nothing. It refuses while the service
//! of the agent is loaded and while a process holds the coordinator lock;
//! it holds that lock itself from the check to the rename, so no agent
//! starts on the directory that moves. `docs/INTERFACES.md` section 4 owns
//! the contract; the logic is in [`svalnir_agent::client::state`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use svalnir_agent::client::state::{
    PreparedSetAside, SET_ASIDE_COMMAND, SetAside, SetAsideError, StateVersions, StoredVersion,
    VersionState, prepare_set_aside,
};
use svalnir_agent::runtime::launch_agent::LAUNCH_AGENT_LABEL;
use svalnir_core::file::LosslessPath;
use svalnir_core::time::WallTime;

use super::{CommandFailure, Invocation, session};
use crate::cli::StateSetAsideArgs;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::seams::{Confirmation, ServiceHost};
use crate::text::{escape, put_line};

/// The note of the result.
const SET_ASIDE_NOTE: &str = "Nothing was removed. The next start of the agent, or the next command that writes, makes a new state directory with no enabled guard. A rename back restores the earlier state for the build that reads it.";

/// The result of `state set-aside`.
#[derive(Debug, Serialize)]
struct SetAsideView {
    state_directory: Option<LosslessPath>,
    set_aside_to: Option<LosslessPath>,
    versions: StateVersions,
    note: &'static str,
}

impl SetAsideView {
    fn render(&self) -> String {
        let label = |path: Option<&LosslessPath>| {
            path.map_or_else(|| "(not shown)".to_owned(), LosslessPath::display_label)
        };
        let mut out = String::new();
        out.push_str("svalnir state set-aside\n");
        put_line!(
            out,
            "  Moved: {}",
            escape(&label(self.state_directory.as_ref()))
        );
        put_line!(
            out,
            "  To:    {}",
            escape(&label(self.set_aside_to.as_ref()))
        );
        render_versions(&mut out, &self.versions);
        put_line!(out, "\n{}", self.note);
        out
    }
}

fn version_text(version: &StoredVersion) -> String {
    let state: &str = match version.state {
        VersionState::Current => "current",
        VersionState::Migratable => "migrates on write",
        VersionState::Older => "earlier",
        VersionState::Newer => "later",
        VersionState::Absent => "absent",
        VersionState::NotRecognized => "not recognized",
        VersionState::NotReadable => "not readable",
    };
    match version.found {
        Some(found) => format!(
            "version {found}, {state} (this build: {})",
            version.supported
        ),
        None => format!("{state} (this build: {})", version.supported),
    }
}

/// Adds the line `State versions:`, and a line that names the set-aside
/// command when the build does not read the state directory.
pub(crate) fn render_versions(out: &mut String, versions: &StateVersions) {
    put_line!(
        out,
        "State versions: journal {}; catalog {}",
        version_text(&versions.journal),
        version_text(&versions.catalog)
    );
    if versions.set_aside {
        put_line!(
            out,
            "  This build does not read the state directory. `{SET_ASIDE_COMMAND}` moves it to a name beside it and removes nothing."
        );
    }
}

fn error(
    code: &'static str,
    family: ErrorFamily,
    stage: ErrorStage,
    message: impl Into<String>,
) -> ErrorBody {
    ErrorBody::new(code, family, stage, message)
}

/// The error of a refusal of the preparation or of the rename. Each
/// message says that the state directory stays at its path.
fn set_aside_error(failure: SetAsideError) -> ErrorBody {
    match failure {
        SetAsideError::Absent => error(
            "state_directory_absent",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            "no state directory exists, so nothing is set aside; the command made no change",
        )
        .with_next_action(NextAction::None),
        SetAsideError::NotPrivate => error(
            "state_directory_not_private",
            ErrorFamily::Native,
            ErrorStage::Storage,
            "the state directory is a symbolic link, is not a directory, has a different owner, or permits access to the group or to other users; the command made no change",
        ),
        SetAsideError::InUse => error(
            "state_in_use",
            ErrorFamily::Limits,
            ErrorStage::Admission,
            "a process holds the coordinator lock of the journal: an agent, or a command that applies a plan; stop it, then run the command again; the command made no change",
        ),
        SetAsideError::VersionUnknown(_) => error(
            "state_version_unknown",
            ErrorFamily::Recording,
            ErrorStage::Storage,
            "the journal cannot be read now or is not an operation journal, so its version is not known; the command made no change",
        ),
        SetAsideError::Current(_) => error(
            "state_version_current",
            ErrorFamily::Request,
            ErrorStage::Admission,
            "this build reads the state directory, so the command does not set it aside; the command made no change",
        )
        .with_next_action(NextAction::None),
        SetAsideError::Changed => error(
            "state_directory_changed",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            "the object at the path of the state directory changed while the command ran; the command moved nothing, or moved the object back; run the command again",
        ),
        SetAsideError::ChangedNotRestored { at } => error(
            "state_directory_changed",
            ErrorFamily::Evidence,
            ErrorStage::Storage,
            format!(
                "a different object took the path of the state directory while the command ran, and it was renamed; it could not be moved back and is at {}; move it back by hand",
                escape(&at.display().to_string())
            ),
        ),
        SetAsideError::NameUnavailable => error(
            "set_aside_failed",
            ErrorFamily::Native,
            ErrorStage::Storage,
            "each name for the set-aside directory is in use; the state directory did not move",
        ),
        SetAsideError::Open(source) => error(
            "set_aside_failed",
            ErrorFamily::Native,
            ErrorStage::Storage,
            format!(
                "the state directory or its lock file cannot be opened ({}); the state directory did not move",
                source.kind()
            ),
        ),
        SetAsideError::Rename(source) => error(
            "set_aside_failed",
            ErrorFamily::Native,
            ErrorStage::Storage,
            format!(
                "the state directory cannot be renamed ({}); it did not move",
                source.kind()
            ),
        ),
    }
}

/// Refuses while the service manager has the service of the agent of this
/// build, or when it does not answer.
fn refuse_registered_agent(host: &dyn ServiceHost) -> Result<(), ErrorBody> {
    let uid: u32 = session::current_uid().get();
    match host.is_loaded(uid, LAUNCH_AGENT_LABEL) {
        Ok(false) => Ok(()),
        Ok(true) => Err(error(
            "agent_registered",
            ErrorFamily::Native,
            ErrorStage::Admission,
            format!(
                "the service {LAUNCH_AGENT_LABEL} of the agent is loaded; run `svalnir agent uninstall`, then run the command again; the command made no change"
            ),
        )),
        Err(failure) => Err(error(
            "agent_registered",
            ErrorFamily::Native,
            ErrorStage::Admission,
            format!(
                "the service manager does not show whether the service {LAUNCH_AGENT_LABEL} is loaded ({}); the command made no change",
                failure.detail
            ),
        )),
    }
}

/// Asks for the approval of the rename while the lock is held.
fn approve(
    invocation: &mut Invocation<'_>,
    yes: bool,
    prepared: &PreparedSetAside,
) -> Result<(), ErrorBody> {
    if yes {
        return Ok(());
    }
    let question: String = format!(
        "Set aside the state directory {}?\nIt moves to {} (or a name with a number after it). Nothing is removed. The next agent start makes a new state directory with no enabled guard.",
        escape(&prepared.path().display().to_string()),
        escape(&prepared.proposed_path().display().to_string()),
    );
    match invocation
        .environment
        .seams
        .confirm(invocation.stderr, &question)
    {
        Confirmation::Approved => Ok(()),
        Confirmation::Declined => Err(error(
            "approval_declined",
            ErrorFamily::Authority,
            ErrorStage::Admission,
            "the set-aside was not approved; the command made no change",
        )
        .with_next_action(NextAction::None)),
        Confirmation::NotInteractive => Err(error(
            "approval_required",
            ErrorFamily::Authority,
            ErrorStage::Admission,
            "the command moves the state directory, and the session has no terminal for the approval question; give `--yes`; the command made no change",
        )
        .with_fields(&["yes"])),
    }
}

fn lossless(path: &Path) -> Option<LosslessPath> {
    LosslessPath::from_path(path).ok()
}

pub(crate) fn set_aside(
    arguments: &StateSetAsideArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let state_directory: PathBuf = invocation.environment.state_directory()?;
    // The order of the refusals is that of `docs/INTERFACES.md` section 4.
    match std::fs::symlink_metadata(&state_directory) {
        Err(failure) if failure.kind() == std::io::ErrorKind::NotFound => {
            return Err(set_aside_error(SetAsideError::Absent).into());
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(set_aside_error(SetAsideError::NotPrivate).into());
        }
        _ => {}
    }
    if !svalnir_agent::client::is_private_directory(&state_directory) {
        return Err(set_aside_error(SetAsideError::NotPrivate).into());
    }
    let host: Arc<dyn ServiceHost> = invocation.environment.seams.service_host();
    refuse_registered_agent(host.as_ref())?;
    let now: WallTime = session::record_time()?;
    let prepared: PreparedSetAside =
        prepare_set_aside(&state_directory, now).map_err(set_aside_error)?;
    approve(invocation, arguments.yes, &prepared)?;
    let done: SetAside = prepared.commit().map_err(set_aside_error)?;
    let view = SetAsideView {
        state_directory: lossless(&done.from),
        set_aside_to: lossless(&done.to),
        versions: done.versions,
        note: SET_ASIDE_NOTE,
    };
    invocation.emit_with_status(
        Kind::Report,
        &view,
        SetAsideView::render,
        ExitStatus::Success,
    )
}
