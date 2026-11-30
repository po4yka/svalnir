//! `cli link` and `cli unlink`: the link `~/.local/bin/svalnir` to the
//! `svalnir` executable of this installation.
//!
//! The functions of [`svalnir_agent::client::link`], which the GPUI client
//! also calls, make and remove the link. A make never replaces an object at
//! the path, and a removal removes only a symbolic link to the executable.

use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_agent::client::link::{self, LINK_DIRECTORY, LinkError, MadeLink, RemovedLink};
use svalnir_core::file::LosslessPath;

use super::session;
use super::{CommandFailure, Invocation};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::text::put_line;

/// The result of `cli link` and `cli unlink`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct LinkView {
    command: &'static str,
    /// The path of the link.
    link: LosslessPath,
    /// The executable that the link names.
    target: LosslessPath,
    /// `made`, `already_linked`, `removed`, or `absent`.
    state: &'static str,
    /// Whether the executable is in an application bundle.
    in_application_bundle: bool,
    /// Whether `~/.local/bin` is an entry of `PATH`. `None` for `cli unlink`.
    directory_on_path: Option<bool>,
    note: String,
}

impl LinkView {
    fn render(&self) -> String {
        let mut out = String::new();
        put_line!(out, "svalnir {}: {}", self.command, self.state);
        put_line!(out, "  Link: {}", self.link.display_label());
        put_line!(out, "  Executable: {}", self.target.display_label());
        put_line!(out, "\n{}", self.note);
        out
    }
}

fn link_error(error: &LinkError) -> ErrorBody {
    let (family, stage): (ErrorFamily, ErrorStage) = match error {
        LinkError::Occupied(_) | LinkError::NotMadeBySvalnir(_) => {
            (ErrorFamily::Eligibility, ErrorStage::Admission)
        }
        _ => (ErrorFamily::Native, ErrorStage::Dispatch),
    };
    ErrorBody::new(error.code(), family, stage, error.to_string())
        .with_next_action(NextAction::None)
}

/// The home directory and the executable of the link.
fn inputs(environment: &Environment) -> Result<(PathBuf, PathBuf), ErrorBody> {
    let home: PathBuf = environment
        .home
        .clone()
        .filter(|home| home.is_absolute())
        .ok_or_else(|| {
            ErrorBody::new(
                "home_directory_unavailable",
                ErrorFamily::Native,
                ErrorStage::Dispatch,
                "the home directory of the user is not known, so the link has no path; nothing changed",
            )
            .with_next_action(NextAction::None)
        })?;
    let own: PathBuf = environment
        .seams
        .own_executable()
        .ok_or_else(|| link_error(&LinkError::ExecutableNotFound))?;
    let target: PathBuf = link::cli_executable(&own, session::current_uid().get())
        .map_err(|error| link_error(&error))?;
    Ok((home, target))
}

fn lossless(path: &Path) -> Result<LosslessPath, ErrorBody> {
    LosslessPath::from_path(path).map_err(|_| session::identity_error())
}

/// The sentence about the search path after a make.
fn path_note(on_path: bool) -> String {
    if on_path {
        "The shell finds `svalnir` through `~/.local/bin`, which is in `PATH`. Remove the link with `svalnir cli unlink`.".to_owned()
    } else {
        format!(
            "`~/{LINK_DIRECTORY}` is not in `PATH`, so the shell does not find the link. Add the directory to `PATH` in the configuration of your shell. Remove the link with `svalnir cli unlink`."
        )
    }
}

/// Makes the link and its view. The GUI calls the same function of the
/// agent library.
pub(crate) fn make(environment: &Environment) -> Result<LinkView, ErrorBody> {
    let (home, target) = inputs(environment)?;
    let made: MadeLink = link::make_link(&home, &target, session::current_uid().get())
        .map_err(|error| link_error(&error))?;
    let on_path: bool = link::directory_on_path(
        &home.join(LINK_DIRECTORY),
        environment.search_path.as_deref(),
    );
    Ok(LinkView {
        command: "cli link",
        link: lossless(&link::link_path(&home))?,
        target: lossless(&target)?,
        state: match made {
            MadeLink::Made => "made",
            MadeLink::AlreadyLinked => "already_linked",
        },
        in_application_bundle: link::in_application_bundle(&target),
        directory_on_path: Some(on_path),
        note: path_note(on_path),
    })
}

pub(crate) fn link(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let view: LinkView = make(invocation.environment)?;
    invocation.emit(Kind::Report, &view, LinkView::render)?;
    Ok(ExitStatus::Success)
}

/// Removes the link and gives its view.
pub(crate) fn remove(environment: &Environment) -> Result<LinkView, ErrorBody> {
    let (home, target) = inputs(environment)?;
    let removed: RemovedLink =
        link::remove_link(&home, &target).map_err(|error| link_error(&error))?;
    Ok(LinkView {
        command: "cli unlink",
        link: lossless(&link::link_path(&home))?,
        target: lossless(&target)?,
        state: match removed {
            RemovedLink::Removed => "removed",
            RemovedLink::Absent => "absent",
        },
        in_application_bundle: link::in_application_bundle(&target),
        directory_on_path: None,
        note: match removed {
            RemovedLink::Removed => {
                "The link is removed. The executable and the directory of the link stay.".to_owned()
            }
            RemovedLink::Absent => {
                "No object is at the path of the link; nothing changed.".to_owned()
            }
        },
    })
}

pub(crate) fn unlink(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let view: LinkView = remove(invocation.environment)?;
    invocation.emit(Kind::Report, &view, LinkView::render)?;
    Ok(ExitStatus::Success)
}
