//! The marker names in the environment of the launchd domain of the user.
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 11, "Coding-agent
//! sessions". `launchd` gives the variables of the environment of the
//! domain of the caller to each process that it starts. A marker name there
//! marks a process that no coding agent started, so the session attribution
//! needs the presence of each marker name in that environment.
//!
//! macOS has no public function for that environment. The supported read is
//! the documented subcommand `launchctl getenv KEY` of the root-owned
//! `/bin/launchctl`, which prints the value of one variable that `launchd`
//! would set for the processes that it starts in the domain of the caller,
//! and prints nothing for a variable that is not set. The `print` output of
//! `launchctl` also shows the environment, but its documentation says that
//! the output is not an interface, so it is not used.
//!
//! The read runs the executable only after the ownership checks of the
//! root-owned tools of the rules (`rules::git::verified`): the file and
//! each ancestor directory belong to the superuser and only the superuser
//! can write them. The process gets an empty environment, the root
//! directory as its working directory, no standard input, and a deadline.
//! It keeps at most one byte of the output, only to know whether the
//! output is empty, and returns no value.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::source::QueryFailure;
use crate::rules::git::{GitOutput, run_bounded, verified};

/// The executable of the read.
pub(super) const LAUNCHCTL: &str = "/bin/launchctl";

/// The deadline of the whole read: all the `launchctl getenv` queries of
/// one call.
const READ_DEADLINE: Duration = Duration::from_secs(2);

/// The names of `names` that the environment of the launchd domain of the
/// caller has, in the order of `names`. A variable with an empty value is
/// present: `launchctl` prints a line end for it.
///
/// # Errors
///
/// Returns [`QueryFailure::Unsupported`] when the executable fails the
/// ownership checks, and [`QueryFailure::Failed`] when a query does not
/// start, ends with a signal, or ends with a status other than 0, or when
/// the queries pass the deadline of the read. A failure is not "no name".
pub(super) fn environment_names(names: &[&'static str]) -> Result<Vec<&'static str>, QueryFailure> {
    environment_names_with(Path::new(LAUNCHCTL), names)
}

/// [`environment_names`] with the executable `executable`.
pub(super) fn environment_names_with(
    executable: &Path,
    names: &[&'static str],
) -> Result<Vec<&'static str>, QueryFailure> {
    let executable: PathBuf = verified(executable).map_err(|_| QueryFailure::Unsupported)?;
    let deadline: Instant = Instant::now() + READ_DEADLINE;
    let mut present: Vec<&'static str> = Vec::new();
    for name in names {
        let remaining: Duration = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(QueryFailure::Failed(0));
        }
        let mut command: Command = Command::new(&executable);
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .arg("getenv")
            .arg(name);
        let output: GitOutput =
            run_bounded(command, 1, remaining).map_err(|_| QueryFailure::Failed(0))?;
        if output.code != 0 {
            return Err(QueryFailure::Failed(0));
        }
        if !output.stdout.is_empty() || output.truncated {
            present.push(name);
        }
    }
    Ok(present)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_executable_that_fails_the_ownership_checks_is_not_run() {
        // A file of the test user in a temporary directory: not root-owned.
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("launchctl");
        std::fs::write(&script, "#!/bin/sh\necho value\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            environment_names_with(&script, &["CLAUDE_CODE_CHILD_SESSION"]),
            Err(QueryFailure::Unsupported)
        );
        assert_eq!(
            environment_names_with(&directory.path().join("absent"), &["GEMINI_CLI"]),
            Err(QueryFailure::Unsupported)
        );
    }

    /// Root-owned system tools in the place of `launchctl`: a status other
    /// than 0 is a failure, an output is "present", and no output is "no
    /// name".
    #[test]
    fn the_status_and_the_output_of_a_query_give_the_result() {
        assert_eq!(
            environment_names_with(Path::new("/usr/bin/false"), &["GEMINI_CLI"]),
            Err(QueryFailure::Failed(0))
        );
        // `echo getenv NAME` prints a line.
        assert_eq!(
            environment_names_with(
                Path::new("/bin/echo"),
                &["GEMINI_CLI", "CLAUDE_CODE_SESSION_ID"]
            ),
            Ok(vec!["GEMINI_CLI", "CLAUDE_CODE_SESSION_ID"])
        );
        assert_eq!(
            environment_names_with(Path::new("/usr/bin/true"), &["GEMINI_CLI"]),
            Ok(Vec::new())
        );
    }

    /// The query of the host reads only a name that no domain has, so the
    /// result does not depend on the environment of the developer.
    #[test]
    fn the_host_query_gives_no_name_for_a_variable_that_is_not_set() {
        assert_eq!(
            environment_names(&["SVALNIR_TEST_NOT_A_LAUNCHD_VARIABLE"]),
            Ok(Vec::new())
        );
    }
}
