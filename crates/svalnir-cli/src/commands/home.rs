//! The `HOME` check of the commands that change state.
//!
//! A command that changes state uses the home directory for the default
//! state directory, the home protections, and the Trash. Before it changes
//! anything, it compares `HOME` with the home directory of the account
//! record of the effective user, with the check of `svalnir-agent`, and
//! refuses a difference (`docs/INTERFACES.md` section 4). A read-only
//! command has no check.

use svalnir_agent::platform::account::{AccountSource, HomeError, verify_home};

use crate::cli::{AgentCommand, CleanCommand, Command, OperationsCommand, PolicyCommand};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, NextAction};

/// Whether `command` changes state. `scan` writes a scan record to the
/// rebuildable catalog store only, and is a read-only command.
///
/// The match names each command and has no wildcard, so that a new
/// command does not compile before it has a classification.
fn changes_state(command: &Command) -> bool {
    use crate::cli::{
        ConfigCommand, ExclusionsCommand, MemoryCommand, ProcessesCommand, SwapCommand,
    };
    match command {
        Command::Clean { command } => match command {
            CleanCommand::Plan { .. } | CleanCommand::Apply { .. } => true,
            CleanCommand::Show { .. }
            | CleanCommand::Inspect { .. }
            | CleanCommand::Explain { .. } => false,
        },
        Command::Processes { command } => match command {
            ProcessesCommand::Stop { .. } => true,
            ProcessesCommand::Top { .. }
            | ProcessesCommand::Show { .. }
            | ProcessesCommand::Sessions { .. } => false,
        },
        Command::Operations { command } => match command {
            OperationsCommand::Cancel { .. } | OperationsCommand::Acknowledge { .. } => true,
            OperationsCommand::Show { .. } | OperationsCommand::Wait { .. } => false,
        },
        Command::Config { command } => match command {
            ConfigCommand::Apply { .. } => true,
            ConfigCommand::Exclusions { command } => !matches!(command, ExclusionsCommand::List(_)),
            ConfigCommand::Validate { .. } | ConfigCommand::Show { .. } => false,
        },
        Command::Policy { command } => match command {
            PolicyCommand::Enable { .. }
            | PolicyCommand::Disable { .. }
            | PolicyCommand::Rearm { .. } => true,
            PolicyCommand::List
            | PolicyCommand::Show { .. }
            | PolicyCommand::Rules
            | PolicyCommand::Simulate { .. } => false,
        },
        Command::Agent { command } => match command {
            AgentCommand::Pause { .. }
            | AgentCommand::Resume
            | AgentCommand::Install { .. }
            | AgentCommand::Uninstall { .. } => true,
            AgentCommand::Status => false,
        },
        // The uninstall plan of `apps uninstall` is stored in the journal.
        Command::Apps { .. }
        | Command::Cli { .. }
        | Command::Setup
        | Command::Uninstall(_)
        | Command::State { .. } => {
            true
        }
        // A deletion of the history changes state; a read does not.
        Command::History(arguments) => arguments.command.is_some(),
        Command::Memory { command } => match command {
            MemoryCommand::Status => false,
        },
        Command::Swap { command } => match command {
            SwapCommand::Status => false,
        },
        // `duplicates find --save` verifies `HOME` before it makes the
        // state directory, as `scan --save` does.
        Command::Status
        | Command::Scan { .. }
        | Command::Duplicates { .. }
        | Command::Report { .. }
        | Command::Disk { .. }
        | Command::Monitor { .. }
        | Command::Doctor(_)
        | Command::Completions { .. }
        | Command::License
        // The server changes nothing itself. Each tool call is one
        // invocation of a command, which has its own check.
        | Command::Mcp => false,
    }
}

/// Refuses a command that changes state when `HOME` is not the home
/// directory of the account record of the effective user. Each other
/// command passes.
///
/// # Errors
///
/// Returns the error of the check, with the family `native` (exit `3`).
pub(crate) fn check(command: &Command, environment: &Environment) -> Result<(), ErrorBody> {
    if !changes_state(command) {
        return Ok(());
    }
    verify(environment)
}

/// The check of the home directory, for a command that changes state only
/// when an option asks for it (`scan --save`).
///
/// # Errors
///
/// Returns the error of the check, with the family `native` (exit `3`).
pub(crate) fn verify(environment: &Environment) -> Result<(), ErrorBody> {
    let account: Box<dyn AccountSource> = environment.seams.account_source();
    verify_home(environment.home.as_deref(), account.as_ref())
        .map(drop)
        .map_err(|error| home_error(&error))
}

fn home_error(error: &HomeError) -> ErrorBody {
    let message: &'static str = match error {
        HomeError::NotSet => "`HOME` is not set; the command made no change",
        HomeError::NoAccountRecord | HomeError::AccountLookup(_) => {
            "the account record of the effective user has no home directory or cannot be read; the command made no change"
        }
        HomeError::NotResolvable(_) => {
            "`HOME` or the home directory of the account record does not exist or is not accessible; the command made no change"
        }
        HomeError::Mismatch => {
            "`HOME` is not the home directory of the account record of the effective user; start the command with the `HOME` of this user; the command made no change"
        }
    };
    ErrorBody::new(
        error.code(),
        ErrorFamily::Native,
        ErrorStage::Dispatch,
        message,
    )
    .with_next_action(NextAction::None)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::changes_state;
    use crate::cli::Cli;

    fn command(arguments: &[&str]) -> crate::cli::Command {
        let mut all: Vec<&str> = vec!["svalnir"];
        all.extend_from_slice(arguments);
        Cli::try_parse_from(all).unwrap().command
    }

    #[test]
    fn each_command_that_changes_state_has_the_check() {
        for arguments in [
            &["clean", "plan", "--scan", "s"][..],
            &["clean", "apply", "--plan", "p"],
            &["processes", "stop", "--target", "t"],
            &["operations", "cancel", "--operation", "o"],
            &["operations", "acknowledge", "--operation", "o"],
            &[
                "config",
                "apply",
                "--config",
                "/c.toml",
                "--expected-revision",
                "none",
            ],
            &["policy", "enable", "memory-guard"],
            &["policy", "disable", "memory-guard"],
            &[
                "policy",
                "rearm",
                "memory-guard",
                "--incident",
                "i",
                "--generation",
                "1",
            ],
            &["agent", "pause", "--for", "1h"],
            &["agent", "resume"],
            &["agent", "install"],
            &["agent", "uninstall"],
            &["state", "set-aside"],
        ] {
            assert!(changes_state(&command(arguments)), "{arguments:?}");
        }
    }

    #[test]
    fn a_read_only_command_has_no_check() {
        for arguments in [
            &["status"][..],
            &["doctor"],
            &["scan", "/tmp"],
            &["report", "--scan", "s"],
            &["clean", "show", "--plan", "p"],
            &["operations", "show", "--operation", "o"],
            &["operations", "wait", "--operation", "o"],
            &["history"],
            &["agent", "status"],
            &["config", "show"],
            &["policy", "list"],
            &["license"],
        ] {
            assert!(!changes_state(&command(arguments)), "{arguments:?}");
        }
    }
}
