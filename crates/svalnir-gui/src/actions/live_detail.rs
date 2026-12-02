//! The live process detail (`GUI-01`) and the command line on request
//! (`GUI-09`) of the window.
//!
//! The detail of a process or of a group comes from one process reading:
//! the executable of each process, the hard protection of the catalog with
//! its reason, and the entries of `[protections].protected_executable_paths`
//! of the configuration in effect that cover each executable. The command
//! line is read for one process generation at the time of the request, with
//! the identity checks of the collector, and is shown only.

use super::detail::{CommandLineState, DetailSubject, ExecutableRow, ProcessDetail};
use crate::data::live_records::{process_collector, protection_row};
use svalnir_agent::{
    observe::{self, Host},
    platform::process::{ProcessRecord, ProcessSnapshot, control_plane_of_this_process},
};
use svalnir_core::{
    config::{ConfigPath, ValidatedConfig},
    file::LosslessPath,
    plan::executable_protections,
    policy::ProtectionContext,
    process::{Pid, ProcessIdentity, VerifiedMembership},
};

/// The canonical home directory of the account record, for a `~/` entry of
/// the configuration.
fn home() -> Option<LosslessPath> {
    svalnir_agent::platform::account::verify_process_home()
        .ok()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| LosslessPath::from_path(&home).ok())
}

/// The row of one executable path.
fn executable_row(
    path: &LosslessPath,
    hard: crate::data::records::Protection,
    config: Option<&ValidatedConfig>,
    home: Option<&LosslessPath>,
) -> ExecutableRow {
    // Only an absolute path of valid UTF-8 can be an entry of the list.
    let text: Option<String> = path
        .as_utf8()
        .filter(|text| text.starts_with('/') && ConfigPath::parse(text).is_ok())
        .map(str::to_owned);
    ExecutableRow {
        label: path.display_label(),
        path: text,
        hard,
        configured: config.map_or_else(Vec::new, |config| {
            executable_protections(config.protections(), home, path)
        }),
    }
}

/// The detail of `subject` in `snapshot`, with the configured protections
/// of `config`.
pub(super) fn detail(
    snapshot: &ProcessSnapshot,
    subject: &DetailSubject,
    config: Option<&ValidatedConfig>,
) -> ProcessDetail {
    let control_plane = control_plane_of_this_process(snapshot);
    let context = ProtectionContext {
        principal: observe::current_uid(),
        control_plane: control_plane.as_deref(),
    };
    let home: Option<LosslessPath> = home();
    let note: Option<String> = config.is_none().then(|| {
        "No configuration revision is in effect, so no configured protection is shown. A protection that you add makes the first revision.".to_owned()
    });
    let members: Vec<&ProcessRecord> = match subject {
        DetailSubject::Process {
            pid, start_time, ..
        } => Pid::new(*pid)
            .ok()
            .and_then(|pid| snapshot.find_pid(pid))
            // A row with a start time shows that generation only: a reused
            // process ID shows no process.
            .filter(|record| start_time.is_none_or(|start| record.identity.start_time.get() == start))
            .into_iter()
            .collect(),
        DetailSubject::Group { instance, .. } => snapshot
            .records
            .iter()
            .filter(
                |record| match record.identity.association.verified_membership() {
                    Some(
                        VerifiedMembership::Application { instance_id, .. }
                        | VerifiedMembership::ManagedJob { instance_id, .. },
                    ) => instance_id.as_str() == instance,
                    None => false,
                },
            )
            .collect(),
    };
    let identities: Vec<ProcessIdentity> = members
        .iter()
        .map(|record| record.identity.clone())
        .collect();
    // The hard protection of the group or of the process: one protected
    // member protects the group.
    let hard = protection_row(&identities, &context);
    let mut executables: Vec<ExecutableRow> = Vec::new();
    for record in &members {
        let Some(executable) = &record.identity.executable else {
            continue;
        };
        if executables
            .iter()
            .any(|row| row.label == executable.path.display_label())
        {
            continue;
        }
        executables.push(executable_row(
            &executable.path,
            hard,
            config,
            home.as_ref(),
        ));
    }
    ProcessDetail {
        generation: match subject {
            DetailSubject::Process { .. } => members
                .first()
                .map(|record| (record.identity.pid.get(), record.identity.start_time.get())),
            DetailSubject::Group { .. } => None,
        },
        executables,
        note,
    }
}

/// Reads the command line of the process generation `pid` with the start
/// time `start_time` now.
pub(super) fn command_line(pid: i32, start_time: u64) -> CommandLineState {
    let unavailable = |text: &str| CommandLineState::Unavailable(text.to_owned());
    let Ok(host) = Host::open() else {
        return unavailable("The clocks of this host cannot be read.");
    };
    let Ok(collector) = process_collector(&host) else {
        return unavailable("The processes of this user cannot be read.");
    };
    let Ok(snapshot) = collector.collect() else {
        return unavailable("The processes of this user cannot be read.");
    };
    let Some(record) = Pid::new(pid)
        .ok()
        .and_then(|pid| snapshot.find_pid(pid))
        .filter(|record| record.identity.start_time.get() == start_time)
    else {
        return unavailable(
            "The process exited, or its process ID names another process now, so no command line is shown.",
        );
    };
    match collector.collect_command_line(&record.identity) {
        Ok(line) => CommandLineState::Read {
            line: line.display(),
            truncated: line.truncated,
        },
        Err(reason) => CommandLineState::Unavailable(format!(
            "The command line is not available: {}.",
            reason.as_str().replace('_', " ")
        )),
    }
}
