//! The live processes of a recorded command, for the acknowledgment and
//! the reconciliation (`docs/ACTION_CONTRACTS.md` section 7, "Recovery").
//!
//! The journal has the command (its process ID, its start time, and its
//! process group) and each descendant that the worker found, by process ID
//! and start time. A process counts only by its identity: the same process
//! ID with the same start time. The members of the process group count
//! only while the group is the group of the record: when a process with
//! the process ID of the group runs with a different start time, the group
//! identity was given again after the command, and its members are not the
//! command. When no process has the process ID of the group, a member
//! counts only as an orphan of the command: its parent is the launch
//! process or a member that counts. The group identity can be given again
//! and its new leader can exit, and the members of that group have a
//! parent that lives outside the group.
//!
//! A truncated record (the worker could not keep or the journal could not
//! write each descendant) counts as a live process until the system started
//! again after the command. After the exit of the command, a descendant
//! that it did not record has the launch process as its parent and is its
//! own responsible process, so no reading of the host can find it; only a
//! new start of the system shows that it ended.

use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, Instant};

use svalnir_core::process::ProcessStartTime;

use super::native;
use crate::journal::OwnerProcess;

/// The interval of the readings while a stop waits.
const POLL: Duration = Duration::from_millis(10);

/// The time between `SIGTERM` and `SIGKILL` at a stop of a recorded
/// command.
pub const RECORDED_STOP_GRACE: Duration = Duration::from_secs(2);

/// The process ID of the launch process, the parent of each orphan.
const LAUNCH_PROCESS: libc::pid_t = 1;

/// The members of the process group of the recorded command `process` that
/// are processes of the command, each with its start time. A member counts
/// only when it started at or after the command.
///
/// While the command lives, the group is its group, and each member counts.
/// When a process with the process ID of the group runs with a different
/// start time, the group identity was given again, and no member counts.
/// When no process has the process ID of the group, the group is that of
/// the record only if a member of the command survived its leader. Such a
/// member is an orphan: its parent is the launch process, a member that
/// counts, or a recorded descendant that lives. The system can also give the group identity again and the new
/// leader can then exit, so a member whose parent lives outside the group
/// (for example a job of a shell of the user) is not a process of the
/// command and gets no signal.
///
/// `None` when the listing of the group is not complete: then a member can
/// be hidden.
fn group_of_record(process: &OwnerProcess) -> Option<Vec<(libc::pid_t, ProcessStartTime)>> {
    let leader: Option<ProcessStartTime> = native::start_time(process.group);
    let command_leads: bool = process.group == process.pid && leader == Some(process.started);
    if leader.is_some() && !command_leads {
        return Some(Vec::new());
    }
    let members: Vec<(libc::pid_t, ProcessStartTime, libc::pid_t)> =
        native::group_members(process.group)?
            .into_iter()
            .filter_map(|member| {
                let (started, parent) = native::start_time_and_parent(member)?;
                (started >= process.started).then_some((member, started, parent))
            })
            .collect();
    if command_leads {
        return Some(
            members
                .into_iter()
                .map(|(member, started, _)| (member, started))
                .collect(),
        );
    }
    // The orphans, and each member below an orphan: a member is added when
    // its parent is the launch process, a member that is already in, or a
    // recorded descendant that lives (a descendant that left the group can
    // be the parent of a member).
    let recorded: BTreeSet<libc::pid_t> = process
        .descendants
        .iter()
        .filter(|descendant| native::lives(descendant.pid, descendant.started))
        .map(|descendant| descendant.pid)
        .collect();
    let mut counted: BTreeSet<libc::pid_t> = BTreeSet::new();
    loop {
        let before: usize = counted.len();
        for (member, _, parent) in &members {
            if *parent == LAUNCH_PROCESS || counted.contains(parent) || recorded.contains(parent) {
                counted.insert(*member);
            }
        }
        if counted.len() == before {
            break;
        }
    }
    Some(
        members
            .into_iter()
            .filter(|(member, _, _)| counted.contains(member))
            .map(|(member, started, _)| (member, started))
            .collect(),
    )
}

/// The live processes of the recorded command `process`: the command, the
/// members of its process group while the group is the group of the
/// record, and each recorded descendant, each with its start time.
///
/// The flag is false when the listing of the group was not complete: then
/// the list can miss a process of the command.
fn live(process: &OwnerProcess) -> (Vec<(libc::pid_t, ProcessStartTime)>, bool) {
    let mut found: Vec<(libc::pid_t, ProcessStartTime)> = Vec::new();
    let mut add = |pid: libc::pid_t, started: ProcessStartTime| {
        if !found.contains(&(pid, started)) {
            found.push((pid, started));
        }
    };
    if native::lives(process.pid, process.started) {
        add(process.pid, process.started);
    }
    let group: Option<Vec<(libc::pid_t, ProcessStartTime)>> = group_of_record(process);
    let complete: bool = group.is_some();
    for (member, started) in group.unwrap_or_default() {
        add(member, started);
    }
    for descendant in &process.descendants {
        if native::lives(descendant.pid, descendant.started) {
            add(descendant.pid, descendant.started);
        }
    }
    (found, complete)
}

/// Whether a process of the recorded command `process` lives, or can
/// live: a truncated record counts as live until the system started again
/// after the command, and a listing of the group that is not complete
/// counts as live.
pub fn process_lives(process: &OwnerProcess) -> bool {
    let (found, complete) = live(process);
    !found.is_empty() || !complete || (process.truncated && !booted_after(process))
}

/// Whether the system started after the start of the command `process`.
/// False when the system does not give its start time.
fn booted_after(process: &OwnerProcess) -> bool {
    native::boot_time().is_some_and(|booted| booted > process.started)
}

/// Sends `signal` to each process of `targets` that still has its start
/// time.
fn signal_each(targets: &[(libc::pid_t, ProcessStartTime)], signal: libc::c_int) {
    for (pid, started) in targets {
        if native::lives(*pid, *started) {
            native::signal(*pid, signal);
        }
    }
}

/// Stops each live process of the recorded command `process`: `SIGKILL` at
/// once to a process that is still suspended (it ran no instruction of the
/// command), `SIGTERM` to each other one, a wait of at most `grace`, a new
/// reading, and `SIGKILL` to each process that is left. Returns whether a
/// process of the command lives after the stop, as [`process_lives`]
/// reads it: a truncated record or a listing that is not complete keeps it
/// true.
pub fn stop_recorded(process: &OwnerProcess, grace: Duration) -> bool {
    let (targets, _) = live(process);
    if targets.is_empty() {
        return process_lives(process);
    }
    let (suspended, running): (Vec<_>, Vec<_>) = targets
        .into_iter()
        .partition(|(pid, _)| native::is_stopped(*pid));
    signal_each(&suspended, libc::SIGKILL);
    signal_each(&running, libc::SIGTERM);
    let until: Instant = Instant::now() + grace;
    while Instant::now() < until {
        if live(process).0.is_empty() {
            return process_lives(process);
        }
        thread::sleep(POLL);
    }
    signal_each(&live(process).0, libc::SIGKILL);
    let until: Instant = Instant::now() + grace;
    while Instant::now() < until {
        if live(process).0.is_empty() {
            return process_lives(process);
        }
        thread::sleep(POLL);
    }
    true
}
