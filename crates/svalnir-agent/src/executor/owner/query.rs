//! A read query of a producer tool with the constraints of an owner
//! command (`docs/BACKLOG.md` C-READ, `docs/CLEANUP_RULES.md` section 12,
//! `container.build-cache`): the responsibility disclaim, a suspended start
//! in a process group of its own, the comparison of the main text with the
//! bound Mach-O file before the process runs, a fixed environment, an
//! output bound, and a deadline.
//!
//! The query changes no data, so it has no journal record: at the deadline
//! its process group is stopped, and the result is a timeout. After the
//! main process ends, each process that stays in its group is stopped
//! before the main process is collected, so the identifier of the group
//! cannot name another group.

use std::ffi::{CString, OsStr};
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use svalnir_core::file::FileObjectEvidence;

use super::native::{self, Responsibility, ResponsibilitySymbols, StartFailure, Started};

/// The interval at which the query is examined for its end.
const POLL_INTERVAL: Duration = Duration::from_millis(2);

/// The time after the end of the main process that the readers of the
/// output have to end.
const READER_GRACE: Duration = Duration::from_millis(500);

/// One read query.
#[derive(Debug, Clone, Copy)]
pub struct ReadQuery<'a> {
    /// The Mach-O file to start: the executable, or the interpreter of a
    /// script.
    pub program: &'a Path,
    /// The identity of `program` from its binding. The main text of the
    /// suspended process must be this file.
    pub object: &'a FileObjectEvidence,
    /// The argument vector, its first element the name of the program.
    pub arguments: &'a [&'a OsStr],
    /// The only entries of the environment, as `NAME=VALUE`.
    pub environment: &'a [String],
    /// The working directory.
    pub directory: &'a Path,
    /// The largest output that the query keeps; the rest is read and
    /// discarded.
    pub max_output: usize,
    /// The deadline from the start.
    pub deadline: Duration,
}

/// The result of a query that ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryOutput {
    /// The exit status.
    pub code: i32,
    /// The standard output, at most the bound of the query.
    pub stdout: Vec<u8>,
    /// Whether the output was longer than the bound.
    pub truncated: bool,
}

/// Why a query gave no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryFailure {
    /// The responsibility disclaim is not available, so no process starts.
    DisclaimUnavailable,
    /// The process did not start.
    NotStarted,
    /// The main text of the suspended process is not the bound file; the
    /// process never ran.
    ExecutableChanged,
    /// The query passed its deadline, and its group was stopped.
    Timeout,
    /// The process ended with a signal.
    Signaled,
    /// The output could not be read.
    ReadFailed,
}

/// Reads `reader` to `limit` bytes and discards the rest. A read that a
/// signal interrupts is read again.
fn read_bounded(reader: OwnedFd, limit: usize) -> Result<(Vec<u8>, bool), QueryFailure> {
    let mut file: std::fs::File = std::fs::File::from(reader);
    let mut kept: Vec<u8> = Vec::new();
    let mut buffer: [u8; 8192] = [0; 8192];
    let mut overflow: bool = false;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok((kept, overflow)),
            Ok(count) => {
                let room: usize = limit.saturating_sub(kept.len());
                if count > room {
                    overflow = true;
                }
                kept.extend_from_slice(&buffer[..count.min(room)]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(QueryFailure::ReadFailed),
        }
    }
}

/// Whether the child `pid` ended, with no collection of it: the process
/// stays a zombie, so its identifier, which is also the identifier of its
/// group, is not given to another process.
fn ended_uncollected(pid: libc::pid_t) -> bool {
    // SAFETY: an all-zero `siginfo_t` is a valid value of the structure.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let Ok(id) = libc::id_t::try_from(pid) else {
        return true;
    };
    // SAFETY: `info` is a valid pointer for the call. `WNOWAIT` leaves the
    // child as it is; `WNOHANG` makes the call return at once.
    let result: libc::c_int = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &raw mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    // With no change of state, the call sets no process in `info`. A call
    // that fails has no child to wait for.
    result != 0 || info.si_pid != 0
}

/// Stops each process of the group `group` and collects the child `pid`,
/// and gives its status word.
fn stop_and_collect(group: libc::pid_t, pid: libc::pid_t) -> libc::c_int {
    // The child is not collected yet, so the group identifier names its
    // group only.
    native::signal(-group, libc::SIGKILL);
    let mut status: libc::c_int = 0;
    // SAFETY: `status` is a valid pointer for the call, which collects only
    // the child `pid`.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    status
}

/// Runs `query` and gives its exit status and its output.
///
/// # Errors
///
/// Returns a [`QueryFailure`] when the disclaim is not available, the
/// process does not start, its main text is not the bound file, it passes
/// the deadline, it ends with a signal, or its output cannot be read.
pub fn run_read_query(query: &ReadQuery<'_>) -> Result<QueryOutput, QueryFailure> {
    let responsibility: Responsibility = Responsibility::resolve(&ResponsibilitySymbols::default())
        .ok_or(QueryFailure::DisclaimUnavailable)?;
    let c_string = |bytes: &[u8]| CString::new(bytes).map_err(|_| QueryFailure::NotStarted);
    let program: CString = c_string(query.program.as_os_str().as_bytes())?;
    let arguments: Vec<CString> = query
        .arguments
        .iter()
        .map(|argument| c_string(argument.as_bytes()))
        .collect::<Result<_, _>>()?;
    let environment: Vec<CString> = query
        .environment
        .iter()
        .map(|entry| c_string(entry.as_bytes()))
        .collect::<Result<_, _>>()?;
    let directory: CString = c_string(query.directory.as_os_str().as_bytes())?;
    let started: Started = native::spawn_suspended(
        responsibility,
        &program,
        &arguments,
        &environment,
        &directory,
    )
    .map_err(|failure| match failure {
        StartFailure::Disclaim => QueryFailure::DisclaimUnavailable,
        StartFailure::Spawn => QueryFailure::NotStarted,
    })?;
    let pid: libc::pid_t = started.pid;
    // The suspended process ran no instruction: its main text must be the
    // bound file.
    if !native::main_text_agrees(pid, query.object) {
        stop_and_collect(pid, pid);
        return Err(QueryFailure::ExecutableChanged);
    }
    let deadline: Instant = Instant::now() + query.deadline;
    let (sender, receiver) = mpsc::channel();
    let limit: usize = query.max_output;
    let stdout: OwnedFd = started.stdout;
    let stderr: OwnedFd = started.stderr;
    let output_reader = thread::Builder::new()
        .name("svalnir-query-output".to_owned())
        .spawn(move || drop(sender.send(read_bounded(stdout, limit))));
    // The standard error is read and discarded, so that the process does
    // not wait on a full pipe.
    let error_reader = thread::Builder::new()
        .name("svalnir-query-error".to_owned())
        .spawn(move || drop(read_bounded(stderr, 0)));
    if output_reader.is_err() || error_reader.is_err() {
        stop_and_collect(pid, pid);
        return Err(QueryFailure::ReadFailed);
    }
    native::signal(pid, libc::SIGCONT);
    let mut timed_out: bool = false;
    while !ended_uncollected(pid) {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(POLL_INTERVAL);
    }
    // A query leaves no process: each process that stays in its group is
    // stopped before the main process is collected.
    let status: libc::c_int = stop_and_collect(pid, pid);
    if timed_out {
        return Err(QueryFailure::Timeout);
    }
    let bound: Duration = deadline.saturating_duration_since(Instant::now()) + READER_GRACE;
    let (stdout, truncated) = match receiver.recv_timeout(bound) {
        Ok(read) => read?,
        // A process that left the group can hold the output open.
        Err(_) => return Err(QueryFailure::ReadFailed),
    };
    if !libc::WIFEXITED(status) {
        return Err(QueryFailure::Signaled);
    }
    Ok(QueryOutput {
        code: libc::WEXITSTATUS(status),
        stdout,
        truncated,
    })
}
