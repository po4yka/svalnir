//! The safe boundary between the native process queries and the inventory
//! logic.
//!
//! [`ProcessSource`] has one method for each native query. The Darwin
//! implementation is in `native.rs`. A test gives a synthetic implementation,
//! so the identity and attribution logic runs with no live process.

use std::net::IpAddr;

use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::observation::UnavailableReason;
use svalnir_core::process::{Pid, ProcessStartTime, Uid};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::time::{MonotonicNanos, WallTime};
use thiserror::Error;

/// The reason a native query gave no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum QueryFailure {
    /// The process does not exist, or it is a zombie that has no data.
    #[error("the process does not exist")]
    Gone,
    /// The worker has no permission for the query (`EPERM`).
    #[error("the worker has no permission for the query")]
    PermissionDenied,
    /// The system denied access for the query (`EACCES`). A caller that
    /// does not need the difference treats it as
    /// [`PermissionDenied`](Self::PermissionDenied).
    #[error("the system denied access for the query")]
    AccessDenied,
    /// The host does not supply the query.
    #[error("the host does not supply the query")]
    Unsupported,
    /// The source returned data that is not consistent, for example a
    /// structure of an incorrect size.
    #[error("the source returned data that is not consistent")]
    Inconsistent,
    /// A checked conversion of the native value overflowed.
    #[error("a checked conversion overflowed")]
    Overflow,
    /// The query failed with this `errno` value and can succeed later.
    #[error("the query failed with errno {0}")]
    Failed(i32),
}

impl QueryFailure {
    /// The stable reason for an unavailable reading.
    pub fn reason(self) -> UnavailableReason {
        match self {
            Self::Gone => UnavailableReason::ResourceGone,
            Self::PermissionDenied | Self::AccessDenied => UnavailableReason::PermissionDenied,
            Self::Unsupported => UnavailableReason::Unsupported,
            Self::Inconsistent => UnavailableReason::InconsistentData,
            Self::Overflow => UnavailableReason::Overflow,
            Self::Failed(_) => UnavailableReason::TransientFailure,
        }
    }
}

/// The identity evidence of one process as the kernel reports it at one
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawProcessInfo {
    /// The process ID that the kernel wrote into the record.
    pub pid: Pid,
    /// The parent process ID. `None` when the kernel reports no parent.
    pub parent_pid: Option<Pid>,
    /// The effective user ID.
    pub effective_uid: Uid,
    /// The real user ID.
    pub real_uid: Uid,
    /// The start time.
    pub start_time: ProcessStartTime,
    /// The process is a zombie: it exited and its parent has not collected
    /// its status.
    pub zombie: bool,
}

/// The resource use of one process as `proc_pid_rusage` reports it.
///
/// The CPU fields are in Mach absolute-time units. They are not nanoseconds
/// until [`Timebase::to_nanoseconds`] converts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawUsage {
    /// `ri_phys_footprint`, in bytes.
    pub physical_footprint: u64,
    /// `ri_resident_size`, in bytes.
    pub resident_size: u64,
    /// `ri_lifetime_max_phys_footprint`, in bytes.
    pub lifetime_max_physical_footprint: u64,
    /// `ri_user_time`, in Mach absolute-time units.
    pub user_time_mach: u64,
    /// `ri_system_time`, in Mach absolute-time units.
    pub system_time_mach: u64,
    /// `ri_diskio_bytesread`, in bytes.
    pub disk_bytes_read: u64,
    /// `ri_diskio_byteswritten`, in bytes.
    pub disk_bytes_written: u64,
}

/// The ratio that converts Mach absolute-time units to nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timebase {
    numerator: u32,
    denominator: u32,
}

impl Timebase {
    /// Makes the ratio. Returns `None` when a term is zero.
    pub const fn new(numerator: u32, denominator: u32) -> Option<Self> {
        if numerator == 0 || denominator == 0 {
            return None;
        }
        Some(Self {
            numerator,
            denominator,
        })
    }

    /// Converts Mach absolute-time units to nanoseconds. Returns `None` on
    /// overflow.
    pub fn to_nanoseconds(self, mach_units: u64) -> Option<u64> {
        let scaled: u128 = u128::from(mach_units).checked_mul(u128::from(self.numerator))?;
        u64::try_from(scaled / u128::from(self.denominator)).ok()
    }
}

/// One running application as Launch Services registers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningApplication {
    /// The process ID of the registered process of the application.
    pub pid: Pid,
    /// The bundle identifier. `None` when the application has no bundle
    /// identifier.
    pub bundle_identifier: Option<String>,
    /// The path of the executable of the application, when Launch Services
    /// gives one.
    pub executable_path: Option<LosslessPath>,
    /// The application is the active (frontmost) application.
    pub active: bool,
    /// The application has terminated.
    pub terminated: bool,
}

/// The address family of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketFamily {
    /// `AF_INET`.
    Ipv4,
    /// `AF_INET6`. A socket of this family can also accept IPv4
    /// connections unless it has `IPV6_V6ONLY`.
    Ipv6,
}

/// One TCP socket in the listening state, as the kernel reports it for one
/// file descriptor of a process.
///
/// The record has the local endpoint only. The adapter reads no remote
/// address and reports no connected socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawListeningSocket {
    /// The address family of the socket.
    pub family: SocketFamily,
    /// The local (bind) address. An unspecified address is a wildcard bind.
    pub address: IpAddr,
    /// The local port, in host byte order.
    pub port: u16,
}

/// The listening TCP sockets of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawListeningSockets {
    /// The listening sockets of the examined descriptors, in descriptor
    /// order. Two descriptors can refer to one socket.
    pub sockets: Vec<RawListeningSocket>,
    /// The process has more file descriptors than the ceiling, so the
    /// descriptors after the ceiling were not examined.
    pub descriptors_truncated: bool,
}

/// One vnode that a process uses, as the kernel reports it: its path and
/// the identity of the vnode at the time of the query.
///
/// The kernel can give a path that is not complete with a success status,
/// for example for a path longer than `MAXPATHLEN`. A caller verifies the
/// path against `object` before it treats the path as evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VnodeObject {
    /// `vst_dev` and `vst_ino` of the vnode.
    pub object: FileObjectEvidence,
    /// `vst_nlink` of the vnode. Zero for a file that was removed while it
    /// was in use.
    pub links: u16,
}

/// One vnode with its path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawVnode {
    /// The absolute path, or `None` when the kernel gave no path.
    pub path: Option<LosslessPath>,
    /// The identity of the vnode.
    pub vnode: VnodeObject,
}

/// The vnodes of one kind that one process uses, from at most a bounded
/// number of native objects (file descriptors or memory regions).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawPaths {
    /// The vnodes, each one time, in the sequence of the kernel.
    pub paths: Vec<RawVnode>,
    /// The process has more objects than the bound, so the objects after
    /// the bound were not examined.
    pub truncated: bool,
}

/// The arguments of the command line of one process.
///
/// The values are sensitive. The type has no `Debug` output of the values,
/// and no serialization. A caller compares them with paths and drops them.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RawArguments {
    /// Each argument, `argv[0]` first, as bytes with no NUL.
    pub values: Vec<Vec<u8>>,
    /// The arguments are longer than the bound, so the list is not
    /// complete.
    pub truncated: bool,
}

impl std::fmt::Debug for RawArguments {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawArguments")
            .field("count", &self.values.len())
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// The native queries that the inventory uses.
///
/// Each method addresses a process by its PID, because the native API does.
/// A PID is not an identity. The inventory reads the start time before and
/// after the other queries and drops a process whose evidence changed.
pub trait ProcessSource {
    /// The effective user ID of the collecting process.
    fn effective_uid(&self) -> Uid;

    /// The process IDs that exist now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the kernel gives no list.
    fn list_pids(&self) -> Result<Vec<Pid>, QueryFailure>;

    /// The identity evidence of the process that has this PID now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process does not exist or the
    /// query is denied.
    fn process_info(&self, pid: Pid) -> Result<RawProcessInfo, QueryFailure>;

    /// The path of the executable of the process that has this PID now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the kernel gives no path.
    fn executable_path(&self, pid: Pid) -> Result<LosslessPath, QueryFailure>;

    /// The file object at `path` now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the collector cannot read the file
    /// attributes.
    fn file_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure>;

    /// The file object at `path` now, with no resolution of a symbolic
    /// link at its end (`lstat`).
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the collector cannot read the file
    /// attributes.
    fn link_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        let _ = path;
        Err(QueryFailure::Unsupported)
    }

    /// The names of the entries of `/`, at most `max` of them.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the directory cannot be read or has
    /// more entries than `max`.
    fn root_entries(&self, max: usize) -> Result<Vec<Vec<u8>>, QueryFailure> {
        let _ = max;
        Err(QueryFailure::Unsupported)
    }

    /// The resource use of the process that has this PID now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process does not exist or the
    /// query is denied.
    fn usage(&self, pid: Pid) -> Result<RawUsage, QueryFailure>;

    /// The process that the system names as responsible for the process that
    /// has this PID now.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the host does not supply the
    /// relationship or the query fails.
    fn responsible_pid(&self, pid: Pid) -> Result<Pid, QueryFailure>;

    /// The label of the managed job that `launchd` runs the process that
    /// has this PID now in. `Ok(None)` when the process is in no managed
    /// job.
    ///
    /// The default implementation is for a source with no such query. The
    /// Darwin source has none: macOS has no public interface that gives
    /// the job of a process, so no collector of this build attributes a
    /// process to a managed job, and the process executor refuses a member
    /// of a job instance because it cannot read its membership again.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the host does not supply the
    /// relationship or the query fails.
    fn job_label(&self, pid: Pid) -> Result<Option<String>, QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// Whether the list of [`running_applications`](Self::running_applications)
    /// is known to be current.
    ///
    /// The collector calls this once for each collection, before it reads the
    /// list. The first collection in a process is current. A later one is
    /// current only with evidence that the list was refreshed.
    fn application_list_current(&self) -> bool;

    /// The applications that Launch Services registers as running.
    ///
    /// The list can be older than the call: `NSWorkspace` refreshes it only
    /// when the main run loop runs. Thus an entry is bound to a process
    /// generation by its executable path, not by its PID alone.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the host gives no list.
    fn running_applications(&self) -> Result<Vec<RunningApplication>, QueryFailure>;

    /// The ratio that converts the CPU fields of [`RawUsage`].
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the kernel gives no valid ratio.
    fn timebase(&self) -> Result<Timebase, QueryFailure>;

    /// The time on the monotonic clock of [`CLOCK_DOMAIN`](super::CLOCK_DOMAIN).
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the clock gives no value.
    fn monotonic_now(&self) -> Result<MonotonicNanos, QueryFailure>;

    /// The cumulative time that the host slept in the current boot.
    ///
    /// # Errors
    ///
    /// Returns the reason the host gives no sleep time.
    fn sleep_time(&self) -> Result<Nanoseconds, UnavailableReason>;

    /// The wall-clock time.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the clock gives no valid value.
    fn wall_now(&self) -> Result<WallTime, QueryFailure>;

    /// The current working directory of the process that has this PID now.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process does not exist, the query
    /// is denied, or the source does not supply the query.
    fn working_directory(&self, pid: Pid) -> Result<LosslessPath, QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// The TCP sockets in the listening state that the process that has this
    /// PID holds now, from at most `max_descriptors` of its file
    /// descriptors.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process does not exist, the query
    /// is denied, or the source does not supply the query.
    fn listening_tcp_sockets(
        &self,
        pid: Pid,
        max_descriptors: usize,
    ) -> Result<RawListeningSockets, QueryFailure> {
        let _ = (pid, max_descriptors);
        Err(QueryFailure::Unsupported)
    }

    /// The effective and the real user of the process that has this PID
    /// now, from a query that the system answers also for many processes
    /// whose identity query it denies.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] as [`process_info`](Self::process_info)
    /// does.
    fn process_owner(&self, pid: Pid) -> Result<(Uid, Uid), QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// The current working directory of the process with the identity of
    /// its vnode.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] as [`working_directory`](Self::working_directory)
    /// does.
    fn working_directory_vnode(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// The vnodes that the open file descriptors of the process refer to,
    /// from at most `max_descriptors` descriptors. A descriptor that is not
    /// a vnode, or that closed during the query, is not in the result. A
    /// vnode for which the kernel gives no path is in the result with no
    /// path.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process does not exist, the query
    /// is denied, or the source does not supply the query.
    fn open_file_paths(&self, pid: Pid, max_descriptors: usize) -> Result<RawPaths, QueryFailure> {
        let _ = (pid, max_descriptors);
        Err(QueryFailure::Unsupported)
    }

    /// The vnodes that the memory regions of the process map, from at most
    /// `max_regions` regions. A region that maps no vnode is not in the
    /// result.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] as [`open_file_paths`](Self::open_file_paths)
    /// does.
    fn mapped_file_paths(&self, pid: Pid, max_regions: usize) -> Result<RawPaths, QueryFailure> {
        let _ = (pid, max_regions);
        Err(QueryFailure::Unsupported)
    }

    /// The text image of the process: the vnode of the first memory region
    /// that maps a file and has the execute permission, from the lowest
    /// address. The kernel maps the main executable before the dynamic
    /// linker and the libraries, so this is the main executable on the
    /// measured host; that order is not a documented contract.
    ///
    /// The use check and the producer evidence read it for a process whose
    /// executable has no current name (`proc_pidpath` fails with `ENOENT`,
    /// `docs/CLEANUP_RULES.md` section 6).
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] as [`open_file_paths`](Self::open_file_paths)
    /// does, and [`QueryFailure::Unsupported`] when no region of the bound
    /// maps a file with the execute permission.
    fn text_image(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// The arguments of the command line of the process, from at most
    /// `max_bytes` bytes of the argument area. The environment of the
    /// process is not read.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] as [`open_file_paths`](Self::open_file_paths)
    /// does.
    fn arguments(&self, pid: Pid, max_bytes: usize) -> Result<RawArguments, QueryFailure> {
        let _ = (pid, max_bytes);
        Err(QueryFailure::Unsupported)
    }

    /// Whether the running code of the process is an Apple platform
    /// binary: its dynamic code signature is valid for the requirement
    /// `anchor apple`, and its signing information has a platform
    /// identifier (code signed as part of an operating system release).
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the signature cannot be examined. A
    /// failure is not evidence either way.
    fn apple_platform_code(&self, pid: Pid) -> Result<bool, QueryFailure> {
        let _ = pid;
        Err(QueryFailure::Unsupported)
    }

    /// The names of `names` that the environment of the process has, from
    /// the environment strings after the arguments of the argument area.
    ///
    /// The query compares the name of each environment string (the bytes
    /// before the first `=`) with `names` only. It keeps and returns no
    /// other string and no value. The result has each found name once, in
    /// the order of `names`.
    ///
    /// The default implementation is for a source with no such query.
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the process refuses the query, and
    /// [`QueryFailure::Inconsistent`] when the argument area is not complete
    /// in the buffer: a cut buffer is not "no name".
    fn environment_names(
        &self,
        pid: Pid,
        names: &[&'static str],
    ) -> Result<Vec<&'static str>, QueryFailure> {
        let _ = (pid, names);
        Err(QueryFailure::Unsupported)
    }

    /// The names of `names` that the environment of the launchd domain of
    /// the caller has: the variables that `launchd` gives to each process
    /// that it starts for the user.
    ///
    /// The query gives presence only. It keeps and returns no value. The
    /// result has each found name once, in the order of `names`.
    ///
    /// The default implementation is for a source with no such query: the
    /// reading is then not known, which is not "no name".
    ///
    /// # Errors
    ///
    /// Returns a [`QueryFailure`] when the environment cannot be read.
    fn launchd_environment_names(
        &self,
        names: &[&'static str],
    ) -> Result<Vec<&'static str>, QueryFailure> {
        let _ = names;
        Err(QueryFailure::Unsupported)
    }
}

/// The names of `names` that the environment strings `strings` have: each
/// string is `NAME=value`, and only `NAME` is compared, byte for byte. Each
/// found name is in the result once, in the order of `names`. No string and
/// no value is kept.
pub fn environment_names_in<'a>(
    strings: impl IntoIterator<Item = &'a [u8]>,
    names: &[&'static str],
) -> Vec<&'static str> {
    let mut present: Vec<bool> = vec![false; names.len()];
    for string in strings {
        let name: &[u8] = string
            .iter()
            .position(|byte| *byte == b'=')
            .map_or(string, |end| string.get(..end).unwrap_or_default());
        for (index, candidate) in names.iter().enumerate() {
            if name == candidate.as_bytes()
                && let Some(slot) = present.get_mut(index)
            {
                *slot = true;
            }
        }
    }
    names
        .iter()
        .zip(present)
        .filter_map(|(name, found)| found.then_some(*name))
        .collect()
}

#[cfg(test)]
mod tests {
    use svalnir_core::observation::UnavailableReason;

    use super::{QueryFailure, Timebase, environment_names_in};

    #[test]
    fn only_the_name_before_the_first_equals_sign_is_compared() {
        let strings: [&[u8]; 6] = [
            b"PATH=/usr/bin",
            b"GEMINI_CLI=1",
            b"OTHER=GEMINI_CLI=1",
            b"gemini_cli=1",
            b"CLAUDE_CODE_SESSION_ID",
            b"GEMINI_CLI=again",
        ];
        let names: [&'static str; 3] = ["CLAUDE_CODE_SESSION_ID", "GEMINI_CLI", "ABSENT"];
        assert_eq!(
            environment_names_in(strings, &names),
            vec!["CLAUDE_CODE_SESSION_ID", "GEMINI_CLI"]
        );
        assert_eq!(
            environment_names_in([b"GEMINI_CLIX=1".as_slice()], &names).len(),
            0
        );
        assert_eq!(environment_names_in(std::iter::empty(), &names).len(), 0);
    }

    #[test]
    fn a_timebase_converts_with_the_ratio() {
        // The ratio of Apple silicon: one unit is 125/3 nanoseconds.
        let timebase: Timebase = Timebase::new(125, 3).unwrap();
        assert_eq!(timebase.to_nanoseconds(24), Some(1_000));
        assert_eq!(timebase.to_nanoseconds(0), Some(0));
        let identity: Timebase = Timebase::new(1, 1).unwrap();
        assert_eq!(identity.to_nanoseconds(u64::MAX), Some(u64::MAX));
    }

    #[test]
    fn a_timebase_reports_overflow_and_rejects_zero_terms() {
        let timebase: Timebase = Timebase::new(125, 3).unwrap();
        assert_eq!(timebase.to_nanoseconds(u64::MAX), None);
        assert_eq!(Timebase::new(0, 1), None);
        assert_eq!(Timebase::new(1, 0), None);
    }

    #[test]
    fn each_failure_has_a_stable_reason() {
        assert_eq!(QueryFailure::Gone.reason(), UnavailableReason::ResourceGone);
        assert_eq!(
            QueryFailure::PermissionDenied.reason(),
            UnavailableReason::PermissionDenied
        );
        assert_eq!(
            QueryFailure::Unsupported.reason(),
            UnavailableReason::Unsupported
        );
        assert_eq!(
            QueryFailure::Inconsistent.reason(),
            UnavailableReason::InconsistentData
        );
        assert_eq!(QueryFailure::Overflow.reason(), UnavailableReason::Overflow);
        assert_eq!(
            QueryFailure::Failed(5).reason(),
            UnavailableReason::TransientFailure
        );
    }
}
