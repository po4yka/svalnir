//! The host effects of the mutating commands that a test replaces.
//!
//! A command reaches the terminal of the user, the Trash of the user, and
//! the service manager only through this module. A test gives scripted
//! answers, a Trash directory in a temporary directory, and a service host
//! that records its calls, so no test moves a file to the Trash of the
//! user, registers a service, or waits for a terminal.

use std::fmt::Debug;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(not(test))]
use svalnir_agent::executor::fs::SystemTrash;
use svalnir_agent::executor::fs::TrashBackend;
use svalnir_agent::platform::account::AccountSource;
use svalnir_agent::rules::{RegistryError, ReviewedRules, SharedEnvironment};

/// The answer of the user to a confirmation question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// The user approved.
    Approved,
    /// The user did not approve.
    Declined,
    /// The session has no terminal, so no question was asked.
    NotInteractive,
}

/// The reason a host effect of the service commands did not occur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceFailure {
    /// A stable name of the step that failed.
    pub(crate) step: &'static str,
    /// A description with no path.
    pub(crate) detail: String,
}

/// The reason the `svalnir-agent` executable is not usable for a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramProblem {
    /// No executable file is beside the `svalnir` executable.
    NotFound,
    /// The executable or its directory has an owner other than this user
    /// and the superuser, or the group or each user can write it. A
    /// service that starts at each login must not start a file that a
    /// different user can replace.
    NotTrusted,
    /// The executable is in a read-only copy that App Translocation of
    /// macOS made at a random path. The system removes the copy, so a
    /// service definition must not name it.
    Translocated,
    /// The executable has the quarantine attribute with no approval of the
    /// user. Gatekeeper refuses to start such a file with no notarization,
    /// and the service manager shows no dialog, so the agent would not
    /// start.
    Quarantined,
}

/// Whether the listing of `launchctl print-disabled` has `label` disabled.
/// A line has the form `"LABEL" => disabled` (or `=> true` in earlier
/// releases of macOS). A label that the listing does not name is enabled.
pub(crate) fn disabled_in_listing(text: &str, label: &str) -> bool {
    let quoted: String = format!("\"{label}\"");
    text.lines().any(|line| {
        line.trim()
            .strip_prefix(quoted.as_str())
            .and_then(|rest| rest.trim().strip_prefix("=>"))
            .is_some_and(|value| matches!(value.trim(), "disabled" | "true"))
    })
}

/// The run state in the listing of `launchctl print` of one service: the
/// first line `state = ...` of the service. `None` when the listing has no
/// such line.
pub(crate) fn run_state_in_listing(text: &str) -> Option<ServiceRun> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("state = "))
        .map(|state| {
            if state.trim() == "running" {
                ServiceRun::Running
            } else {
                ServiceRun::NotRunning
            }
        })
}

/// The run state of a service that the service manager reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceRun {
    /// The service manager does not have the service.
    Absent,
    /// The service is loaded and a process of it runs.
    Running,
    /// The service is loaded and no process of it runs.
    NotRunning,
}

/// Finds the `svalnir-agent` executable beside `own`, the executable of
/// this process, and examines its owner and its permissions.
///
/// The result has no symbolic link, so the service definition names the
/// file that was examined and not a link that can get a new destination.
///
/// # Errors
///
/// Returns a [`ProgramProblem`].
pub(crate) fn examined_agent_program(own: &Path, uid: u32) -> Result<PathBuf, ProgramProblem> {
    use std::os::unix::fs::MetadataExt as _;

    /// The write permission of the group and of each user.
    const WRITE_BY_OTHERS: u32 = 0o022;
    /// The write permission of each user.
    const WRITE_BY_EACH_USER: u32 = 0o002;
    /// The sticky bit: only the owner of an entry can rename or remove it.
    const STICKY: u32 = 0o1000;
    /// The execute permission of the owner.
    const EXECUTE_BY_OWNER: u32 = 0o100;

    let own: PathBuf = own.canonicalize().map_err(|_| ProgramProblem::NotFound)?;
    let beside: PathBuf = own
        .parent()
        .ok_or(ProgramProblem::NotFound)?
        .join(AGENT_PROGRAM_NAME);
    let program: PathBuf = beside
        .canonicalize()
        .map_err(|_| ProgramProblem::NotFound)?;
    if svalnir_agent::client::link::is_translocated(&program) {
        return Err(ProgramProblem::Translocated);
    }
    let file = program
        .symlink_metadata()
        .map_err(|_| ProgramProblem::NotFound)?;
    if !file.is_file() || file.mode() & EXECUTE_BY_OWNER == 0 {
        return Err(ProgramProblem::NotFound);
    }
    let directory = program
        .parent()
        .ok_or(ProgramProblem::NotFound)?
        .symlink_metadata()
        .map_err(|_| ProgramProblem::NotFound)?;
    let trusted = |metadata: &std::fs::Metadata| {
        (metadata.uid() == uid || metadata.uid() == 0) && metadata.mode() & WRITE_BY_OTHERS == 0
    };
    // A directory above can be renamed by a user who can write its
    // parent. Each one must have this user or the superuser as owner, and
    // each user can write it only when it has the sticky bit. The write
    // permission of a group is accepted there: the system gives it to
    // directories such as `/Applications`.
    let ancestors_trusted = || {
        program.ancestors().skip(2).all(|ancestor| {
            ancestor.symlink_metadata().is_ok_and(|metadata| {
                (metadata.uid() == uid || metadata.uid() == 0)
                    && (metadata.mode() & WRITE_BY_EACH_USER == 0 || metadata.mode() & STICKY != 0)
            })
        })
    };
    if !(trusted(&file) && trusted(&directory) && ancestors_trusted()) {
        Err(ProgramProblem::NotTrusted)
    } else if svalnir_agent::client::link::quarantine_blocks(&program) {
        Err(ProgramProblem::Quarantined)
    } else {
        Ok(program)
    }
}

/// Each host effect of `agent install` and `agent uninstall`.
///
/// The commands decide what to do and call these functions; they do no
/// other write outside the state directory and start no other process.
pub(crate) trait ServiceHost: Debug + Send + Sync {
    /// The path of the `svalnir-agent` executable, with no symbolic link.
    ///
    /// # Errors
    ///
    /// Returns a [`ProgramProblem`] when the executable does not exist, or
    /// when a different user can change it.
    fn agent_program(&self) -> Result<PathBuf, ProgramProblem>;
    /// Whether a definition file exists at `path`.
    fn definition_exists(&self, path: &Path) -> bool;
    /// Makes the log directory of the agent when it does not exist, for
    /// this user only, and checks that it is a directory that this user
    /// owns and can write. The service manager opens the log file in it
    /// and does not make the directory.
    ///
    /// # Errors
    ///
    /// Returns a [`ServiceFailure`] when the directory cannot be made, or
    /// when the object at the path is not such a directory.
    fn prepare_log_directory(&self, path: &Path) -> Result<(), ServiceFailure>;
    /// Writes the definition file. Its directory is made when it does not
    /// exist.
    fn write_definition(&self, path: &Path, text: &str) -> Result<(), ServiceFailure>;
    /// Removes the definition file. A file that does not exist is not an
    /// error.
    fn remove_definition(&self, path: &Path) -> Result<(), ServiceFailure>;
    /// Asks the service manager to load the definition in the session of
    /// the user.
    fn load(&self, uid: u32, path: &Path) -> Result<(), ServiceFailure>;
    /// Asks the service manager to stop and unload the service `label` of
    /// the session of the user. A service that is not loaded is not an
    /// error.
    fn unload(&self, uid: u32, label: &str) -> Result<(), ServiceFailure>;
    /// Whether the service manager has the service `label` in the session
    /// of the user. The service manager removes a service some time after
    /// [`ServiceHost::unload`] returns, and it refuses a load in that time.
    ///
    /// # Errors
    ///
    /// Returns a [`ServiceFailure`] when the answer of the service manager
    /// does not show whether it has the service.
    fn is_loaded(&self, uid: u32, label: &str) -> Result<bool, ServiceFailure>;
    /// Waits for `interval` between two queries of the service manager.
    fn pause(&self, interval: std::time::Duration);
    /// Whether the service manager has the service `label` of the session
    /// of the user disabled (`launchctl disable`, or the switch of the
    /// item in Login Items of System Settings), in which case a load is
    /// refused and the service does not start at login. `None` when the
    /// answer is not known. The default has no answer.
    fn is_disabled(&self, uid: u32, label: &str) -> Option<bool> {
        let _ = (uid, label);
        None
    }
    /// Whether a process of the loaded service `label` of the session of
    /// the user runs now. `None` when the answer is not known. The default
    /// has no answer.
    fn run_state(&self, uid: u32, label: &str) -> Option<ServiceRun> {
        let _ = (uid, label);
        None
    }
    /// The process IDs of the GPUI client (`svalnir-gui`) of the user
    /// `uid` that run now: the processes of the menu bar item. The query
    /// signals nothing. The default has no answer.
    ///
    /// # Errors
    ///
    /// Returns a [`ServiceFailure`] when the process table cannot be read.
    fn client_processes(&self, uid: u32) -> Result<Vec<u32>, ServiceFailure> {
        let _ = uid;
        Err(ServiceFailure {
            step: "client_processes",
            detail: "this service host cannot read the process table".to_owned(),
        })
    }
    /// Removes the directory `path` and all of its content: the state
    /// directory or the log directory of Svalnir, for `uninstall
    /// --remove-state` only. A path that does not exist is not an error. A
    /// symbolic link, an object that is not a directory, and a directory of
    /// a different owner are refused. The default removes nothing.
    ///
    /// # Errors
    ///
    /// Returns a [`ServiceFailure`] when the directory stays.
    fn remove_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
        let _ = path;
        Err(ServiceFailure {
            step: "remove_directory",
            detail: "this service host removes no directory".to_owned(),
        })
    }
}

/// The service host of the running system: the file system and
/// `launchctl`.
///
/// A test build does not have this type, so no test can register a
/// service or write a service definition of the developer.
#[cfg(not(test))]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SystemServiceHost;

/// The absolute path of the service-manager tool. No search path is used.
#[cfg(not(test))]
const LAUNCHCTL: &str = "/bin/launchctl";

/// The file name of the agent executable, beside the `svalnir` executable.
const AGENT_PROGRAM_NAME: &str = "svalnir-agent";

#[cfg(not(test))]
impl SystemServiceHost {
    fn launchctl(arguments: &[&std::ffi::OsStr]) -> Result<std::process::ExitStatus, String> {
        std::process::Command::new(LAUNCHCTL)
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|error| format!("the service manager did not start: {}", error.kind()))
    }

    /// Runs the tool and keeps its standard output, at most 1 MiB of it.
    fn launchctl_output(arguments: &[&std::ffi::OsStr]) -> Option<(Option<i32>, String)> {
        let output = std::process::Command::new(LAUNCHCTL)
            .args(arguments)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let bytes: &[u8] = output.stdout.get(..1 << 20).unwrap_or(&output.stdout);
        Some((
            output.status.code(),
            String::from_utf8_lossy(bytes).into_owned(),
        ))
    }
}

#[cfg(not(test))]
impl ServiceHost for SystemServiceHost {
    fn agent_program(&self) -> Result<PathBuf, ProgramProblem> {
        let own: PathBuf = std::env::current_exe().map_err(|_| ProgramProblem::NotFound)?;
        examined_agent_program(&own, crate::commands::session::current_uid().get())
    }

    fn definition_exists(&self, path: &Path) -> bool {
        path.symlink_metadata().is_ok()
    }

    fn prepare_log_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
        prepared_log_directory(path, crate::commands::session::current_uid().get()).map_err(
            |detail| ServiceFailure {
                step: "log_directory",
                detail,
            },
        )
    }

    fn write_definition(&self, path: &Path, text: &str) -> Result<(), ServiceFailure> {
        let failure = |error: &std::io::Error| ServiceFailure {
            step: "write_definition",
            detail: format!("the definition file was not written: {}", error.kind()),
        };
        if let Some(directory) = path.parent() {
            std::fs::create_dir_all(directory).map_err(|error| failure(&error))?;
        }
        // The file is written beside its final name and then renamed, so a
        // reader never sees a part of it.
        let mut temporary: std::ffi::OsString = path.as_os_str().to_owned();
        temporary.push(".svalnir-new");
        let temporary: PathBuf = PathBuf::from(temporary);
        // A file that has the temporary name is of an earlier failure.
        drop(std::fs::remove_file(&temporary));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o644).custom_flags(libc::O_NOFOLLOW);
        }
        let written: std::io::Result<()> = options.open(&temporary).and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
        if let Err(error) = written {
            drop(std::fs::remove_file(&temporary));
            return Err(failure(&error));
        }
        std::fs::rename(&temporary, path).map_err(|error| {
            drop(std::fs::remove_file(&temporary));
            failure(&error)
        })
    }

    fn remove_definition(&self, path: &Path) -> Result<(), ServiceFailure> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(ServiceFailure {
                step: "remove_definition",
                detail: format!("the definition file was not removed: {}", error.kind()),
            }),
        }
    }

    fn load(&self, uid: u32, path: &Path) -> Result<(), ServiceFailure> {
        let domain: String = format!("gui/{uid}");
        let status = Self::launchctl(&["bootstrap".as_ref(), domain.as_ref(), path.as_os_str()])
            .map_err(|detail| ServiceFailure {
                step: "load",
                detail,
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(ServiceFailure {
                step: "load",
                detail: match status.code() {
                    // Status 5 ("input/output error") is the answer for a
                    // service that is disabled, also by the switch of the
                    // item in Login Items. No run on a host confirmed that
                    // it is the only cause.
                    Some(5) => "the service manager refused the definition (status 5): the service is possibly off in System Settings, General, Login Items & Extensions, or disabled with `launchctl disable`".to_owned(),
                    code => format!(
                        "the service manager refused the definition (status {})",
                        code.unwrap_or(-1)
                    ),
                },
            })
        }
    }

    fn unload(&self, uid: u32, label: &str) -> Result<(), ServiceFailure> {
        let target: String = format!("gui/{uid}/{label}");
        let status = Self::launchctl(&["bootout".as_ref(), target.as_ref()]).map_err(|detail| {
            ServiceFailure {
                step: "unload",
                detail,
            }
        })?;
        // Status 3 ("no such process") and status 113 ("could not find
        // the service") report a service that is not loaded, which is
        // the condition that the caller wants. These values are from the
        // documentation of the tool; no run on a host confirmed them.
        if status.success() || matches!(status.code(), Some(3 | 113)) {
            Ok(())
        } else {
            Err(ServiceFailure {
                step: "unload",
                detail: format!(
                    "the service manager did not unload the service (status {})",
                    status.code().unwrap_or(-1)
                ),
            })
        }
    }

    fn is_loaded(&self, uid: u32, label: &str) -> Result<bool, ServiceFailure> {
        let target: String = format!("gui/{uid}/{label}");
        let status = Self::launchctl(&["print".as_ref(), target.as_ref()]).map_err(|detail| {
            ServiceFailure {
                step: "query",
                detail,
            }
        })?;
        // Status 113 ("could not find the service") is the answer for a
        // service that is not loaded: a run on macOS 27.2 gave it. Status 3
        // is the answer of `bootout` for the same condition.
        match status.code() {
            Some(0) => Ok(true),
            Some(3 | 113) => Ok(false),
            code => Err(ServiceFailure {
                step: "query",
                detail: format!(
                    "the service manager did not show whether the service is loaded (status {})",
                    code.unwrap_or(-1)
                ),
            }),
        }
    }

    fn pause(&self, interval: std::time::Duration) {
        std::thread::sleep(interval);
    }

    fn is_disabled(&self, uid: u32, label: &str) -> Option<bool> {
        let domain: String = format!("gui/{uid}");
        let (status, text) = Self::launchctl_output(&["print-disabled".as_ref(), domain.as_ref()])?;
        (status == Some(0)).then(|| disabled_in_listing(&text, label))
    }

    fn run_state(&self, uid: u32, label: &str) -> Option<ServiceRun> {
        let target: String = format!("gui/{uid}/{label}");
        let (status, text) = Self::launchctl_output(&["print".as_ref(), target.as_ref()])?;
        match status {
            Some(0) => run_state_in_listing(&text),
            Some(3 | 113) => Some(ServiceRun::Absent),
            _ => None,
        }
    }

    fn client_processes(&self, uid: u32) -> Result<Vec<u32>, ServiceFailure> {
        use svalnir_agent::platform::process::{DarwinProcessSource, ProcessSource as _};

        let source = DarwinProcessSource::new();
        let pids = source.list_pids().map_err(|error| ServiceFailure {
            step: "client_processes",
            detail: format!("the process table cannot be read: {error:?}"),
        })?;
        let mut found: Vec<u32> = Vec::new();
        for pid in pids {
            // A process that ends during the query, or that this user
            // cannot query, is not a client of this user.
            let Ok(info) = source.process_info(pid) else {
                continue;
            };
            if info.effective_uid.get() != uid || info.zombie {
                continue;
            }
            let Ok(path) = source.executable_path(pid) else {
                continue;
            };
            if path.to_path_buf().file_name() == Some(std::ffi::OsStr::new(CLIENT_PROGRAM_NAME))
                && let Ok(pid) = u32::try_from(pid.get())
            {
                found.push(pid);
            }
        }
        Ok(found)
    }

    fn remove_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
        removed_directory(path, crate::commands::session::current_uid().get()).map_err(|detail| {
            ServiceFailure {
                step: "remove_directory",
                detail,
            }
        })
    }
}

/// The file name of the executable of the GPUI client.
#[cfg(not(test))]
const CLIENT_PROGRAM_NAME: &str = "svalnir-gui";

/// Removes the directory `path` of the user `uid` and its content.
///
/// # Errors
///
/// Returns the reason, with no path, when the directory stays.
pub(crate) fn removed_directory(path: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "the directory cannot be examined: {}",
                error.kind()
            ));
        }
    };
    if !metadata.is_dir() {
        return Err(
            "the object at the path is a symbolic link or not a directory; it stays".to_owned(),
        );
    }
    if metadata.uid() != uid {
        return Err("a different user owns the directory; it stays".to_owned());
    }
    // `remove_dir_all` does not follow a symbolic link inside the
    // directory: it removes the link.
    std::fs::remove_dir_all(path)
        .map_err(|error| format!("the directory was not removed completely: {}", error.kind()))
}

/// An action of a test that runs while a question waits.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct WhileAsked(pub(crate) Arc<dyn Fn() + Send + Sync>);

#[cfg(test)]
impl Debug for WhileAsked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WhileAsked")
    }
}

/// A change that a test makes to the process reading of `processes stop`:
/// it gives disposable children of the test a verified membership, which a
/// child of a test does not have on the host, or it records a different
/// start time, as for a process that the host replaced after the reading.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ProcessReading(
    pub(crate) Arc<dyn Fn(&mut svalnir_agent::platform::process::ProcessSnapshot) + Send + Sync>,
);

#[cfg(test)]
impl Debug for ProcessReading {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ProcessReading")
    }
}

/// A change of the session report of `processes stop`: a test makes a
/// disposable child of the test a leftover in the report, which the host
/// does not show, while the executor reads the host again before the
/// signal.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct SessionReading(
    pub(crate) Arc<dyn Fn(&mut svalnir_core::session::SessionReport) + Send + Sync>,
);

/// The session record of an agent in a test, in place of the record below
/// the home directory.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct SessionRecordReading(
    pub(crate)  Arc<
        dyn Fn(svalnir_core::session::ProcessKey) -> svalnir_core::session::RecordReading
            + Send
            + Sync,
    >,
);

#[cfg(test)]
impl Debug for SessionRecordReading {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionRecordReading")
    }
}

#[cfg(test)]
impl Debug for SessionReading {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionReading")
    }
}

/// The values that a test sets in place of the host.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct TestSeams {
    /// A directory that takes the place of the Trash of the user.
    pub(crate) trash_directory: Option<PathBuf>,
    /// The answers of an interactive user, in sequence. `None` is a
    /// session with no terminal.
    pub(crate) answers: Option<Arc<std::sync::Mutex<std::collections::VecDeque<String>>>>,
    /// An action that runs while the question waits for its answer, in
    /// the place of what a different client does in that time.
    pub(crate) while_asked: Option<WhileAsked>,
    /// The service host.
    pub(crate) service_host: Option<Arc<dyn ServiceHost>>,
    /// The Trash gives no result and moves nothing, so the effect of a
    /// move is not known.
    pub(crate) trash_gives_no_result: bool,
    /// The home directory of the account record of the effective user.
    /// `None`: no account record.
    pub(crate) account_home: Option<PathBuf>,
    /// The Full Disk Access state of a scan. `None`: not granted. A test
    /// never probes the protected locations of the host.
    pub(crate) full_disk_access: Option<svalnir_agent::scan::FullDiskAccess>,
    /// The lifecycle state of each layout of each reviewed rule, in place
    /// of the state of its declaration. `None`: the registry of the build,
    /// in which each layout is `proposed`.
    pub(crate) rule_lifecycle: Option<svalnir_core::rule::LifecycleState>,
    /// A directory of test scripts: each rule with an owner operation has
    /// the script of the name of its executable in it as its one
    /// executable, so that no test runs a producer tool. `None`: the
    /// executables of the declarations.
    pub(crate) owner_executables: Option<PathBuf>,
    /// The clock and the process evidence of a rule discovery. `None`: an
    /// environment with no evidence, so that no test reads the process
    /// table of the host.
    pub(crate) discovery_environment: Option<TestEnvironment>,
    /// A change of the process reading of `processes stop`. `None`: the
    /// reading of the host, unchanged.
    pub(crate) process_reading: Option<ProcessReading>,
    /// The job label of each process that a test puts in a managed job,
    /// for the executor of a transient coordinator. macOS has no reading
    /// of the job of a process. Empty: no process is in a job.
    pub(crate) jobs: Vec<(svalnir_core::process::Pid, String)>,
    /// The path of the executable of this process, for `cli link`. `None`:
    /// no executable, so no test links the test binary.
    pub(crate) own_executable: Option<PathBuf>,
    /// A change of the session report of `processes stop`. `None`: the
    /// reading of the host, unchanged.
    pub(crate) session_reading: Option<SessionReading>,
    /// The session record of an agent for `processes stop --end-session`.
    /// `None`: the record below the home directory.
    pub(crate) session_record: Option<SessionRecordReading>,
    /// The home directory, the account names, and the host names that a
    /// problem report redacts. `None`: the identity of the process.
    pub(crate) host_identity: Option<svalnir_agent::client::report::HostIdentity>,
    /// A time that the wall clock of `history prune` adds to the time of the
    /// system, so that a test can delete records of the same day. `None`:
    /// the time of the system.
    pub(crate) wall_offset: Option<std::time::Duration>,
    /// The available capacity and the volume of the startup data volume
    /// for `--until-available`. `None`: the reading is not available, so
    /// no test reads the capacity of the host.
    pub(crate) available_capacity:
        Option<(svalnir_core::quantity::Bytes, svalnir_core::id::VolumeId)>,
}

/// The discovery environment of a test.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestEnvironment(pub(crate) SharedEnvironment);

#[cfg(test)]
impl Debug for TestEnvironment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TestEnvironment")
    }
}

/// The account record of a test: a fixed home directory, or none. A test
/// build never reads the user database of the system.
#[cfg(test)]
#[derive(Debug, Clone)]
struct TestAccount(Option<PathBuf>);

#[cfg(test)]
impl AccountSource for TestAccount {
    fn home_directory(&self) -> std::io::Result<Option<PathBuf>> {
        Ok(self.0.clone())
    }
}

/// Makes the log directory `path` when it does not exist, with access for
/// its owner only, and checks that it is a directory, not a symbolic link,
/// that `uid` owns and can write and search.
///
/// # Errors
///
/// Returns the reason when the directory cannot be made or is not such a
/// directory. The reason has no path.
pub(crate) fn prepared_log_directory(path: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(path)
        .map_err(|error| format!("the log directory was not made: {}", error.kind()))?;
    // The metadata of the object itself: a symbolic link is refused.
    let metadata = path
        .symlink_metadata()
        .map_err(|error| format!("the log directory cannot be examined: {}", error.kind()))?;
    if !metadata.is_dir() {
        return Err("the object at the path of the log directory is not a directory".to_owned());
    }
    if metadata.uid() != uid || metadata.mode() & 0o300 != 0o300 {
        return Err("this user does not own the log directory or cannot write to it".to_owned());
    }
    // A different user who can write in the directory can replace the log
    // file with a symbolic link that the service manager follows.
    if metadata.mode() & 0o022 != 0 {
        return Err("a different user can write to the log directory".to_owned());
    }
    Ok(())
}

/// The service host of a test that set none: it has no agent executable
/// and refuses each change, so a test cannot reach the service manager or
/// the service definitions of the developer.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RefusingServiceHost;

#[cfg(test)]
impl RefusingServiceHost {
    fn refusal(step: &'static str) -> ServiceFailure {
        ServiceFailure {
            step,
            detail: "the test set no service host".to_owned(),
        }
    }
}

#[cfg(test)]
impl ServiceHost for RefusingServiceHost {
    fn agent_program(&self) -> Result<PathBuf, ProgramProblem> {
        Err(ProgramProblem::NotFound)
    }

    fn definition_exists(&self, _path: &Path) -> bool {
        false
    }

    fn prepare_log_directory(&self, _path: &Path) -> Result<(), ServiceFailure> {
        Err(Self::refusal("log_directory"))
    }

    fn write_definition(&self, _path: &Path, _text: &str) -> Result<(), ServiceFailure> {
        Err(Self::refusal("write_definition"))
    }

    fn remove_definition(&self, _path: &Path) -> Result<(), ServiceFailure> {
        Err(Self::refusal("remove_definition"))
    }

    fn load(&self, _uid: u32, _path: &Path) -> Result<(), ServiceFailure> {
        Err(Self::refusal("load"))
    }

    fn unload(&self, _uid: u32, _label: &str) -> Result<(), ServiceFailure> {
        Err(Self::refusal("unload"))
    }

    fn is_loaded(&self, _uid: u32, _label: &str) -> Result<bool, ServiceFailure> {
        Err(Self::refusal("query"))
    }

    fn pause(&self, _interval: std::time::Duration) {}
}

/// The Trash of a test that set no Trash directory: it moves nothing, so
/// a test cannot move a file to the Trash of the developer.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RefusingTrash;

#[cfg(test)]
impl TrashBackend for RefusingTrash {
    fn move_to_trash(
        &self,
        _request: &svalnir_agent::executor::fs::TrashRequest<'_>,
    ) -> svalnir_agent::executor::fs::TrashReply {
        svalnir_agent::executor::fs::TrashReply::Failed(
            svalnir_agent::executor::fs::TrashFailure::Unsupported,
        )
    }
}

/// The host effects of one invocation.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seams {
    #[cfg(test)]
    pub(crate) test: TestSeams,
}

impl Seams {
    /// The Trash operation of the filesystem executor.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn trash_backend(&self) -> Box<dyn TrashBackend> {
        // A test build never has the Trash of the system.
        #[cfg(test)]
        {
            if self.test.trash_gives_no_result {
                return Box::new(crate::test_support::SilentTrash);
            }
            match &self.test.trash_directory {
                Some(directory) => {
                    Box::new(crate::test_support::DirectoryTrash::new(directory.clone()))
                }
                None => Box::new(RefusingTrash),
            }
        }
        #[cfg(not(test))]
        {
            Box::new(SystemTrash)
        }
    }

    /// Applies the change of the process reading that a test set. A
    /// build that is not a test changes nothing.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn edit_process_reading(
        &self,
        snapshot: &mut svalnir_agent::platform::process::ProcessSnapshot,
    ) {
        #[cfg(test)]
        if let Some(ProcessReading(edit)) = &self.test.process_reading {
            edit(snapshot);
        }
        #[cfg(not(test))]
        let _ = snapshot;
    }

    /// Applies the change of the session report of `processes stop` that a
    /// test set. A build that is not a test changes nothing.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn edit_session_reading(&self, report: &mut svalnir_core::session::SessionReport) {
        #[cfg(test)]
        if let Some(SessionReading(edit)) = &self.test.session_reading {
            edit(report);
        }
        #[cfg(not(test))]
        let _ = report;
    }

    /// The session record of the agent `agent` of `kind`: the record of a
    /// test, or the record below `home`.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn session_record(
        &self,
        home: Option<&Path>,
        kind: svalnir_core::session::AgentKind,
        agent: svalnir_core::session::ProcessKey,
    ) -> svalnir_core::session::RecordReading {
        #[cfg(test)]
        if let Some(SessionRecordReading(read)) = &self.test.session_record {
            return read(agent);
        }
        #[cfg(unix)]
        {
            svalnir_agent::platform::process::read_session_record(home, kind, agent)
        }
        #[cfg(not(unix))]
        {
            let _ = (home, kind, agent);
            svalnir_core::session::RecordReading::NoSource
        }
    }

    /// The identity that a problem report redacts: the home directory,
    /// the account names, and the host names of this process, or the
    /// fixture identity of a test.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn host_identity(&self) -> svalnir_agent::client::report::HostIdentity {
        #[cfg(test)]
        {
            if let Some(identity) = &self.test.host_identity {
                return identity.clone();
            }
        }
        svalnir_agent::client::report::HostIdentity::of_process()
    }

    /// The service host.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn service_host(&self) -> Arc<dyn ServiceHost> {
        // A test build never has the service host of the system.
        #[cfg(test)]
        {
            match &self.test.service_host {
                Some(host) => Arc::clone(host),
                None => Arc::new(RefusingServiceHost),
            }
        }
        #[cfg(not(test))]
        {
            Arc::new(SystemServiceHost)
        }
    }

    /// The rule registry.
    ///
    /// A released build has the registry of the build, in which each
    /// layout of each rule has the lifecycle state of its declaration. A
    /// test can give a different state for a fixture.
    ///
    /// # Errors
    ///
    /// Returns a [`RegistryError`] when a declaration is not complete.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn rule_registry(&self) -> Result<ReviewedRules, RegistryError> {
        #[cfg(all(test, debug_assertions))]
        {
            let registry: Option<ReviewedRules> = match &self.test.rule_lifecycle {
                Some(lifecycle) => Some(ReviewedRules::with_fixture_lifecycle(lifecycle)?),
                None => None,
            };
            if let Some(directory) = &self.test.owner_executables {
                let registry: ReviewedRules = match registry {
                    Some(registry) => registry,
                    None => ReviewedRules::new()?,
                };
                return registry.with_owner_fixture_executables(directory);
            }
            if let Some(registry) = registry {
                return Ok(registry);
            }
        }
        ReviewedRules::new()
    }

    /// The clock and the process evidence of a rule discovery, and of the
    /// fresh activity check before a step of an eviction.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn discovery_environment(&self) -> SharedEnvironment {
        // A test build never reads the process table of the host.
        #[cfg(test)]
        {
            match &self.test.discovery_environment {
                Some(environment) => Arc::clone(&environment.0),
                None => Arc::new(crate::test_support::NoEvidence),
            }
        }
        #[cfg(not(test))]
        {
            Arc::new(svalnir_agent::rules::SourceEnvironment(
                svalnir_agent::platform::process::DarwinProcessSource::new(),
            ))
        }
    }

    /// The wall-clock time now, for `history prune`.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn wall_now(&self) -> svalnir_core::time::WallTime {
        let now: std::time::SystemTime = std::time::SystemTime::now();
        #[cfg(test)]
        let now: std::time::SystemTime = self
            .test
            .wall_offset
            .and_then(|offset| now.checked_add(offset))
            .unwrap_or(now);
        svalnir_core::time::WallTime::try_from(now)
            .unwrap_or(svalnir_core::time::WallTime::UNIX_EPOCH)
    }

    /// The path of the executable of this process. `None` when the system
    /// does not give it.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn own_executable(&self) -> Option<PathBuf> {
        #[cfg(test)]
        {
            self.test.own_executable.clone()
        }
        #[cfg(not(test))]
        {
            std::env::current_exe().ok()
        }
    }

    /// The available capacity of the startup data volume now, and the
    /// identity of that volume, for `clean plan --until-available`. `None`
    /// when the volume or its available capacity cannot be read.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the value of the test"
        )
    )]
    pub(crate) fn available_capacity(
        &self,
        host: &crate::host::Host,
    ) -> Option<(svalnir_core::quantity::Bytes, svalnir_core::id::VolumeId)> {
        #[cfg(test)]
        {
            let _ = host;
            self.test.available_capacity.clone()
        }
        #[cfg(not(test))]
        {
            let mounted = crate::host::Host::startup_data_volume().ok()?;
            let capacity = svalnir_agent::platform::volume::collect_capacity(
                host.context(),
                &mounted.identity,
            )
            .ok()?;
            let available = *capacity.available.value()?;
            Some((available, mounted.identity.volume_id))
        }
    }

    /// The tools of the list of the local snapshots of `report`. A test
    /// build runs no tool of the host: each tool gives no list.
    #[expect(
        clippy::unused_self,
        reason = "the tools do not depend on the seams of a test"
    )]
    pub(crate) fn snapshot_tools(
        &self,
    ) -> &'static dyn svalnir_agent::capacity::snapshots::SnapshotTools {
        #[cfg(test)]
        {
            &svalnir_agent::capacity::snapshots::NoSnapshotTools
        }
        #[cfg(not(test))]
        {
            &svalnir_agent::capacity::snapshots::SystemSnapshotTools
        }
    }

    /// The Full Disk Access state of this process for the consent gate of a
    /// scan.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the value of the test"
        )
    )]
    pub(crate) fn full_disk_access(&self) -> svalnir_agent::scan::FullDiskAccess {
        #[cfg(test)]
        {
            self.test
                .full_disk_access
                .unwrap_or(svalnir_agent::scan::FullDiskAccess::NotGranted)
        }
        #[cfg(not(test))]
        {
            svalnir_agent::capability::full_disk_access()
        }
    }

    /// The source of the account record of the effective user, for the
    /// `HOME` check of a command that changes state.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn account_source(&self) -> Box<dyn AccountSource> {
        #[cfg(test)]
        {
            Box::new(TestAccount(self.test.account_home.clone()))
        }
        #[cfg(not(test))]
        {
            svalnir_agent::platform::account::process_account_source()
        }
    }

    /// Whether a question can be asked: the standard input and the
    /// standard error stream are terminals. A test with answers is
    /// interactive.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn interactive(&self) -> bool {
        #[cfg(test)]
        {
            self.test.answers.is_some()
        }
        #[cfg(not(test))]
        {
            terminal_is_interactive()
        }
    }

    /// Asks the user to approve an action. The question goes to `stderr`,
    /// so machine output on stdout stays clean. Only the answers `y` and
    /// `yes` approve.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "a test build reads the values of the test"
        )
    )]
    pub(crate) fn confirm(&self, stderr: &mut dyn Write, question: &str) -> Confirmation {
        #[cfg(test)]
        {
            let Some(answers) = &self.test.answers else {
                return Confirmation::NotInteractive;
            };
            drop(write!(stderr, "{question} [y/N] "));
            if let Some(action) = &self.test.while_asked {
                (action.0)();
            }
            let answer: Option<String> = answers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front();
            interpret(answer.as_deref())
        }
        #[cfg(not(test))]
        {
            if !terminal_is_interactive() {
                return Confirmation::NotInteractive;
            }
            if write!(stderr, "{question} [y/N] ")
                .and_then(|()| stderr.flush())
                .is_err()
            {
                return Confirmation::NotInteractive;
            }
            let mut line: String = String::new();
            match std::io::stdin().read_line(&mut line) {
                Ok(_) => interpret(Some(&line)),
                Err(_) => Confirmation::Declined,
            }
        }
    }
}

/// Reads an answer. Text other than `y` or `yes` does not approve.
fn interpret(answer: Option<&str>) -> Confirmation {
    match answer.map(|text| text.trim().to_ascii_lowercase()) {
        Some(text) if text == "y" || text == "yes" => Confirmation::Approved,
        _ => Confirmation::Declined,
    }
}

/// Whether the standard input and the standard error stream are terminals.
#[cfg(not(test))]
fn terminal_is_interactive() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use super::{
        Confirmation, ProgramProblem, RefusingServiceHost, Seams, ServiceHost as _, ServiceRun,
        disabled_in_listing, examined_agent_program, interpret, run_state_in_listing,
    };

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
    }

    /// A directory with a `svalnir` file and a `svalnir-agent` file.
    fn programs(directory: &Path) -> (PathBuf, PathBuf) {
        std::fs::create_dir_all(directory).expect("directory");
        set_mode(directory, 0o755);
        let own: PathBuf = directory.join("svalnir");
        let agent: PathBuf = directory.join("svalnir-agent");
        for path in [&own, &agent] {
            std::fs::write(path, b"#!/bin/sh\n").expect("file");
            set_mode(path, 0o755);
        }
        (own, agent)
    }

    fn uid_of(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        path.metadata().expect("metadata").uid()
    }

    #[test]
    fn the_agent_program_is_the_examined_file_beside_this_executable() {
        let directory = crate::test_support::TempDirectory::new();
        let (own, agent) = programs(&directory.path().join("bin"));
        let uid: u32 = uid_of(&own);
        assert_eq!(
            examined_agent_program(&own, uid),
            Ok(agent.canonicalize().expect("canonical"))
        );
        std::fs::remove_file(&agent).expect("remove");
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotFound)
        );
    }

    #[test]
    fn an_agent_program_that_a_different_user_can_change_is_refused() {
        let directory = crate::test_support::TempDirectory::new();
        let bin: PathBuf = directory.path().join("bin");
        let (own, agent) = programs(&bin);
        let uid: u32 = uid_of(&own);

        // Each user can write the file.
        set_mode(&agent, 0o757);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotTrusted)
        );
        // The group can write the file.
        set_mode(&agent, 0o775);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotTrusted)
        );
        set_mode(&agent, 0o755);

        // Each user can write the directory, so each user can replace the
        // file.
        set_mode(&bin, 0o777);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotTrusted)
        );
        set_mode(&bin, 0o755);

        // Each user can write a directory above, so each user can put a
        // different directory in the place of the examined one.
        set_mode(directory.path(), 0o777);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotTrusted)
        );
        // With the sticky bit, only the owner can rename the entry.
        set_mode(directory.path(), 0o1777);
        assert!(examined_agent_program(&own, uid).is_ok());
        set_mode(directory.path(), 0o755);

        // The owner is a different user.
        assert_eq!(
            examined_agent_program(&own, uid.wrapping_add(1).max(1)),
            Err(ProgramProblem::NotTrusted)
        );

        // A file that the owner cannot execute is not a program.
        set_mode(&agent, 0o644);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotFound)
        );
    }

    #[test]
    fn the_listings_of_the_service_manager_are_read() {
        let disabled = "disabled services = {\n\t\"com.apple.x\" => enabled\n\t\"dev.po4yka.svalnir.agent\" => disabled\n}\n";
        assert!(disabled_in_listing(disabled, "dev.po4yka.svalnir.agent"));
        assert!(!disabled_in_listing(disabled, "com.apple.x"));
        assert!(!disabled_in_listing(disabled, "dev.po4yka.svalnir"));
        assert!(disabled_in_listing(
            "\t\"dev.po4yka.svalnir.agent\" => true\n",
            "dev.po4yka.svalnir.agent"
        ));
        let running = "gui/501/dev.po4yka.svalnir.agent = {\n\tactive count = 1\n\tstate = running\n\tpid = 812\n}\n";
        assert_eq!(run_state_in_listing(running), Some(ServiceRun::Running));
        let stopped = "gui/501/dev.po4yka.svalnir.agent = {\n\tstate = not running\n\tlast exit code = 78: EX_CONFIG\n}\n";
        assert_eq!(run_state_in_listing(stopped), Some(ServiceRun::NotRunning));
        assert_eq!(run_state_in_listing("no state\n"), None);
    }

    #[test]
    fn a_translocated_agent_program_is_refused() {
        let directory = crate::test_support::TempDirectory::new();
        let (own, _) = programs(
            &directory
                .path()
                .join("AppTranslocation/0A1B/d/Svalnir.app/Contents/MacOS"),
        );
        let uid: u32 = uid_of(&own);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::Translocated)
        );
    }

    /// An agent program with the quarantine attribute and no approval of
    /// the user is refused; an approved one is accepted.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_quarantined_agent_program_is_refused() {
        use std::os::unix::ffi::OsStrExt as _;
        let directory = crate::test_support::TempDirectory::new();
        let (own, agent) = programs(&directory.path().join("bin"));
        let uid: u32 = uid_of(&own);
        let name = std::ffi::CString::new(agent.as_os_str().as_bytes()).expect("name");
        let set = |value: &[u8]| {
            // SAFETY: the strings are NUL-terminated and outlive the call;
            // `value` is readable for its length.
            let status: i32 = unsafe {
                libc::setxattr(
                    name.as_ptr(),
                    c"com.apple.quarantine".as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                    libc::XATTR_NOFOLLOW,
                )
            };
            assert_eq!(status, 0);
        };
        set(b"0081;675a1b2c;Safari;");
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::Quarantined)
        );
        set(b"00c1;675a1b2c;Safari;");
        assert!(examined_agent_program(&own, uid).is_ok());
    }

    #[test]
    fn a_link_to_an_agent_program_is_examined_at_its_destination() {
        let directory = crate::test_support::TempDirectory::new();
        let (_, real_agent) = programs(&directory.path().join("real"));
        let (own, agent) = programs(&directory.path().join("bin"));
        let uid: u32 = uid_of(&own);
        std::fs::remove_file(&agent).expect("remove");
        std::os::unix::fs::symlink(&real_agent, &agent).expect("link");

        // The result names the destination, not the link.
        assert_eq!(
            examined_agent_program(&own, uid),
            Ok(real_agent.canonicalize().expect("canonical"))
        );
        // The directory of the destination decides, not that of the link.
        set_mode(&directory.path().join("real"), 0o777);
        assert_eq!(
            examined_agent_program(&own, uid),
            Err(ProgramProblem::NotTrusted)
        );
        set_mode(&directory.path().join("real"), 0o755);
    }

    #[test]
    fn a_test_with_no_seam_has_no_host_effect() {
        let seams = Seams::default();
        let host = seams.service_host();
        assert_eq!(host.agent_program(), Err(ProgramProblem::NotFound));
        assert!(host.load(501, Path::new("/nonexistent")).is_err());
        assert!(host.unload(501, "dev.po4yka.svalnir.agent").is_err());
        assert!(
            host.write_definition(Path::new("/nonexistent"), "")
                .is_err()
        );
        assert!(host.remove_definition(Path::new("/nonexistent")).is_err());
        assert!(!RefusingServiceHost.definition_exists(Path::new("/")));
        assert_eq!(format!("{:?}", seams.trash_backend()), "RefusingTrash");
    }

    #[test]
    fn only_an_explicit_yes_approves() {
        assert_eq!(interpret(Some("y\n")), Confirmation::Approved);
        assert_eq!(interpret(Some(" YES ")), Confirmation::Approved);
        for answer in [Some(""), Some("n"), Some("yep"), Some("\n"), None] {
            assert_eq!(interpret(answer), Confirmation::Declined, "{answer:?}");
        }
    }
}

#[cfg(test)]
mod log_directory_tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use super::prepared_log_directory;

    fn uid_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().uid()
    }

    #[test]
    fn an_absent_log_directory_is_made_for_its_owner_only() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Library/Logs/Svalnir");
        let uid: u32 = uid_of(root.path());
        prepared_log_directory(&path, uid).unwrap();
        let mode: u32 = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // A second call keeps the directory and its content.
        std::fs::write(path.join("agent.log"), b"kept").unwrap();
        prepared_log_directory(&path, uid).unwrap();
        assert_eq!(std::fs::read(path.join("agent.log")).unwrap(), b"kept");
    }

    #[test]
    fn a_log_directory_that_is_not_writable_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let uid: u32 = uid_of(root.path());
        let path = root.path().join("Svalnir");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
        let refused = prepared_log_directory(&path, uid).unwrap_err();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(refused.contains("cannot write"), "{refused}");
        // A directory that the group or each user can write is refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o770)).unwrap();
        let shared = prepared_log_directory(&path, uid).unwrap_err();
        assert!(shared.contains("different user can write"), "{shared}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A directory of a different owner is refused.
        let other = prepared_log_directory(&path, uid.wrapping_add(1)).unwrap_err();
        assert!(other.contains("does not own"), "{other}");
    }

    #[test]
    fn a_file_or_a_symbolic_link_at_the_log_path_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let uid: u32 = uid_of(root.path());
        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(prepared_log_directory(&file, uid).is_err());
        let target = root.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let refused = prepared_log_directory(&link, uid).unwrap_err();
        assert!(refused.contains("not a directory"), "{refused}");
    }

    #[test]
    fn a_log_directory_below_a_parent_that_is_not_writable_is_not_made() {
        let root = tempfile::tempdir().unwrap();
        let uid: u32 = uid_of(root.path());
        let parent = root.path().join("Logs");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
        let refused = prepared_log_directory(&parent.join("Svalnir"), uid);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let refused = refused.unwrap_err();
        assert!(refused.contains("was not made"), "{refused}");
    }
}

#[cfg(test)]
mod removed_directory_tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::removed_directory;

    #[test]
    fn a_directory_of_this_user_is_removed_and_a_link_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let uid: u32 = root.path().metadata().unwrap().uid();
        let state = root.path().join("state");
        std::fs::create_dir_all(state.join("plans")).unwrap();
        std::fs::write(state.join("operations.sqlite"), b"journal").unwrap();
        // A link inside the directory is removed, not followed.
        let outside = root.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        std::os::unix::fs::symlink(&outside, state.join("link")).unwrap();
        removed_directory(&state, uid).unwrap();
        assert!(!state.exists());
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
        // An absent directory is not an error.
        removed_directory(&state, uid).unwrap();
        // A symbolic link at the path is refused and stays.
        let link = root.path().join("state-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(removed_directory(&link, uid).is_err());
        assert!(outside.join("kept").exists());
        // A directory of a different owner is refused.
        assert!(removed_directory(&outside, uid.wrapping_add(1)).is_err());
        assert!(outside.exists());
    }
}
