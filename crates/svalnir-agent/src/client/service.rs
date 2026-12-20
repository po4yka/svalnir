use std::fmt::Debug;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::runtime::launch_agent::{
    LAUNCH_AGENT_LABEL, LaunchAgentDefinition, LaunchAgentError, render,
};
use svalnir_core::policy::CONTROL_PLANE_BUNDLE_IDENTIFIER;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceFailure {
    pub step: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramProblem {
    NotFound,
    NotTrusted,
    Translocated,
    Quarantined,
}

pub fn disabled_in_listing(text: &str, label: &str) -> bool {
    let quoted: String = format!("\"{label}\"");
    text.lines().any(|line| {
        line.trim()
            .strip_prefix(quoted.as_str())
            .and_then(|rest| rest.trim().strip_prefix("=>"))
            .is_some_and(|value| matches!(value.trim(), "disabled" | "true"))
    })
}

pub fn run_state_in_listing(text: &str) -> Option<ServiceRun> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRun {
    Absent,
    Running,
    NotRunning,
}

pub fn examined_agent_program(own: &Path, uid: u32) -> Result<PathBuf, ProgramProblem> {
    use std::os::unix::fs::MetadataExt as _;

    const WRITE_BY_OTHERS: u32 = 0o022;
    const WRITE_BY_EACH_USER: u32 = 0o002;
    const STICKY: u32 = 0o1000;
    const EXECUTE_BY_OWNER: u32 = 0o100;

    let own: PathBuf = own.canonicalize().map_err(|_| ProgramProblem::NotFound)?;
    let beside: PathBuf = own
        .parent()
        .ok_or(ProgramProblem::NotFound)?
        .join(AGENT_PROGRAM_NAME);
    let program: PathBuf = beside
        .canonicalize()
        .map_err(|_| ProgramProblem::NotFound)?;
    if crate::client::link::is_translocated(&program) {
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
    } else if crate::client::link::quarantine_blocks(&program) {
        Err(ProgramProblem::Quarantined)
    } else {
        Ok(program)
    }
}

pub trait ServiceHost: Debug + Send + Sync {
    fn agent_program(&self) -> Result<PathBuf, ProgramProblem>;
    fn definition_exists(&self, path: &Path) -> bool;
    fn prepare_log_directory(&self, path: &Path) -> Result<(), ServiceFailure>;
    fn write_definition(&self, path: &Path, text: &str) -> Result<(), ServiceFailure>;
    fn remove_definition(&self, path: &Path) -> Result<(), ServiceFailure>;
    fn load(&self, uid: u32, path: &Path) -> Result<(), ServiceFailure>;
    fn unload(&self, uid: u32, label: &str) -> Result<(), ServiceFailure>;
    fn is_loaded(&self, uid: u32, label: &str) -> Result<bool, ServiceFailure>;
    fn pause(&self, interval: std::time::Duration);
    fn start_stopped(
        &self,
        _uid: u32,
        _path: &Path,
        _program: &Path,
    ) -> Result<(), ServiceFailure> {
        Err(ServiceFailure {
            step: "kickstart",
            detail: "The host cannot start a stopped service.".to_owned(),
        })
    }
    fn is_disabled(&self, uid: u32, label: &str) -> Option<bool> {
        let _ = (uid, label);
        None
    }
    fn run_state(&self, uid: u32, label: &str) -> Option<ServiceRun> {
        let _ = (uid, label);
        None
    }
    fn client_processes(&self, uid: u32) -> Result<Vec<u32>, ServiceFailure> {
        let _ = uid;
        Err(ServiceFailure {
            step: "client_processes",
            detail: "this service host cannot read the process table".to_owned(),
        })
    }
    fn remove_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
        let _ = path;
        Err(ServiceFailure {
            step: "remove_directory",
            detail: "this service host removes no directory".to_owned(),
        })
    }
}

#[cfg(not(test))]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemServiceHost;

#[cfg(not(test))]
const LAUNCHCTL: &str = "/bin/launchctl";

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
        examined_agent_program(&own, crate::observe::current_uid().get())
    }

    fn definition_exists(&self, path: &Path) -> bool {
        path.symlink_metadata().is_ok()
    }

    fn prepare_log_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
        prepared_log_directory(path, crate::observe::current_uid().get()).map_err(|detail| {
            ServiceFailure {
                step: "log_directory",
                detail,
            }
        })
    }

    fn write_definition(&self, path: &Path, text: &str) -> Result<(), ServiceFailure> {
        write_plist(path, text, true)
    }

    fn start_stopped(&self, uid: u32, path: &Path, program: &Path) -> Result<(), ServiceFailure> {
        let target = format!("gui/{uid}/{LAUNCH_AGENT_LABEL}");
        let failure = ServiceFailure {
            step: "kickstart",
            detail: "The stopped service could not be verified or started. Check the installation and Login Items in System Settings.".to_owned(),
        };
        let Some((Some(0), listing)) = Self::launchctl_output(&["print".as_ref(), target.as_ref()])
        else {
            return Err(failure);
        };
        if !stopped_service_matches(&listing, path, program) {
            return Err(failure);
        }
        let status =
            Self::launchctl(&["kickstart".as_ref(), target.as_ref()]).map_err(|detail| {
                ServiceFailure {
                    step: "kickstart",
                    detail,
                }
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(failure)
        }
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
        use crate::platform::process::{DarwinProcessSource, ProcessSource as _};

        let source = DarwinProcessSource::new();
        let pids = source.list_pids().map_err(|error| ServiceFailure {
            step: "client_processes",
            detail: format!("the process table cannot be read: {error:?}"),
        })?;
        let mut found: Vec<u32> = Vec::new();
        for pid in pids {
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
        removed_directory(path, crate::observe::current_uid().get()).map_err(|detail| {
            ServiceFailure {
                step: "remove_directory",
                detail,
            }
        })
    }
}

#[cfg(not(test))]
const CLIENT_PROGRAM_NAME: &str = "svalnir-gui";

pub fn removed_directory(path: &Path, uid: u32) -> Result<(), String> {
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
    std::fs::remove_dir_all(path)
        .map_err(|error| format!("the directory was not removed completely: {}", error.kind()))
}

pub fn prepared_log_directory(path: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(path)
        .map_err(|error| format!("the log directory was not made: {}", error.kind()))?;
    let metadata = path
        .symlink_metadata()
        .map_err(|error| format!("the log directory cannot be examined: {}", error.kind()))?;
    if !metadata.is_dir() {
        return Err("the object at the path of the log directory is not a directory".to_owned());
    }
    if metadata.uid() != uid || metadata.mode() & 0o300 != 0o300 {
        return Err("this user does not own the log directory or cannot write to it".to_owned());
    }
    if metadata.mode() & 0o022 != 0 {
        return Err("a different user can write to the log directory".to_owned());
    }
    Ok(())
}

pub fn definition_text(
    program: &Path,
    directory: &Path,
    log: &Path,
) -> Result<String, LaunchAgentError> {
    render(&LaunchAgentDefinition {
        program: program.to_owned(),
        state_directory: directory.to_owned(),
        config: None,
        log: log.to_owned(),
        associated_bundle_identifier: super::link::in_application_bundle(program)
            .then(|| CONTROL_PLANE_BUNDLE_IDENTIFIER.to_owned()),
    })
}

pub fn register(
    host: &dyn ServiceHost,
    uid: u32,
    definition: &Path,
    text: &str,
) -> Result<Option<ServiceRun>, ServiceFailure> {
    const INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
    host.write_definition(definition, text)?;
    host.unload(uid, LAUNCH_AGENT_LABEL)?;
    for query in 0..50 {
        if query > 0 {
            host.pause(INTERVAL);
        }
        if !host.is_loaded(uid, LAUNCH_AGENT_LABEL)? {
            host.load(uid, definition)?;
            return Ok(wait_for_run(host, uid));
        }
    }
    Err(ServiceFailure {
        step: "service_unload_timeout",
        detail: "The previous service did not unload in 5 s. The new definition is on disk and can load at the next login.".to_owned(),
    })
}

fn stopped_service_matches(listing: &str, path: &Path, program: &Path) -> bool {
    let value = |key: &str| {
        listing
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
    };
    run_state_in_listing(listing) == Some(ServiceRun::NotRunning)
        && value("path = ").is_some_and(|v| Path::new(v) == path)
        && value("program = ").is_some_and(|v| Path::new(v) == program)
}

fn wait_for_run(host: &dyn ServiceHost, uid: u32) -> Option<ServiceRun> {
    for attempt in 0..20 {
        if attempt > 0 {
            host.pause(std::time::Duration::from_millis(100));
        }
        let state = host.run_state(uid, LAUNCH_AGENT_LABEL);
        if state != Some(ServiceRun::NotRunning) {
            return state;
        }
    }
    Some(ServiceRun::NotRunning)
}

fn write_plist(path: &Path, text: &str, replace: bool) -> Result<(), ServiceFailure> {
    let failure = |error: &std::io::Error| ServiceFailure {
        step: "write_definition",
        detail: format!("the definition file was not written: {}", error.kind()),
    };
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).map_err(|error| failure(&error))?;
    }
    let mut temporary: std::ffi::OsString = path.as_os_str().to_owned();
    temporary.push(super::new_id(".svalnir-"));
    let temporary: PathBuf = PathBuf::from(temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&temporary).map_err(|error| failure(&error))?;
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(error) = written {
        drop(std::fs::remove_file(&temporary));
        return Err(failure(&error));
    }
    if !replace {
        let result = std::fs::hard_link(&temporary, path).map_err(|error| failure(&error));
        drop(std::fs::remove_file(&temporary));
        return result;
    }
    std::fs::rename(&temporary, path).map_err(|error| {
        drop(std::fs::remove_file(&temporary));
        failure(&error)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinitionState {
    Missing,
    Managed,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub definition: DefinitionState,
    pub run: Option<ServiceRun>,
    pub disabled: Option<bool>,
    pub program: Result<PathBuf, ProgramProblem>,
    pub coordinator: super::AgentPresence,
}

impl ServiceStatus {
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.definition == DefinitionState::Managed
            && self.run == Some(ServiceRun::Running)
            && self.disabled == Some(false)
            && self.coordinator == super::AgentPresence::Agent
    }

    #[must_use]
    pub fn can_start(&self) -> bool {
        self.program.is_ok()
            && self.disabled == Some(false)
            && self.coordinator == super::AgentPresence::Absent
            && matches!(
                (self.definition, self.run),
                (
                    DefinitionState::Managed,
                    Some(ServiceRun::Absent | ServiceRun::NotRunning)
                ) | (DefinitionState::Missing, Some(ServiceRun::Absent))
            )
    }
}

fn definition_state(path: &Path, expected: Option<&str>, uid: u32) -> DefinitionState {
    use std::os::unix::fs::MetadataExt as _;
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DefinitionState::Missing,
        Ok(meta)
            if meta.is_file()
                && meta.uid() == uid
                && meta.mode() & 0o022 == 0
                && expected.is_some_and(|text| {
                    meta.len() == text.len() as u64
                        && std::fs::read_to_string(path).is_ok_and(|actual| actual == text)
                }) =>
        {
            DefinitionState::Managed
        }
        _ => DefinitionState::Unverified,
    }
}

fn definition_path(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents")
        .join(crate::runtime::launch_agent::LAUNCH_AGENT_FILE_NAME)
}

pub fn service_status(
    host: &dyn ServiceHost,
    home: &Path,
    directory: &Path,
    uid: u32,
) -> ServiceStatus {
    let program = host.agent_program();
    let log = crate::runtime::launch_agent::agent_log_path(home);
    let text = program
        .as_ref()
        .ok()
        .and_then(|program| definition_text(program, directory, &log).ok());
    ServiceStatus {
        definition: definition_state(&definition_path(home), text.as_deref(), uid),
        run: host.run_state(uid, LAUNCH_AGENT_LABEL),
        disabled: host.is_disabled(uid, LAUNCH_AGENT_LABEL),
        program,
        coordinator: super::agent_presence(&crate::runtime::journal_path(directory)),
    }
}

fn safe_directory(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match path.symlink_metadata() {
        Ok(meta) => meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

pub fn install_or_repair(
    host: &dyn ServiceHost,
    home: &Path,
    directory: &Path,
    uid: u32,
    expected: &ServiceStatus,
) -> Result<Option<ServiceRun>, ServiceFailure> {
    use std::os::unix::fs::MetadataExt as _;
    let changed = || ServiceFailure {
        step: "service_changed",
        detail: "The service is unavailable or changed. Check its status again.".to_owned(),
    };
    if uid == 0 || !expected.can_start() || &service_status(host, home, directory, uid) != expected
    {
        return Err(changed());
    }
    let program = expected.program.as_ref().map_err(|_| changed())?;
    let path = definition_path(home);
    let log = crate::runtime::launch_agent::agent_log_path(home);
    let text = definition_text(program, directory, &log).map_err(|_| changed())?;
    let logs = log.parent().ok_or_else(changed)?;
    if ![
        home.join("Library"),
        home.join("Library/LaunchAgents"),
        home.join("Library/Logs"),
        logs.to_owned(),
    ]
    .iter()
    .all(|path| safe_directory(path, uid))
    {
        return Err(ServiceFailure{
            step: "unsafe_directory",
            detail: "The service or log folder is a link, has a different owner, or permits other users to write.".to_owned(),
        });
    }
    host.prepare_log_directory(logs)?;
    let safe_log = match log.symlink_metadata() {
        Ok(meta) => {
            meta.is_file() && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o022 == 0
        }
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    };
    if !safe_log {
        return Err(ServiceFailure {
            step: "unsafe_log",
            detail: "The log path is not a private regular file of this user.".to_owned(),
        });
    }
    super::create_state_directory(directory).map_err(|_| ServiceFailure {
        step: "state_directory",
        detail: "A private state folder is required.".to_owned(),
    })?;
    if &service_status(host, home, directory, uid) != expected {
        return Err(changed());
    }
    if expected.definition == DefinitionState::Missing {
        write_plist(&path, &text, false)?;
    }
    if definition_state(&path, Some(&text), uid) != DefinitionState::Managed {
        return Err(changed());
    }
    match expected.run {
        Some(ServiceRun::Absent) => host.load(uid, &path)?,
        Some(ServiceRun::NotRunning) => host.start_stopped(uid, &path, program)?,
        _ => return Err(changed()),
    }
    Ok(wait_for_run(host, uid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct Host {
        state: Mutex<ServiceRun>,
        disabled: AtomicBool,
    }

    impl ServiceHost for Host {
        fn agent_program(&self) -> Result<PathBuf, ProgramProblem> {
            Ok(PathBuf::from("/fixture/svalnir-agent"))
        }
        fn definition_exists(&self, path: &Path) -> bool {
            path.exists()
        }
        fn prepare_log_directory(&self, path: &Path) -> Result<(), ServiceFailure> {
            prepared_log_directory(path, crate::observe::current_uid().get()).unwrap();
            Ok(())
        }
        fn write_definition(&self, _: &Path, _: &str) -> Result<(), ServiceFailure> {
            panic!("must never replace")
        }
        fn remove_definition(&self, _: &Path) -> Result<(), ServiceFailure> {
            panic!("must never remove")
        }
        fn unload(&self, _: u32, _: &str) -> Result<(), ServiceFailure> {
            panic!("must never unload")
        }
        fn load(&self, _: u32, path: &Path) -> Result<(), ServiceFailure> {
            assert!(path.is_file());
            let mut state = self.state.lock().unwrap();
            assert_eq!(*state, ServiceRun::Absent);
            *state = ServiceRun::Running;
            Ok(())
        }
        fn start_stopped(&self, _: u32, _: &Path, _: &Path) -> Result<(), ServiceFailure> {
            let mut state = self.state.lock().unwrap();
            assert_eq!(*state, ServiceRun::NotRunning);
            *state = ServiceRun::Running;
            Ok(())
        }
        fn is_loaded(&self, _: u32, _: &str) -> Result<bool, ServiceFailure> {
            Ok(*self.state.lock().unwrap() != ServiceRun::Absent)
        }
        fn pause(&self, _: std::time::Duration) {}
        fn is_disabled(&self, _: u32, _: &str) -> Option<bool> {
            Some(self.disabled.load(Ordering::Relaxed))
        }
        fn run_state(&self, _: u32, _: &str) -> Option<ServiceRun> {
            Some(*self.state.lock().unwrap())
        }
    }

    #[test]
    fn install_and_repair_never_replace_or_unload_a_service() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let state = home.join("private");
        let uid = crate::observe::current_uid().get();
        let host = Host {
            state: Mutex::new(ServiceRun::Absent),
            disabled: AtomicBool::new(false),
        };
        let status = || service_status(&host, home, &state, uid);
        let start =
            |snapshot: &ServiceStatus| install_or_repair(&host, home, &state, uid, snapshot);
        let initial = status();
        assert!(initial.can_start());
        host.disabled.store(true, Ordering::Relaxed);
        assert!(start(&initial).is_err());
        assert!(!definition_path(home).exists());
        host.disabled.store(false, Ordering::Relaxed);
        let log = crate::runtime::launch_agent::agent_log_path(home);
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(home.join("unrelated"), &log).unwrap();
        assert!(start(&initial).is_err());
        assert!(!definition_path(home).exists());
        std::fs::remove_file(&log).unwrap();
        assert_eq!(start(&initial).unwrap(), Some(ServiceRun::Running));
        assert!(!status().healthy());
        assert!(!status().can_start());
        let path = definition_path(home);
        let definition = std::fs::read(&path).unwrap();
        for run in [ServiceRun::Absent, ServiceRun::NotRunning] {
            *host.state.lock().unwrap() = run;
            let snapshot = status();
            assert!(snapshot.can_start());
            assert_eq!(start(&snapshot).unwrap(), Some(ServiceRun::Running));
            assert_eq!(std::fs::read(&path).unwrap(), definition);
        }
        *host.state.lock().unwrap() = ServiceRun::Absent;
        let before = status();
        std::fs::write(&path, b"unrelated").unwrap();
        assert!(start(&before).is_err());
        assert!(start(&status()).is_err());
        assert!(write_plist(&path, "new", false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"unrelated");
    }

    #[test]
    fn a_stopped_job_must_match_both_the_plist_and_the_executable() {
        let check = |listing: &str| {
            stopped_service_matches(listing, Path::new("/agent.plist"), Path::new("/agent"))
        };
        let listing = "path = /agent.plist\nprogram = /agent\nstate = not running\n";
        assert!(check(listing));
        assert!(!check(&listing.replace("not running", "running")));
        assert!(!check(&listing.replace("/agent.plist", "/other.plist")));
        assert!(!check(
            &listing.replace("program = /agent", "program = /other")
        ));
        assert!(!check("state = not running"));
    }
}
