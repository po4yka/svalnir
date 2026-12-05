//! Tests of the checks, the native start, the supervision, the redaction,
//! and the measurement of the owner executor. Each test writes its scripts
//! and its scope in a temporary directory that it made, and signals only
//! the processes that it started; no test runs a real producer tool.

use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use svalnir_core::digest::ContentDigest;
use svalnir_core::process::Uid;
use svalnir_core::quantity::EntryCount;
use tempfile::TempDir;

use super::family::{process_lives, stop_recorded};
use super::measure::{ScopeLimits, measure_scope};
use super::model::code;
use super::native::{self, Responsibility, ResponsibilitySymbols};
use super::supervise::{self, Command, Ending, StopCell, Supervision};
use super::verify::{ExecutableKind, ExecutableProblem, examine_executable, examine_program};
use crate::executor::fs::Stop;
use crate::journal::{DescendantChange, OwnerProcess};
use crate::scan::{CancellationToken, WallScanClock};

fn user() -> Uid {
    // SAFETY: `geteuid` has no argument, cannot fail, and changes no state.
    Uid::new(unsafe { libc::geteuid() })
}

/// A temporary directory with no symbolic link in its path.
fn base() -> (TempDir, PathBuf) {
    let temp: TempDir = tempfile::tempdir().unwrap();
    let path: PathBuf = fs::canonicalize(temp.path()).unwrap();
    (temp, path)
}

fn script(directory: &Path, name: &str, body: &str) -> PathBuf {
    crate::rules::fixture::write_owner_script(directory, name, body).unwrap()
}

fn responsibility() -> Responsibility {
    Responsibility::resolve(&ResponsibilitySymbols::default()).unwrap()
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// Starts `/bin/sh SCRIPT ARGUMENTS` suspended, with `HOME` and a fixed
/// `PATH` only, in `home`.
fn start(script: &Path, home: &Path, arguments: &[&str]) -> Command {
    let mut argv: Vec<CString> = vec![c("/bin/sh"), c(script.to_str().unwrap())];
    argv.extend(arguments.iter().map(|argument| c(argument)));
    let environment: Vec<CString> = vec![
        c(&format!("HOME={}", home.display())),
        c("PATH=/usr/bin:/bin"),
    ];
    let Ok(started) = native::spawn_suspended(
        responsibility(),
        &c("/bin/sh"),
        &argv,
        &environment,
        &c(home.to_str().unwrap()),
    ) else {
        panic!("the start failed");
    };
    Command {
        pid: started.pid,
        started: native::start_time(started.pid).unwrap(),
        stdout: started.stdout,
        stderr: started.stderr,
    }
}

fn limits(deadline: Duration) -> Supervision {
    Supervision {
        deadline,
        stop_poll: Duration::from_millis(20),
        stop_grace: Duration::from_millis(500),
        max_tracked: crate::journal::MAX_OWNER_DESCENDANTS,
    }
}

fn no_stop() -> StopCell {
    Mutex::new(None)
}

/// Whether the process with the ID in the file `path` runs.
fn runs(path: &Path) -> bool {
    let pid: libc::pid_t = fs::read_to_string(path).unwrap().trim().parse().unwrap();
    // SAFETY: `kill` takes no pointer; signal 0 only examines the process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Waits at most 5 seconds until the process of `path` does not run.
fn gone(path: &Path) -> bool {
    let until: Instant = Instant::now() + Duration::from_secs(5);
    while runs(path) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    !runs(path)
}

#[test]
fn each_code_is_a_valid_error_code() {
    for text in code::ALL {
        assert!(svalnir_core::action::ErrorCode::new(text).is_ok(), "{text}");
    }
}

#[test]
fn an_executable_binds_its_identity_its_times_and_its_digest() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    let binding = examine_executable(&path, user(), 1 << 20).unwrap();
    assert_eq!(
        binding.digest,
        ContentDigest::of_bytes(&fs::read(&path).unwrap())
    );
    assert_eq!(binding.owner, user());
    assert_eq!(binding.mode, 0o755);
    assert!(binding.signature.is_none());
    // A change of the mode changes the change time and not the content.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let again = examine_executable(&path, user(), 1 << 20).unwrap();
    assert_eq!(again.digest, binding.digest);
    assert_ne!(again.changed_at, binding.changed_at);
    assert_eq!(
        examine_executable(&path, user(), 4),
        Err(ExecutableProblem::NotReadable)
    );
}

#[test]
fn an_executable_that_a_different_user_can_change_is_refused() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    assert_eq!(
        examine_executable(Path::new("tool"), user(), 1 << 20),
        Err(ExecutableProblem::NotFound)
    );
    let link: PathBuf = base.join("link");
    symlink(&path, &link).unwrap();
    assert_eq!(
        examine_executable(&link, user(), 1 << 20),
        Err(ExecutableProblem::NotExecutable)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        examine_executable(&path, user(), 1 << 20),
        Err(ExecutableProblem::NotTrusted)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        examine_executable(&path, user(), 1 << 20),
        Err(ExecutableProblem::NotTrusted)
    );
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        examine_executable(&path, Uid::new(user().get().wrapping_add(1)), 1 << 20),
        Err(ExecutableProblem::NotTrusted)
    );
}

#[test]
fn a_script_binds_its_interpreter_from_the_declared_locations_only() {
    let (_temp, base) = base();
    let shell: PathBuf = fs::canonicalize("/bin/sh").unwrap();
    let interpreters: Vec<(PathBuf, Vec<String>)> = vec![(shell.clone(), Vec::new())];
    assert_eq!(
        super::verify::executable_kind(&shell).unwrap(),
        ExecutableKind::MachO
    );
    let direct: PathBuf = script(&base, "direct", "exit 0");
    let (executable, interpreter) =
        examine_program(&direct, &interpreters, user(), 1 << 20).unwrap();
    let interpreter = interpreter.unwrap();
    assert_eq!(interpreter.executable.path.to_path_buf(), shell);
    assert_eq!(interpreter.arguments, Vec::<String>::new());
    assert_eq!(executable.path.to_path_buf(), direct);
    // `env` does not search `PATH`: the name is a declared location.
    let by_env: PathBuf = base.join("by_env");
    fs::write(&by_env, "#!/usr/bin/env sh\nexit 0\n").unwrap();
    fs::set_permissions(&by_env, fs::Permissions::from_mode(0o755)).unwrap();
    let (_, interpreter) = examine_program(&by_env, &interpreters, user(), 1 << 20).unwrap();
    assert_eq!(interpreter.unwrap().executable.path.to_path_buf(), shell);
    let undeclared: PathBuf = base.join("undeclared");
    fs::write(&undeclared, "#!/usr/bin/env perl\nexit 0\n").unwrap();
    fs::set_permissions(&undeclared, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        examine_program(&undeclared, &interpreters, user(), 1 << 20),
        Err(ExecutableProblem::InterpreterNotDeclared)
    );
    let option: PathBuf = base.join("option");
    fs::write(&option, "#!/usr/bin/env -S sh -e\nexit 0\n").unwrap();
    fs::set_permissions(&option, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        examine_program(&option, &interpreters, user(), 1 << 20),
        Err(ExecutableProblem::NotExecutable)
    );
    let text: PathBuf = base.join("text");
    fs::write(&text, "no line\n").unwrap();
    fs::set_permissions(&text, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        examine_program(&text, &interpreters, user(), 1 << 20),
        Err(ExecutableProblem::NotExecutable)
    );
}

#[test]
fn the_responsibility_functions_resolve_and_a_missing_one_refuses() {
    assert!(Responsibility::resolve(&ResponsibilitySymbols::default()).is_some());
    let missing = ResponsibilitySymbols {
        disclaim: c"svalnir_test_no_such_function",
        ..ResponsibilitySymbols::default()
    };
    assert!(Responsibility::resolve(&missing).is_none());
}

#[test]
fn a_suspended_command_is_its_own_responsible_process_with_its_main_text() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    let command: Command = start(&path, &base, &[]);
    // The disclaim makes the command its own responsible process.
    assert_eq!(
        responsibility().responsible_for(command.pid),
        Some(command.pid)
    );
    let shell = examine_executable(&fs::canonicalize("/bin/sh").unwrap(), user(), 1 << 22);
    // The shell of the system can be root-owned or not readable for the
    // digest; its object is the comparison here.
    let object = shell.map_or_else(
        |_| super::verify::object_of(&fs::metadata("/bin/sh").unwrap()).unwrap(),
        |shell| shell.object,
    );
    assert!(native::main_text_agrees(command.pid, &object));
    supervise::kill_suspended(command.pid);
}

#[test]
fn the_command_has_only_the_environment_and_the_arguments_of_the_plan() {
    let (_temp, base) = base();
    let path: PathBuf = script(
        &base,
        "tool",
        "printf '%s|' \"$@\"\nprintenv CARGO_PKG_NAME || echo absent\npwd",
    );
    let command: Command = start(&path, &base, &["prune", "a b", "$HOME"]);
    let supervised = supervise::run(
        command,
        responsibility(),
        &limits(Duration::from_secs(10)),
        &no_stop(),
        &|_| {},
    );
    let Ending::Exited { status, clean } = supervised.ending else {
        panic!("the command did not exit: {:?}", supervised.ending);
    };
    assert!(supervise::is_success(status));
    assert!(clean);
    let text: String = String::from_utf8(supervised.stdout).unwrap();
    assert!(text.starts_with("prune|a b|$HOME|"), "{text}");
    assert!(text.contains("absent"), "{text}");
    assert!(text.contains(&base.display().to_string()), "{text}");
}

#[test]
fn a_command_past_its_deadline_has_its_whole_family_stopped() {
    let (_temp, base) = base();
    let child_pid: PathBuf = base.join("child.pid");
    let path: PathBuf = script(
        &base,
        "tool",
        &format!("sleep 30 &\necho $! > '{}'\nsleep 30", child_pid.display()),
    );
    let started: Instant = Instant::now();
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &limits(Duration::from_millis(500)),
        &no_stop(),
        &|_| {},
    );
    assert_eq!(supervised.ending, Ending::Deadline);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(gone(&child_pid));
}

#[test]
fn a_stop_request_stops_a_running_command() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "sleep 30");
    let stop: StopCell = Mutex::new(Some(Stop::Canceled));
    let started: Instant = Instant::now();
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &limits(Duration::from_secs(30)),
        &stop,
        &|_| {},
    );
    assert_eq!(supervised.ending, Ending::Stopped(Stop::Canceled));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_child_in_the_group_after_the_exit_is_seen_and_stopped() {
    let (_temp, base) = base();
    let child_pid: PathBuf = base.join("child.pid");
    let path: PathBuf = script(
        &base,
        "tool",
        &format!("sleep 30 &\necho $! > '{}'\nexit 0", child_pid.display()),
    );
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &limits(Duration::from_secs(10)),
        &no_stop(),
        &|_| {},
    );
    assert!(matches!(
        supervised.ending,
        Ending::Exited { clean: false, .. }
    ));
    assert!(gone(&child_pid));
}

#[test]
fn a_child_that_leaves_the_group_with_setsid_is_seen_by_its_responsibility() {
    let (_temp, base) = base();
    let child_pid: PathBuf = base.join("child.pid");
    // The child of `perl` starts a new session, so it is not in the process
    // group of the command; its responsible process is still the command.
    let path: PathBuf = script(
        &base,
        "tool",
        &format!(
            "/usr/bin/perl -e 'use POSIX; my $p = fork(); if ($p == 0) {{ POSIX::setsid(); \
             close(STDOUT); close(STDERR); sleep 30; exit 0 }} open(my $f, \">\", \"{}\"); \
             print $f $p; close($f);'\nsleep 1\nexit 0",
            child_pid.display()
        ),
    );
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &limits(Duration::from_secs(20)),
        &no_stop(),
        &|_| {},
    );
    assert!(
        matches!(supervised.ending, Ending::Exited { clean: false, .. }),
        "{:?}",
        supervised.ending
    );
    assert!(gone(&child_pid));
}

#[test]
fn a_recorded_process_lives_until_its_whole_family_ends() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "sleep 30");
    let command: Command = start(&path, &base, &[]);
    let process = OwnerProcess {
        pid: command.pid,
        started: command.started,
        group: command.pid,
        descendants: Vec::new(),
        truncated: false,
    };
    assert!(process_lives(&process));
    supervise::kill_suspended(command.pid);
    assert!(!process_lives(&process));
}

#[test]
fn the_tail_is_bounded_cut_at_a_line_and_redacted() {
    let home: &str = "/Users/someone";
    let raw: String = format!(
        "partial line\nfetch https://user:secret@registry.example/pkg in {home}/cache\n\
         //registry.example/:_authToken=abc123 set\nAuthorization: Bearer xyz.987\n\
         url?token=t0k&x=1\nbell\u{7}end\n"
    );
    let text: String = supervise::redacted(raw.as_bytes(), home);
    assert!(!text.contains("secret"), "{text}");
    assert!(!text.contains("abc123"), "{text}");
    assert!(!text.contains("xyz.987"), "{text}");
    assert!(!text.contains("t0k"), "{text}");
    assert!(!text.contains(home), "{text}");
    assert!(text.contains("https://***@registry.example"), "{text}");
    assert!(text.contains("~/cache"), "{text}");
    assert!(!text.chars().any(char::is_control), "{text}");
    // A tail at the bound loses its first, cut line.
    let long: String = format!("{}\nlast line\n", "x".repeat(4000));
    let cut: String = supervise::redacted(&long.as_bytes()[long.len() - 2048..], home);
    assert_eq!(cut, "last line");
    assert!(cut.len() <= 2048);
}

#[test]
fn a_scope_measurement_is_complete_within_its_bounds() {
    let (_temp, base) = base();
    let scope: PathBuf = base.join("scope");
    fs::create_dir_all(scope.join("a/b")).unwrap();
    fs::write(scope.join("a/b/f"), vec![1_u8; 10_000]).unwrap();
    let measurement = measure_scope(
        &scope,
        ScopeLimits::default(),
        &CancellationToken::new(),
        &WallScanClock,
    )
    .unwrap();
    assert!(measurement.complete);
    assert_eq!(measurement.entries, EntryCount::new(3));
    assert!(measurement.measured_at.is_some());
    let small = ScopeLimits {
        max_depth: 256,
        max_entries: EntryCount::new(2),
    };
    let partial = measure_scope(&scope, small, &CancellationToken::new(), &WallScanClock).unwrap();
    assert!(!partial.complete);
}

#[test]
fn the_line_of_a_script_must_give_the_bound_interpreter_and_argument() {
    use super::verify::script_agrees;
    let (_temp, base) = base();
    let shell: PathBuf = fs::canonicalize("/bin/sh").unwrap();
    let interpreters: Vec<(PathBuf, Vec<String>)> = vec![(shell.clone(), Vec::new())];
    let path: PathBuf = script(&base, "tool", "exit 0");
    let (executable, interpreter) = examine_program(&path, &interpreters, user(), 1 << 20).unwrap();
    let interpreter = interpreter.unwrap();
    let kind = |binding| {
        super::verify::check_executable(binding, user(), 1 << 22, &CancellationToken::new())
            .unwrap()
    };
    let script_kind = kind(&executable);
    let script_kind = script_kind.as_ref();
    assert!(script_agrees(script_kind, Some(&interpreter)));
    // A plan cannot give the interpreter an option, a second argument, or
    // no interpreter at all for a script.
    let mut option = interpreter.clone();
    option.arguments = vec!["--eval=1".to_owned()];
    assert!(!script_agrees(script_kind, Some(&option)));
    let mut extra = interpreter.clone();
    extra.arguments = vec!["-e".to_owned(), "-x".to_owned()];
    assert!(!script_agrees(script_kind, Some(&extra)));
    assert!(!script_agrees(script_kind, None));
    // A file with no valid kind agrees with no binding.
    assert!(!script_agrees(None, None));
    // A Mach-O file has no interpreter.
    if let Ok(machine) = examine_executable(&shell, user(), 1 << 22) {
        let machine_kind = kind(&machine);
        assert_eq!(machine_kind, Some(ExecutableKind::MachO));
        assert!(script_agrees(machine_kind.as_ref(), None));
        assert!(!script_agrees(machine_kind.as_ref(), Some(&interpreter)));
    }
    // A declared argument is a part of the location: the line must have it.
    let with_argument: Vec<(PathBuf, Vec<String>)> = vec![(shell, vec!["-e".to_owned()])];
    assert_eq!(
        examine_program(&path, &with_argument, user(), 1 << 20),
        Err(ExecutableProblem::InterpreterNotDeclared)
    );
}

#[test]
fn a_cancelled_token_ends_the_digest_and_the_measurement() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    let binding = examine_executable(&path, user(), 1 << 20).unwrap();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(super::verify::check_executable(&binding, user(), 1 << 20, &cancelled).is_err());
    assert!(
        super::verify::check_executable(&binding, user(), 1 << 20, &CancellationToken::new())
            .is_ok()
    );
    let measurement =
        measure_scope(&base, ScopeLimits::default(), &cancelled, &WallScanClock).unwrap();
    assert!(!measurement.complete);
}

#[test]
fn the_main_text_must_be_the_bound_file_and_dyld_only() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    let command: Command = start(&path, &base, &[]);
    let sleep = super::verify::object_of(&fs::metadata("/bin/sleep").unwrap()).unwrap();
    assert!(!native::main_text_agrees(command.pid, &sleep));
    let regions = native::executable_regions(command.pid).unwrap();
    assert_eq!(regions.len(), 2, "{regions:?}");
    supervise::kill_suspended(command.pid);
}

#[test]
fn a_recorded_suspended_command_is_stopped_at_once() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "sleep 30");
    let command: Command = start(&path, &base, &[]);
    let pid = command.pid;
    let process = OwnerProcess {
        pid,
        started: command.started,
        group: pid,
        descendants: Vec::new(),
        truncated: false,
    };
    assert!(process_lives(&process));
    let started: Instant = Instant::now();
    // The test process is the parent: a thread collects the child, as
    // `launchd` collects an orphan after a crash.
    let reaper = std::thread::spawn(move || {
        while matches!(native::try_wait(pid), native::Wait::Running) {
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(!stop_recorded(&process, Duration::from_secs(2)));
    assert!(started.elapsed() < Duration::from_secs(2));
    reaper.join().unwrap();
    assert!(!process_lives(&process));
}

#[test]
fn a_recorded_family_lives_by_its_group_and_its_descendants() {
    let (_temp, base) = base();
    let group_child: PathBuf = base.join("group.pid");
    let session_child: PathBuf = base.join("session.pid");
    let path: PathBuf = script(
        &base,
        "tool",
        &format!(
            "sleep 30 &\necho $! > '{}'\n/usr/bin/perl -e 'use POSIX; my $p = fork(); \
             if ($p == 0) {{ POSIX::setsid(); close(STDOUT); close(STDERR); sleep 30; exit 0 }} \
             open(my $f, \">\", \"{}\"); print $f $p; close($f);'\nsleep 30",
            group_child.display(),
            session_child.display()
        ),
    );
    let command: Command = start(&path, &base, &[]);
    let pid = command.pid;
    native::signal(pid, libc::SIGCONT);
    let until: Instant = Instant::now() + Duration::from_secs(10);
    while !(session_child.exists() && group_child.exists()) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(50));
    let session_pid: libc::pid_t = fs::read_to_string(&session_child)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let process = OwnerProcess {
        pid,
        started: command.started,
        group: pid,
        descendants: vec![crate::journal::ProcessRecord {
            pid: session_pid,
            started: native::start_time(session_pid).unwrap(),
        }],
        truncated: false,
    };
    // The command ends as at a crash: its group member and its child in a
    // new session live on.
    native::signal(pid, libc::SIGKILL);
    while matches!(native::try_wait(pid), native::Wait::Running) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(process_lives(&process));
    assert!(!stop_recorded(&process, Duration::from_secs(2)));
    assert!(!process_lives(&process));
    assert!(gone(&group_child));
    assert!(gone(&session_child));
}

#[test]
fn a_group_that_was_given_again_is_not_the_family_after_its_leader_exits() {
    use std::os::unix::process::CommandExt as _;
    // The record names a command that ended. Its process ID is then the
    // identity of a different group, as after a reuse of the process ID:
    // the leader of that group exits, and its member lives on with a parent
    // (this test) that is outside the group.
    let mut leader = std::process::Command::new("/bin/sleep")
        .arg("30")
        .process_group(0)
        .spawn()
        .unwrap();
    let group: libc::pid_t = libc::pid_t::try_from(leader.id()).unwrap();
    let started = native::start_time(group).unwrap();
    let mut member = std::process::Command::new("/bin/sleep")
        .arg("30")
        .process_group(group)
        .spawn()
        .unwrap();
    let member_pid: libc::pid_t = libc::pid_t::try_from(member.id()).unwrap();
    leader.kill().unwrap();
    leader.wait().unwrap();
    assert_eq!(native::group_members(group), Some(vec![member_pid]));
    let process = OwnerProcess {
        pid: group,
        started,
        group,
        descendants: Vec::new(),
        truncated: false,
    };
    assert!(!process_lives(&process));
    assert!(!stop_recorded(&process, Duration::from_millis(200)));
    // The member got no signal.
    assert!(member.try_wait().unwrap().is_none());
    member.kill().unwrap();
    member.wait().unwrap();
}

fn small_limits(max_tracked: usize) -> Supervision {
    Supervision {
        max_tracked,
        ..limits(Duration::from_secs(30))
    }
}

#[test]
fn dead_descendants_leave_the_set_so_a_later_survivor_is_still_seen() {
    let (_temp, base) = base();
    let child_pid: PathBuf = base.join("child.pid");
    // Thirty short-lived children pass through a set of eight; then a child
    // of `perl` leaves the group with `setsid` and stays.
    let path: PathBuf = script(
        &base,
        "tool",
        &format!(
            "i=0\nwhile [ $i -lt 30 ]; do sleep 0.05; i=$((i+1)); done\n\
             /usr/bin/perl -e 'use POSIX; my $p = fork(); if ($p == 0) {{ POSIX::setsid(); \
             close(STDOUT); close(STDERR); sleep 30; exit 0 }} open(my $f, \">\", \"{}\"); \
             print $f $p; close($f);'\nsleep 1\nexit 0",
            child_pid.display()
        ),
    );
    let changes: Mutex<Vec<DescendantChange>> = Mutex::new(Vec::new());
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &small_limits(8),
        &no_stop(),
        &|change| changes.lock().unwrap().push(change.clone()),
    );
    assert!(
        matches!(supervised.ending, Ending::Exited { clean: false, .. }),
        "{:?}",
        supervised.ending
    );
    assert!(!supervised.truncated);
    assert!(gone(&child_pid));
    let changes: Vec<DescendantChange> = changes.into_inner().unwrap();
    let found: usize = changes.iter().map(|change| change.found.len()).sum();
    let left: usize = changes.iter().map(|change| change.gone.len()).sum();
    assert!(found > 8, "{found}");
    assert!(left > 0, "{left}");
    assert!(changes.iter().all(|change| !change.truncated));
}

#[test]
fn a_set_full_of_live_descendants_is_truncated_and_never_clean() {
    let (_temp, base) = base();
    let path: PathBuf = script(
        &base,
        "tool",
        "sleep 1 &\nsleep 1 &\nsleep 1 &\nsleep 1 &\nwait\nexit 0",
    );
    let changes: Mutex<Vec<DescendantChange>> = Mutex::new(Vec::new());
    let supervised = supervise::run(
        start(&path, &base, &[]),
        responsibility(),
        &small_limits(2),
        &no_stop(),
        &|change| changes.lock().unwrap().push(change.clone()),
    );
    let Ending::Exited { status, clean } = supervised.ending else {
        panic!("the command did not exit: {:?}", supervised.ending);
    };
    assert!(supervise::is_success(status));
    assert!(!clean);
    assert!(supervised.truncated);
    assert!(
        changes
            .into_inner()
            .unwrap()
            .iter()
            .any(|change| change.truncated)
    );
}

#[test]
fn a_truncated_record_counts_as_live_after_its_processes_ended() {
    let (_temp, base) = base();
    let path: PathBuf = script(&base, "tool", "exit 0");
    let command: Command = start(&path, &base, &[]);
    let process = OwnerProcess {
        pid: command.pid,
        started: command.started,
        group: command.pid,
        descendants: Vec::new(),
        truncated: true,
    };
    supervise::kill_suspended(command.pid);
    assert!(process_lives(&process));
    assert!(stop_recorded(&process, Duration::from_millis(100)));
    let complete = OwnerProcess {
        truncated: false,
        ..process
    };
    assert!(!process_lives(&complete));
}

#[test]
fn a_child_that_started_before_the_leader_is_not_added() {
    use svalnir_core::process::ProcessStartTime;
    let leader_started = ProcessStartTime::from_timeval(1_794_830_400, 0).unwrap();
    let earlier = ProcessStartTime::from_timeval(1_794_830_399, 999_999).unwrap();
    let later = ProcessStartTime::from_timeval(1_794_830_401, 0).unwrap();
    let mut family = supervise::Family::new(4242, leader_started, responsibility(), 0, 8);
    assert!(!family.add(4243, earlier));
    assert!(family.add(4244, later));
}

#[test]
fn the_wait_bound_returns_when_the_exit_is_never_reported() {
    let begun = Instant::now();
    let ended = supervise::wait_collected(
        || native::Wait::Running,
        Duration::from_millis(100),
        Duration::from_millis(5),
    );
    assert!(!ended);
    assert!(begun.elapsed() < Duration::from_secs(3));
    assert!(!supervise::wait_collected(
        || native::Wait::Failed,
        Duration::from_millis(50),
        Duration::from_millis(5),
    ));
    assert!(supervise::wait_collected(
        || native::Wait::Ended(0),
        Duration::from_millis(100),
        Duration::from_millis(5),
    ));
}

#[test]
#[expect(
    clippy::zombie_processes,
    reason = "the reaper thread collects the child, which is the subject of the test"
)]
fn a_child_that_ends_after_the_wait_bound_is_collected_later() {
    let child = std::process::Command::new("/bin/sleep")
        .arg("1")
        .spawn()
        .unwrap();
    let pid = libc::pid_t::try_from(child.id()).unwrap();
    // The bounded wait gave up: the child still runs.
    assert!(!supervise::wait_collected(
        || native::try_wait(pid),
        Duration::from_millis(50),
        Duration::from_millis(5),
    ));
    supervise::reap_later(pid);
    let until = Instant::now() + Duration::from_secs(10);
    while native::start_time(pid).is_some() {
        assert!(Instant::now() < until, "the child stays a zombie");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A region reading of [`native::walk_regions`] for the tests.
fn region(address: u64, size: u64, file: Option<(u32, u64)>) -> native::RegionRead {
    native::RegionRead::Region {
        address,
        size,
        executable_file: file,
    }
}

#[test]
fn a_complete_region_walk_gives_the_executable_files_in_sequence() {
    let readings = [
        region(0x1000, 0x1000, Some((1, 10))),
        region(0x2000, 0x1000, None),
        region(0x8000, 0x1000, Some((1, 20))),
        native::RegionRead::End,
    ];
    let mut calls: Vec<u64> = Vec::new();
    let regions = native::walk_regions(|address| {
        calls.push(address);
        readings[calls.len() - 1]
    });
    assert_eq!(regions, Some(vec![(1, 10), (1, 20)]));
    assert_eq!(calls, vec![0, 0x2000, 0x3000, 0x9000]);
    // A map with no region gives an empty list, which no main-text check
    // accepts.
    assert_eq!(
        native::walk_regions(|_| native::RegionRead::End),
        Some(Vec::new())
    );
}

#[test]
fn a_failure_in_the_middle_of_the_region_walk_is_no_result() {
    // The main executable is read, and then the process exits or the call
    // is refused: the partial list is not a result.
    let readings = [
        region(0x1000, 0x1000, Some((1, 10))),
        native::RegionRead::Failed,
        native::RegionRead::End,
    ];
    let mut index: usize = 0;
    let regions = native::walk_regions(|_| {
        index += 1;
        readings[index - 1]
    });
    assert_eq!(regions, None);
    assert_eq!(index, 2);
    assert_eq!(native::walk_regions(|_| native::RegionRead::Failed), None);
}

#[test]
fn a_region_walk_that_does_not_advance_or_does_not_end_is_no_result() {
    // A region that ends at or before the address of the reading.
    assert_eq!(native::walk_regions(|_| region(0, 0, Some((1, 10)))), None);
    // A region whose end overflows the address space.
    assert_eq!(native::walk_regions(|_| region(u64::MAX, 2, None)), None);
    // A map with no end in the bound of regions.
    assert_eq!(
        native::walk_regions(|address| region(address, 1, None)),
        None
    );
}

#[test]
fn a_listing_with_room_to_spare_is_complete() {
    let mut sizes: Vec<usize> = Vec::new();
    let listed = native::list_complete(4, 64, |buffer| {
        sizes.push(buffer.len());
        buffer[..3].copy_from_slice(&[10, 0, 12]);
        3
    });
    // The process ID 0 is not a process of the user.
    assert_eq!(listed, Some(vec![10, 12]));
    assert_eq!(sizes, vec![4]);
}

#[test]
fn a_full_listing_is_read_again_with_a_larger_buffer() {
    // The host has 9 processes. A buffer of 4 and one of 8 are full, so
    // they can hide a process; the buffer of 16 has room to spare.
    let host: Vec<libc::pid_t> = (100..109).collect();
    let mut sizes: Vec<usize> = Vec::new();
    let listed = native::list_complete(4, 64, |buffer| {
        sizes.push(buffer.len());
        let count: usize = host.len().min(buffer.len());
        buffer[..count].copy_from_slice(&host[..count]);
        libc::c_int::try_from(count).unwrap()
    });
    assert_eq!(listed, Some(host.clone()));
    assert_eq!(sizes, vec![4, 8, 16]);
}

#[test]
fn a_listing_that_stays_full_or_fails_is_not_complete() {
    // Each buffer up to the largest one is full: the listing can be
    // truncated, so it is no result, not a partial list.
    let mut sizes: Vec<usize> = Vec::new();
    let listed = native::list_complete(4, 16, |buffer| {
        sizes.push(buffer.len());
        buffer.fill(7);
        libc::c_int::try_from(buffer.len()).unwrap()
    });
    assert_eq!(listed, None);
    assert_eq!(sizes, vec![4, 8, 16]);
    // A call that fails is no result, not an empty list.
    assert_eq!(native::list_complete(4, 16, |_| -1), None);
}

#[test]
fn only_the_system_scope_root_is_measured_below_its_images_directory() {
    let (_directory, base) = base();
    let root: PathBuf = base.join("system");
    fs::create_dir_all(&root).unwrap();
    super::set_test_system_root(Some(root.clone()));
    assert_eq!(super::measured_path(&root), None);
    fs::create_dir(root.join("Images")).unwrap();
    assert_eq!(super::measured_path(&root), Some(root.join("Images")));
    let other: PathBuf = base.join("other");
    fs::create_dir(&other).unwrap();
    assert_eq!(super::measured_path(&other), Some(other.clone()));
    fs::remove_dir(root.join("Images")).unwrap();
    fs::create_dir(base.join("elsewhere")).unwrap();
    symlink(base.join("elsewhere"), root.join("Images")).unwrap();
    assert_eq!(super::measured_path(&root), None);
    super::set_test_system_root(None);
}
