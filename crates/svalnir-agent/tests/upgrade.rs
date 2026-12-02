//! The upgrade steps of `docs/ARCHITECTURE.md` section 14 with the
//! `svalnir-agent` binary (VAL-16): an agent refuses a journal of an
//! earlier or a later version and changes no file of it, and after the
//! set-aside of the state directory a new agent starts.
//!
//! Each test starts the binary as a disposable child process with a
//! temporary state directory and a temporary home directory, and signals
//! only that child.

#![cfg(target_os = "macos")]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a helper of a test fails with the message of the unwrap"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use svalnir_agent::client::state::{SET_ASIDE_COMMAND, VersionState, prepare_set_aside};
use svalnir_agent::journal::{AgentRecord, JOURNAL_VERSION, JournalOptions, OperationJournal};
use svalnir_agent::platform::account::TEST_ACCOUNT_HOME_VARIABLE;
use svalnir_agent::runtime::start_failure::{StartFailure, StartFailureReason, read_start_failure};
use svalnir_agent::runtime::{AgentStatus, RunState};
use svalnir_core::time::WallTime;

/// An agent process that is killed and collected when the value is
/// dropped, also when the test fails.
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            eprintln!("the agent was not killed: {error}");
        }
        if let Err(error) = self.0.wait() {
            eprintln!("the agent was not collected: {error}");
        }
    }
}

fn wait_with_limit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if started.elapsed() > limit {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Directories {
    _temp: tempfile::TempDir,
    base: PathBuf,
    state: PathBuf,
    home: PathBuf,
}

impl Directories {
    /// A private state directory with a journal of this build.
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let base: PathBuf = std::fs::canonicalize(temp.path()).unwrap();
        let home: PathBuf = base.join("home");
        std::fs::create_dir(&home).unwrap();
        let state: PathBuf = base.join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        drop(
            OperationJournal::open(&state.join("operations.sqlite"), &JournalOptions::default())
                .unwrap(),
        );
        Self {
            _temp: temp,
            base,
            state,
            home,
        }
    }

    fn journal(&self) -> PathBuf {
        self.state.join("operations.sqlite")
    }

    fn set_journal_version(&self, version: u32) {
        let connection = rusqlite::Connection::open(self.journal()).unwrap();
        connection
            .pragma_update(None, "user_version", version)
            .unwrap();
    }
}

fn agent(state: &Path, home: &Path) -> Command {
    let mut command: Command = Command::new(env!("CARGO_BIN_EXE_svalnir-agent"));
    command
        .arg("--foreground")
        .arg("--state-dir")
        .arg(state)
        .env("HOME", home)
        .env(TEST_ACCOUNT_HOME_VARIABLE, home)
        .env_remove(svalnir_agent::notify::TEST_DIALOG_VARIABLE)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

/// Each file of `directory` with its content, with no `-wal` or `-shm`
/// file, which `SQLite` can make for a read.
fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .map(|path| {
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .filter(|(name, _)| !name.ends_with("-wal") && !name.ends_with("-shm"))
        .collect()
}

/// Runs an agent that does not start; returns its exit status and its
/// standard error stream.
fn refused_start(command: &mut Command) -> (ExitStatus, String) {
    let mut refused = Agent(command.spawn().unwrap());
    let status: ExitStatus =
        wait_with_limit(&mut refused.0, Duration::from_secs(20)).expect("the agent did not end");
    let mut stderr: String = String::new();
    std::io::Read::read_to_string(&mut refused.0.stderr.take().unwrap(), &mut stderr).unwrap();
    (status, stderr)
}

fn refuses_a_journal_of_version(version: u32, code: &str, reason: StartFailureReason) {
    let directories = Directories::new();
    directories.set_journal_version(version);
    let before = files(&directories.state);

    let (status, stderr) = refused_start(&mut agent(&directories.state, &directories.home));
    // A permanent start error: the status that `launchd` does not restart.
    assert_eq!(status.code(), Some(0), "{status:?} {stderr}");
    assert!(stderr.contains(code), "{stderr}");
    let record: StartFailure = read_start_failure(&directories.state).unwrap().unwrap();
    assert_eq!(record.reason, reason);
    assert!(
        record.message.contains(SET_ASIDE_COMMAND),
        "{}",
        record.message
    );

    // The agent changed no file of the state directory: the only new file
    // is the start-failure record, and the journal keeps its bytes and
    // its version.
    let mut after = files(&directories.state);
    assert!(after.remove("agent-start-failure.json").is_some());
    assert_eq!(after, before);
    assert_eq!(
        OperationJournal::stored_version(&directories.journal()).unwrap(),
        Some(version)
    );
    assert_eq!(std::fs::read_dir(&directories.home).unwrap().count(), 0);
}

#[test]
fn an_agent_refuses_a_journal_of_an_earlier_version_and_changes_no_file() {
    refuses_a_journal_of_version(
        JOURNAL_VERSION - 1,
        "journal_older_version",
        StartFailureReason::JournalOlderVersion,
    );
}

#[test]
fn an_older_agent_refuses_a_journal_of_a_later_version_and_changes_no_file() {
    refuses_a_journal_of_version(
        JOURNAL_VERSION + 1,
        "journal_newer_version",
        StartFailureReason::JournalNewerVersion,
    );
}

#[test]
fn after_the_set_aside_a_new_agent_starts_with_a_new_state_directory() {
    let directories = Directories::new();
    directories.set_journal_version(JOURNAL_VERSION - 1);
    let (status, _) = refused_start(&mut agent(&directories.state, &directories.home));
    assert_eq!(status.code(), Some(0));

    let now: WallTime = WallTime::try_from(std::time::SystemTime::now()).unwrap();
    let prepared = prepare_set_aside(&directories.state, now).unwrap();
    assert_eq!(prepared.versions().journal.state, VersionState::Older);
    let done = prepared.commit().unwrap();
    assert!(!directories.state.exists());
    assert_eq!(
        OperationJournal::stored_version(&done.to.join("operations.sqlite")).unwrap(),
        Some(JOURNAL_VERSION - 1)
    );
    assert!(done.to.starts_with(&directories.base));

    // The new agent makes a new state directory and runs.
    let mut guard = Agent(
        agent(&directories.state, &directories.home)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let limit: Instant = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(guard.0.try_wait().unwrap().is_none(), "the agent ended");
        assert!(Instant::now() < limit, "the agent did not run");
        let running: bool = directories.journal().exists()
            && OperationJournal::open(&directories.journal(), &JournalOptions::default())
                .ok()
                .and_then(|journal| {
                    journal
                        .agent_record::<AgentStatus>(AgentRecord::Status)
                        .ok()
                })
                .flatten()
                .is_some_and(|stored| stored.record.state == RunState::Running);
        if running {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        OperationJournal::stored_version(&directories.journal()).unwrap(),
        Some(JOURNAL_VERSION)
    );
    // The set-aside directory is not changed by the new agent.
    assert_eq!(
        OperationJournal::stored_version(&done.to.join("operations.sqlite")).unwrap(),
        Some(JOURNAL_VERSION - 1)
    );
    let pid: libc::pid_t = libc::pid_t::try_from(guard.0.id()).unwrap();
    // The registration of the signal sources completes in one turn of the
    // main run loop after the status `running`.
    std::thread::sleep(Duration::from_millis(200));
    // SAFETY: `pid` is the child that this test started and did not wait
    // for. The call sends one signal.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let status: ExitStatus = wait_with_limit(&mut guard.0, Duration::from_secs(20))
        .expect("the agent did not stop after the signal");
    assert!(status.success(), "{status:?}");
}
