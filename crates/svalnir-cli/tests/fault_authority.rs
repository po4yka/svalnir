//! A crash during the persistence of the authority record
//! (`docs/VALIDATION.md` section 7, VAL-07: "During policy/grant revoke
//! persistence").
//!
//! Each test starts the `svalnir` binary as a disposable child process,
//! with a temporary state directory and a temporary home directory, for
//! `agent pause`. A fault point of the `test-support` build
//! (`svalnir_agent::fault`) ends the child with `SIGKILL` in the write of
//! the authority record. The test then reads the journal: only a committed
//! record is in effect after the crash, and a client that crashed before
//! the commit reported nothing. A process exit is not a power failure.

// The fault points exist only in a debug build (`svalnir_agent::fault`).
#![cfg(all(target_os = "macos", debug_assertions))]
#![expect(
    clippy::unwrap_used,
    reason = "a helper of a test fails with the message of the unwrap"
)]

use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use svalnir_agent::fault::{FAULT_POINT_VARIABLE, FaultPoint};
use svalnir_agent::journal::{AgentRecord, OperationJournal, StoredAgentRecord};
use svalnir_agent::platform::account::TEST_ACCOUNT_HOME_VARIABLE;
use svalnir_core::grant::AuthorityState;

/// The temporary directories of one test.
struct World {
    _temp: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
}

impl World {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let base: PathBuf = temp.path().canonicalize().unwrap();
        let home: PathBuf = base.join("home");
        std::fs::create_dir(&home).unwrap();
        let world = Self {
            state: base.join("state"),
            home,
            _temp: temp,
        };
        let config: PathBuf = base.join("config.toml");
        std::fs::write(&config, "schema_version = 1\n").unwrap();
        let output = world.run(
            &[
                "config",
                "apply",
                "--config",
                config.to_str().unwrap(),
                "--expected-revision",
                "none",
            ],
            None,
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        world
    }

    /// Runs `svalnir` with the directories of this test and, with `fault`,
    /// the fault point armed.
    fn run(&self, arguments: &[&str], fault: Option<FaultPoint>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_svalnir"));
        command
            .args(arguments)
            .args(["--format", "json"])
            .env("HOME", &self.home)
            .env(TEST_ACCOUNT_HOME_VARIABLE, &self.home)
            .env("SVALNIR_STATE_DIR", &self.state)
            .env_remove(FAULT_POINT_VARIABLE)
            .stdin(Stdio::null());
        if let Some(point) = fault {
            command.env(FAULT_POINT_VARIABLE, point.name());
        }
        command.output().unwrap()
    }

    /// The authority record that the journal has.
    fn authority(&self) -> Option<StoredAgentRecord<AuthorityState>> {
        let journal = OperationJournal::open_read_only(&journal_path(&self.state)).unwrap();
        journal
            .agent_record::<AuthorityState>(AgentRecord::Authority)
            .unwrap()
    }
}

fn journal_path(state: &Path) -> PathBuf {
    state.join("operations.sqlite")
}

fn is_paused(record: Option<&StoredAgentRecord<AuthorityState>>) -> bool {
    record.is_some_and(|stored| stored.record.pause.is_some())
}

/// Runs `agent pause` with `point` armed and checks that the child ended
/// at that point with no report on its standard output.
fn crash_pause(world: &World, point: FaultPoint) {
    let output: Output = world.run(&["agent", "pause", "--for", "1h"], Some(point));
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGKILL),
        "the client did not end at {point:?}: {output:?}"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
}

#[test]
fn a_crash_before_the_authority_commit_leaves_the_earlier_record() {
    let world = World::new();
    let before = world.authority();
    assert!(!is_paused(before.as_ref()));

    crash_pause(&world, FaultPoint::AuthorityBeforeCommit);

    // The transaction is rolled back: the record and its revision are the
    // earlier ones, so the pause is not in effect after the restart.
    let after = world.authority();
    assert!(!is_paused(after.as_ref()));
    assert_eq!(
        after.as_ref().map(|stored| stored.revision),
        before.as_ref().map(|stored| stored.revision)
    );
    let output: Output = world.run(&["agent", "status"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_ne!(
        envelope["result"]["authority"]["pause"]["status"], "paused",
        "{envelope}"
    );
    // The journal is not left locked: the next write succeeds.
    let output: Output = world.run(&["agent", "pause", "--for", "1h"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(is_paused(world.authority().as_ref()));
}

#[test]
fn a_crash_after_the_authority_commit_keeps_the_durable_record() {
    let world = World::new();
    let before = world.authority();
    assert!(!is_paused(before.as_ref()));

    crash_pause(&world, FaultPoint::AuthorityAfterCommit);

    // The client gave no acknowledgement, but the record is committed: the
    // pause is in effect after the restart, with the next revision.
    let after = world.authority().unwrap();
    assert!(after.record.pause.is_some());
    assert_eq!(
        after.revision,
        before.as_ref().map_or(0, |stored| stored.revision) + 1
    );
    // A client of the next process reads the pause.
    let output: Output = world.run(&["agent", "status"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["result"]["authority"]["pause"]["status"], "paused",
        "{envelope}"
    );
}
