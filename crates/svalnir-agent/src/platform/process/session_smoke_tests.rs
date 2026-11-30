//! Tests of the Darwin session marker query on the host that runs the
//! tests.
//!
//! Each live test reads only a child process that it starts: this test
//! binary, started again with [`child_entry`] as its only test, with or
//! without a marker in its environment. A guard kills and collects the
//! child. No test reads an unrelated process.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use svalnir_core::observation::{Reading, UnavailableReason};
use svalnir_core::process::{Pid, ProcessIdentity};
use svalnir_core::session::{AgentKind, SessionMarker, SessionMarkers};

use super::native::parse_procargs_environment;
use super::source::QueryFailure;
use super::{DarwinProcessSource, ProcessCollector, ProcessSnapshot};

/// The environment variable that makes [`child_entry`] wait.
const CHILD_VARIABLE: &str = "SVALNIR_TEST_SESSION_MARKER_CHILD";

/// The full name of [`child_entry`] for the test harness.
const CHILD_TEST: &str = "platform::process::session_smoke_tests::child_entry";

/// The longest life of a child.
const CHILD_LIFE: Duration = Duration::from_secs(60);

/// The body of a child process. Without the variable, which only the tests
/// of this file set, it does nothing.
#[test]
#[ignore = "the entry of a child process that the tests of this file start"]
fn child_entry() {
    if std::env::var_os(CHILD_VARIABLE).is_none() {
        return;
    }
    let parent: u32 = std::os::unix::process::parent_id();
    let end: Instant = Instant::now() + CHILD_LIFE;
    while Instant::now() < end && std::os::unix::process::parent_id() == parent {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A child that is killed and collected when the value is dropped.
struct ChildGuard(Child);

impl ChildGuard {
    fn spawn(variables: &[(&str, &str)]) -> Self {
        let program = std::env::current_exe().unwrap();
        let mut command: Command = Command::new(program);
        command
            .args(["--ignored", "--exact", CHILD_TEST])
            .env_clear()
            .env(CHILD_VARIABLE, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in variables {
            command.env(name, value);
        }
        Self(command.spawn().unwrap())
    }

    fn pid(&self) -> Pid {
        Pid::new(i32::try_from(self.0.id()).unwrap()).unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // `Child::kill` addresses only the child of this value.
        if let Err(error) = self.0.kill() {
            eprintln!("the child was not killed: {error}");
        }
        if let Err(error) = self.0.wait() {
            eprintln!("the child was not collected: {error}");
        }
    }
}

fn identity_of(collector: &ProcessCollector<DarwinProcessSource>, pid: Pid) -> ProcessIdentity {
    let snapshot: ProcessSnapshot = collector.collect().unwrap();
    snapshot.find_pid(pid).unwrap().identity.clone()
}

#[test]
fn a_child_with_a_marker_gives_its_kind() {
    let child: ChildGuard = ChildGuard::spawn(&[
        ("GEMINI_CLI", "1"),
        ("CLAUDE_CODE_SESSION_ID", "not-a-real-session"),
    ]);
    let collector = ProcessCollector::for_this_host().unwrap();
    let identity: ProcessIdentity = identity_of(&collector, child.pid());
    let observation = collector.collect_session_markers(&identity).unwrap();
    assert_eq!(
        observation.reading,
        Reading::Available(SessionMarkers {
            markers: vec![
                SessionMarker {
                    kind: AgentKind::ClaudeCode,
                    session_identifier: true,
                },
                SessionMarker {
                    kind: AgentKind::GeminiCli,
                    session_identifier: false,
                },
            ],
        })
    );
    let json: String = serde_json::to_string(&observation).unwrap();
    assert!(!json.contains("not-a-real-session"));
}

#[test]
fn a_child_with_no_marker_gives_an_empty_set() {
    let child: ChildGuard = ChildGuard::spawn(&[("CLAUDECODE", "1")]);
    let collector = ProcessCollector::for_this_host().unwrap();
    let identity: ProcessIdentity = identity_of(&collector, child.pid());
    let observation = collector.collect_session_markers(&identity).unwrap();
    assert_eq!(
        observation.reading,
        Reading::Available(SessionMarkers::default())
    );
}

#[test]
fn a_child_that_exited_gives_no_markers() {
    let mut child: ChildGuard = ChildGuard::spawn(&[("GEMINI_CLI", "1")]);
    let collector = ProcessCollector::for_this_host().unwrap();
    let identity: ProcessIdentity = identity_of(&collector, child.pid());
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let observation = collector.collect_session_markers(&identity).unwrap();
    assert!(matches!(
        observation.reading,
        Reading::Unavailable(UnavailableReason::ResourceGone | UnavailableReason::IdentityChanged)
    ));
}

/// A `KERN_PROCARGS2` buffer: the count, the executable path, padding, the
/// arguments, and the environment strings.
fn buffer(arguments: &[&str], environment: &[&str], tail: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = i32::try_from(arguments.len())
        .unwrap()
        .to_ne_bytes()
        .to_vec();
    bytes.extend_from_slice(b"/opt/tool/bin/server\0\0\0\0");
    for string in arguments.iter().chain(environment) {
        bytes.extend_from_slice(string.as_bytes());
        bytes.push(0);
    }
    bytes.extend_from_slice(tail);
    bytes
}

const NAMES: [&str; 2] = ["GEMINI_CLI", "CLAUDE_CODE_SESSION_ID"];

#[test]
fn the_parser_reads_only_the_environment_after_the_arguments() {
    // An argument that looks like a marker is not an environment string.
    let bytes: Vec<u8> = buffer(
        &["server", "GEMINI_CLI=1"],
        &["PATH=/usr/bin", "CLAUDE_CODE_SESSION_ID=abc"],
        b"\0executable_path=/opt/tool/bin/server\0\0\0",
    );
    assert_eq!(
        parse_procargs_environment(&bytes, true, &NAMES),
        Ok(vec!["CLAUDE_CODE_SESSION_ID"])
    );
    let none: Vec<u8> = buffer(&["server"], &["PATH=/usr/bin"], b"\0");
    assert_eq!(
        parse_procargs_environment(&none, true, &NAMES),
        Ok(Vec::new())
    );
}

#[test]
fn a_cut_buffer_is_inconsistent_and_not_no_marker() {
    let bytes: Vec<u8> = buffer(&["server", "--port"], &["GEMINI_CLI=1"], b"\0");
    // The written length filled the buffer.
    assert_eq!(
        parse_procargs_environment(&bytes, false, &NAMES),
        Err(QueryFailure::Inconsistent)
    );
    // The arguments end before the count.
    let short: Vec<u8> = bytes.get(..bytes.len() - 25).unwrap().to_vec();
    assert_eq!(
        parse_procargs_environment(&short, true, &NAMES),
        Err(QueryFailure::Inconsistent)
    );
    // An environment string with no NUL.
    let mut open: Vec<u8> = buffer(&["server"], &["PATH=/usr/bin"], b"");
    open.extend_from_slice(b"GEMINI_CLI=1");
    assert_eq!(
        parse_procargs_environment(&open, true, &NAMES),
        Err(QueryFailure::Inconsistent)
    );
    assert_eq!(
        parse_procargs_environment(b"\x01\0", true, &NAMES),
        Err(QueryFailure::Inconsistent)
    );
}
