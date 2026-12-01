//! Table tests of the session attribution with synthetic snapshots.

use std::str::FromStr;

use super::{
    AgentKind, AgentLiveness, ProcessKey, SessionAttribution, SessionId, SessionMarkers,
    SessionProcess, SessionReport, SessionSnapshot, SessionState, attribute_sessions,
};
use crate::file::LosslessPath;
use crate::observation::{Reading, UnavailableReason};
use crate::process::{Pid, ProcessStartTime, Uid};

const USER: u32 = 501;

fn pid(value: i32) -> Pid {
    Pid::new(value).unwrap()
}

fn start(value: u64) -> ProcessStartTime {
    ProcessStartTime::new(value)
}

fn key(process: i32, started: u64) -> ProcessKey {
    ProcessKey {
        pid: pid(process),
        start_time: start(started),
    }
}

/// A process of the user with no marker.
fn process(process: i32, parent: i32, started: u64, executable: &str) -> SessionProcess {
    SessionProcess {
        pid: pid(process),
        start_time: Some(start(started)),
        parent_pid: Some(pid(parent)),
        uid: Uid::new(USER),
        executable: Some(LosslessPath::from_bytes(executable).unwrap()),
        markers: Reading::Available(SessionMarkers::default()),
    }
}

fn marked(mut base: SessionProcess, names: &[&str]) -> SessionProcess {
    base.markers = Reading::Available(SessionMarkers::from_names(names.iter().copied()));
    base
}

fn report(processes: Vec<SessionProcess>) -> SessionReport {
    report_with_launchd(processes, Reading::Available(SessionMarkers::default()))
}

/// The report of `processes` with the reading `launchd` of the environment
/// of the launchd user domain.
fn report_with_launchd(
    processes: Vec<SessionProcess>,
    launchd: Reading<SessionMarkers>,
) -> SessionReport {
    attribute_sessions(&SessionSnapshot {
        principal: Uid::new(USER),
        processes,
        launchd_markers: launchd,
        complete: true,
    })
}

const CLAUDE: &str = "/Users/u/.local/share/claude/versions/2.1.0";
const SHELL: &str = "/bin/zsh";
const SERVER: &str = "/Users/u/project/node_modules/.bin/server";
const CHILD: [&str; 1] = ["CLAUDE_CODE_CHILD_SESSION"];
const WITH_ID: [&str; 2] = ["CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_SESSION_ID"];

#[test]
fn an_open_session_has_its_attached_processes() {
    let report: SessionReport = report(vec![
        process(100, 50, 1_000, CLAUDE),
        marked(process(200, 100, 2_000, SHELL), &WITH_ID),
        marked(process(300, 200, 3_000, SERVER), &WITH_ID),
    ]);
    let agent: ProcessKey = key(100, 1_000);
    let open = SessionId::Open {
        kind: AgentKind::ClaudeCode,
        agent,
    };
    let session = report.session(&open).unwrap();
    assert_eq!(session.state, SessionState::Open);
    assert_eq!(session.processes, vec![key(200, 2_000), key(300, 3_000)]);
    let server = report.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Attached);
    assert_eq!(server.agent, Some(agent));
    assert!(!server.leftover);
    assert_eq!(
        report.liveness.get(&AgentKind::ClaudeCode),
        Some(&AgentLiveness::Alive)
    );
}

#[test]
fn a_closed_session_has_its_leftovers() {
    // The agent and its shell exited, and `launchd` adopted the server.
    let report: SessionReport = report(vec![
        process(90, 1, 500, SHELL),
        marked(process(300, 1, 3_000, SERVER), &WITH_ID),
        marked(process(301, 300, 3_100, SERVER), &CHILD),
    ]);
    let closed = report
        .session(&SessionId::Closed(AgentKind::ClaudeCode))
        .unwrap();
    assert_eq!(closed.state, SessionState::Closed);
    assert_eq!(closed.processes, vec![key(300, 3_000), key(301, 3_100)]);
    for leftover in [key(300, 3_000), key(301, 3_100)] {
        let attributed = report.process(&leftover).unwrap();
        assert_eq!(attributed.attribution, SessionAttribution::Detached);
        assert!(attributed.leftover);
    }
    assert_eq!(
        report.liveness.get(&AgentKind::ClaudeCode),
        Some(&AgentLiveness::NotAlive)
    );
}

#[test]
fn a_detached_process_of_an_open_session_is_not_a_leftover() {
    // The shell that started the server exited, and the agent is alive.
    let report: SessionReport = report(vec![
        process(100, 50, 1_000, CLAUDE),
        marked(process(300, 1, 3_000, SERVER), &WITH_ID),
    ]);
    let server = report.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Detached);
    assert!(!server.leftover);
    assert_eq!(
        server.sessions,
        vec![SessionId::Unknown(AgentKind::ClaudeCode)]
    );
    assert!(
        report
            .session(&SessionId::Closed(AgentKind::ClaudeCode))
            .is_none()
    );
}

#[test]
fn a_reused_pid_ends_the_chain() {
    // PID 100 is now a later process than the server: the agent exited.
    let report: SessionReport = report(vec![
        process(100, 50, 9_000, "/usr/bin/vim"),
        marked(process(300, 100, 3_000, SERVER), &["GEMINI_CLI"]),
    ]);
    let server = report.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Detached);
    assert!(server.leftover);
    assert_eq!(
        server.sessions,
        vec![SessionId::Closed(AgentKind::GeminiCli)]
    );
}

#[test]
fn the_process_that_gave_the_marker_is_the_agent() {
    // An install through an interpreter: the path does not show the agent,
    // but it is the parent with no marker of a process with the marker.
    let report: SessionReport = report(vec![
        process(100, 50, 1_000, "/opt/homebrew/bin/node"),
        marked(process(200, 100, 2_000, SHELL), &["GEMINI_CLI"]),
    ]);
    let shell = report.process(&key(200, 2_000)).unwrap();
    assert_eq!(shell.attribution, SessionAttribution::Attached);
    assert_eq!(shell.agent, Some(key(100, 1_000)));
}

#[test]
fn an_interpreter_with_no_marker_makes_the_liveness_unknown() {
    let report: SessionReport = report(vec![
        process(100, 50, 1_000, "/opt/homebrew/bin/node"),
        marked(process(300, 1, 3_000, SERVER), &["GEMINI_CLI"]),
    ]);
    let server = report.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Detached);
    assert!(!server.leftover);
    assert_eq!(
        report.liveness.get(&AgentKind::GeminiCli),
        Some(&AgentLiveness::Unknown)
    );
    // An interpreter with the marker is a process that the agent started.
    let report: SessionReport = report_of_marked_node();
    assert!(report.process(&key(300, 3_000)).unwrap().leftover);
}

fn report_of_marked_node() -> SessionReport {
    report(vec![marked(
        process(300, 1, 3_000, "/opt/homebrew/bin/node"),
        &["GEMINI_CLI"],
    )])
}

#[test]
fn unknown_readings_never_make_a_leftover() {
    // The marker reading of a parent is not known.
    let mut parent: SessionProcess = process(200, 1, 2_000, SHELL);
    parent.markers = Reading::Unavailable(UnavailableReason::PermissionDenied);
    let report_a: SessionReport = report(vec![
        parent.clone(),
        marked(process(300, 200, 3_000, SERVER), &CHILD),
    ]);
    let server = report_a.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Unknown);
    assert!(!server.leftover);
    assert_eq!(report_a.unreadable, 1);

    // A process with no executable evidence can be an agent.
    let mut hidden: SessionProcess = process(400, 1, 500, SHELL);
    hidden.executable = None;
    let report_b: SessionReport =
        report(vec![hidden, marked(process(300, 1, 3_000, SERVER), &CHILD)]);
    assert!(!report_b.process(&key(300, 3_000)).unwrap().leftover);
    assert_eq!(
        report_b.liveness.get(&AgentKind::ClaudeCode),
        Some(&AgentLiveness::Unknown)
    );

    // A snapshot that is not complete.
    let incomplete: SessionReport = attribute_sessions(&SessionSnapshot {
        principal: Uid::new(USER),
        processes: vec![marked(process(300, 1, 3_000, SERVER), &CHILD)],
        launchd_markers: Reading::Available(SessionMarkers::default()),
        complete: false,
    });
    assert!(!incomplete.process(&key(300, 3_000)).unwrap().leftover);

    // A process with no start time attributes nothing.
    let mut no_start: SessionProcess = marked(process(300, 1, 3_000, SERVER), &CHILD);
    no_start.start_time = None;
    let report_c: SessionReport = report(vec![no_start]);
    assert_eq!(report_c.processes.len(), 0);
    assert_eq!(report_c.unreadable, 1);
}

#[test]
fn a_parent_with_no_start_time_makes_the_attribution_unknown() {
    let mut parent: SessionProcess = marked(process(200, 1, 2_000, SHELL), &CHILD);
    parent.start_time = None;
    let report: SessionReport = report(vec![
        parent,
        marked(process(300, 200, 3_000, SERVER), &CHILD),
    ]);
    assert_eq!(
        report.process(&key(300, 3_000)).unwrap().attribution,
        SessionAttribution::Unknown
    );
}

#[test]
fn a_name_never_makes_a_member_and_another_user_is_ignored() {
    // A process of the agent path with no marker is not a member of a
    // session; a marked process of another user is not in the report.
    let mut other: SessionProcess = marked(process(500, 1, 3_000, SERVER), &CHILD);
    other.uid = Uid::new(USER + 1);
    let report: SessionReport = report(vec![process(100, 50, 1_000, CLAUDE), other]);
    assert_eq!(report.processes.len(), 0);
    let open = report
        .session(&SessionId::Open {
            kind: AgentKind::ClaudeCode,
            agent: key(100, 1_000),
        })
        .unwrap();
    assert_eq!(open.processes.len(), 0);
}

#[test]
fn a_process_with_two_kinds_is_a_leftover_only_for_both() {
    // No Claude Code agent is alive, but a Gemini CLI agent is.
    let report: SessionReport = report(vec![
        process(100, 50, 1_000, "/opt/homebrew/bin/gemini"),
        marked(
            process(300, 1, 3_000, SERVER),
            &["GEMINI_CLI", "CLAUDE_CODE_CHILD_SESSION"],
        ),
    ]);
    let server = report.process(&key(300, 3_000)).unwrap();
    assert_eq!(server.attribution, SessionAttribution::Detached);
    assert!(!server.leftover);
}

#[test]
fn a_session_identity_has_a_text_form_that_parses_back() {
    for id in [
        SessionId::Open {
            kind: AgentKind::ClaudeCode,
            agent: key(4_321, 1_794_830_400_250_000),
        },
        SessionId::Closed(AgentKind::GeminiCli),
        SessionId::Unknown(AgentKind::ClaudeCode),
    ] {
        let text: String = id.to_string();
        assert_eq!(SessionId::from_str(&text), Ok(id));
    }
    assert_eq!(
        SessionId::Closed(AgentKind::ClaudeCode).to_string(),
        "ses-claude_code-closed"
    );
    for bad in [
        "",
        "ses-",
        "ses-claude_code",
        "ses-claude_code-",
        "ses-claude_code-12",
        "ses-claude_code-0-5",
        "ses-claude_code-012-5",
        "ses-claude_code-12-x",
        "ses-other-closed",
        "ses-claude_code-closed-1",
    ] {
        assert!(SessionId::from_str(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_marker_in_the_launchd_domain_makes_a_chain_to_launchd_unknown() {
    // The agent exited, and `launchd` is the parent of the server. With the
    // marker of the kind in the environment of the launchd user domain,
    // `launchd` could have given the marker: no process is a leftover.
    let processes = || {
        vec![
            marked(process(300, 1, 3_000, SERVER), &WITH_ID),
            marked(process(301, 300, 3_100, SERVER), &CHILD),
            // A chain that ends at a parent of another user is not changed.
            marked(process(400, 77, 4_000, SERVER), &CHILD),
        ]
    };
    let in_domain: SessionReport = report_with_launchd(
        processes(),
        Reading::Available(SessionMarkers::from_names(["CLAUDE_CODE_CHILD_SESSION"])),
    );
    for unknown in [key(300, 3_000), key(301, 3_100)] {
        let attributed = in_domain.process(&unknown).unwrap();
        assert_eq!(attributed.attribution, SessionAttribution::Unknown);
        assert!(!attributed.leftover);
        assert_eq!(
            attributed.sessions,
            vec![SessionId::Unknown(AgentKind::ClaudeCode)]
        );
    }
    let other = in_domain.process(&key(400, 4_000)).unwrap();
    assert_eq!(other.attribution, SessionAttribution::Detached);
    assert!(other.leftover);

    // A marker of another kind in the domain does not change the chain.
    let other_kind: SessionReport = report_with_launchd(
        processes(),
        Reading::Available(SessionMarkers::from_names(["GEMINI_CLI"])),
    );
    assert!(other_kind.process(&key(300, 3_000)).unwrap().leftover);

    // A reading that is not known is not "no marker".
    let not_known: SessionReport = report_with_launchd(
        processes(),
        Reading::Unavailable(UnavailableReason::Unsupported),
    );
    for unknown in [key(300, 3_000), key(301, 3_100)] {
        let attributed = not_known.process(&unknown).unwrap();
        assert_eq!(attributed.attribution, SessionAttribution::Unknown);
        assert!(!attributed.leftover);
    }
    assert!(not_known.process(&key(400, 4_000)).unwrap().leftover);
    assert!(
        not_known
            .session(&SessionId::Closed(AgentKind::ClaudeCode))
            .is_some_and(|session| session.processes == vec![key(400, 4_000)])
    );
}
