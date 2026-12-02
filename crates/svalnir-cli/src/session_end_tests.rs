//! `processes stop --end-session` with disposable children of the test
//! (`docs/INTERFACES.md` section 4, `SES-09`).
//!
//! A seam of the test makes one child the agent of an open session of
//! Claude Code and a second child an attached process of it, and a second
//! seam gives the session record of the agent. The plan binds the two
//! children with no session facts, and the executor checks their identity
//! again before each signal. No test signals a process that it did not
//! start.

use std::sync::Arc;
use std::time::{Duration, Instant};

use svalnir_core::file::LosslessPath;
use svalnir_core::session::{
    AgentKind, AttributedProcess, ProcessKey, RecordReading, Session, SessionAttribution,
    SessionId, SessionMarkers, SessionRecord, SessionReport, SessionState, SessionStatus,
};

use crate::environment::Environment;
use crate::intervention_tests::{ChildGuard, World, json, spawn_child, world_for_stop};
use crate::output::ExitStatus;
use crate::seams::{SessionReading, SessionRecordReading};

fn key_of(child: &ChildGuard) -> ProcessKey {
    use svalnir_agent::platform::process::ProcessSource as _;
    let pid = child.pid();
    let start = svalnir_agent::platform::process::DarwinProcessSource::new()
        .process_info(pid)
        .unwrap()
        .start_time;
    ProcessKey {
        pid,
        start_time: start,
    }
}

/// A report with an open session of Claude Code whose agent is `agent`
/// and whose attached process is `attached`.
fn open_session(agent: ProcessKey, attached: ProcessKey) -> SessionReading {
    SessionReading(Arc::new(move |report: &mut SessionReport| {
        let id = SessionId::Open {
            kind: AgentKind::ClaudeCode,
            agent,
        };
        // The test process can run in a session of a coding agent, and the
        // children inherit its markers: the entries of the host go.
        report
            .processes
            .retain(|process| process.process != agent && process.process != attached);
        for session in &mut report.sessions {
            session
                .processes
                .retain(|process| *process != agent && *process != attached);
        }
        report.processes.push(AttributedProcess {
            process: attached,
            markers: SessionMarkers::from_names(["CLAUDE_CODE_CHILD_SESSION"]),
            attribution: SessionAttribution::Attached,
            agent: Some(agent),
            leftover: false,
            sessions: vec![id],
        });
        report.sessions.push(Session {
            id,
            kind: AgentKind::ClaudeCode,
            state: SessionState::Open,
            agent: Some(agent),
            processes: vec![attached],
        });
    }))
}

fn record(status: SessionStatus) -> SessionRecordReading {
    SessionRecordReading(Arc::new(move |_agent: ProcessKey| RecordReading::Present {
        record: SessionRecord {
            session_id: "fixture-session".to_owned(),
            working_directory: LosslessPath::from_bytes(b"/Users/fixture/p/alpha".to_vec())
                .unwrap(),
            status: status.clone(),
            status_since: None,
        },
    }))
}

struct Fixture {
    world: World,
    agent: ChildGuard,
    attached: ChildGuard,
    session: String,
}

fn fixture(status: SessionStatus) -> (Fixture, Environment) {
    let world: World = world_for_stop();
    let agent: ChildGuard = spawn_child(false);
    let attached: ChildGuard = spawn_child(false);
    let (agent_key, attached_key) = (key_of(&agent), key_of(&attached));
    let mut environment: Environment = world.environment.clone();
    environment.seams.test.session_reading = Some(open_session(agent_key, attached_key));
    environment.seams.test.session_record = Some(record(status));
    let session: String = SessionId::Open {
        kind: AgentKind::ClaudeCode,
        agent: agent_key,
    }
    .to_string();
    (
        Fixture {
            world,
            agent,
            attached,
            session,
        },
        environment,
    )
}

fn wait_exit(child: &mut ChildGuard) -> bool {
    let limit: Instant = Instant::now() + Duration::from_secs(10);
    while Instant::now() < limit {
        if child.has_exited() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn an_idle_session_is_ended_with_one_plan_for_the_agent_and_its_processes() {
    let (mut fixture, environment) = fixture(SessionStatus::Idle);
    let stop = json(
        &environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--grace",
            "2s",
            "--yes",
        ],
    );
    assert_eq!(
        stop.status,
        ExitStatus::Success,
        "{} {}",
        stop.stdout,
        stop.stderr
    );
    let result = stop.result();
    // The plan binds the agent first, then the attached process, each with
    // no sealed session facts.
    {
        use svalnir_core::action::{Journal as _, TargetBinding};
        let journal = crate::commands::session::open_journal(&fixture.world.environment)
            .ok()
            .unwrap();
        let plan_id = svalnir_core::id::PlanId::new(result["plan_id"].as_str().unwrap()).unwrap();
        let plan = journal.plan(&plan_id).unwrap().unwrap();
        let bound: Vec<_> = plan
            .targets
            .iter()
            .map(|target| match &target.binding {
                TargetBinding::Process(binding) => {
                    assert_eq!(binding.session, None);
                    binding.process.pid
                }
                _ => panic!("a process of a session is a target of one process"),
            })
            .collect();
        assert_eq!(bound, vec![fixture.agent.pid(), fixture.attached.pid()]);
    }
    assert!(
        wait_exit(&mut fixture.agent),
        "the agent child did not exit"
    );
    assert!(
        wait_exit(&mut fixture.attached),
        "the attached child did not exit"
    );
    assert_eq!(result["operation"]["state"], "Completed", "{}", stop.stdout);
}

#[test]
fn a_busy_session_needs_the_explicit_option_and_its_question_says_that_work_is_lost() {
    let (mut fixture, environment) = fixture(SessionStatus::Busy);
    let refused = json(
        &environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--yes",
        ],
    );
    assert_eq!(refused.error_code(), "session_busy", "{}", refused.stdout);
    assert!(refused.stdout.contains("allow-busy"), "{}", refused.stdout);
    assert!(
        refused.stdout.contains("\"plan_id\":null"),
        "{}",
        refused.stdout
    );
    assert!(
        !fixture.agent.has_exited(),
        "a refused request signaled the agent"
    );
    assert!(!fixture.attached.has_exited());

    let ended = json(
        &environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--allow-busy",
            "--grace",
            "2s",
            "--yes",
        ],
    );
    assert_eq!(
        ended.status,
        ExitStatus::Success,
        "{} {}",
        ended.stdout,
        ended.stderr
    );
    assert!(wait_exit(&mut fixture.agent));
    assert!(wait_exit(&mut fixture.attached));
}

#[test]
fn the_question_states_that_work_in_progress_is_lost() {
    let (fixture, environment) = fixture(SessionStatus::Busy);
    // A terminal, and the user does not approve: the question is printed,
    // and nothing is applied.
    let mut asked_environment: Environment = environment.clone();
    asked_environment.seams.test.answers = Some(Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::from(["n".to_owned()]),
    )));
    let asked = json(
        &asked_environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--allow-busy",
        ],
    );
    assert_eq!(asked.error_code(), "approval_declined", "{}", asked.stdout);
    assert!(
        asked.stderr.contains("work in progress of the session"),
        "{}",
        asked.stderr
    );
    assert!(
        asked.stderr.contains("The session record says: busy."),
        "{}",
        asked.stderr
    );
    drop(fixture);
}

#[test]
fn an_agent_that_macos_attributes_to_an_application_is_named_and_not_stopped() {
    use svalnir_agent::platform::process::ProcessSnapshot;
    use svalnir_core::id::ApplicationInstanceId;
    use svalnir_core::process::{AttributionMethod, ProcessAssociation};

    let (mut fixture, mut environment) = fixture(SessionStatus::Idle);
    let agent_key: ProcessKey = key_of(&fixture.agent);
    environment.seams.test.process_reading = Some(crate::seams::ProcessReading(Arc::new(
        move |snapshot: &mut ProcessSnapshot| {
            for record in &mut snapshot.records {
                if record.identity.pid == agent_key.pid
                    && record.identity.start_time == agent_key.start_time
                {
                    record.identity.association = ProcessAssociation::Application {
                        instance_id: ApplicationInstanceId::new("app-1-2").unwrap(),
                        bundle_identifier: "com.example.editor".to_owned(),
                        attribution: AttributionMethod::ResponsibleProcess,
                    };
                }
            }
        },
    )));
    let stop = json(
        &environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--grace",
            "2s",
            "--yes",
        ],
    );
    // A plan that does not bind the agent would not end the session: the
    // command refuses, names the cause, makes no plan, and signals nothing.
    assert_eq!(
        stop.error_code(),
        "session_agent_not_target",
        "{}",
        stop.stdout
    );
    assert!(
        stop.stdout
            .contains("attributed to application com.example.editor"),
        "{}",
        stop.stdout
    );
    assert!(stop.stdout.contains("\"plan_id\":null"), "{}", stop.stdout);
    assert!(
        !fixture.agent.has_exited(),
        "the command signaled the agent"
    );
    assert!(
        !fixture.attached.has_exited(),
        "the command signaled the attached process"
    );
}

/// A plan of an earlier request that the user declined is not applied when
/// the session became busy and the new request has no `--allow-busy`.
#[test]
fn an_earlier_plan_of_a_session_that_became_busy_needs_the_consent_again() {
    let (mut fixture, mut environment) = fixture(SessionStatus::Idle);
    let mut asked: Environment = environment.clone();
    asked.seams.test.answers = Some(Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::from(["n".to_owned()]),
    )));
    let declined = json(
        &asked,
        &["processes", "stop", "--end-session", &fixture.session],
    );
    assert_eq!(
        declined.error_code(),
        "approval_declined",
        "{}",
        declined.stdout
    );
    // The record now says busy.
    environment.seams.test.session_record = Some(record(SessionStatus::Busy));
    let refused = json(
        &environment,
        &[
            "processes",
            "stop",
            "--end-session",
            &fixture.session,
            "--yes",
        ],
    );
    assert_eq!(refused.error_code(), "session_busy", "{}", refused.stdout);
    assert!(!fixture.agent.has_exited(), "the earlier plan was applied");
    assert!(
        !fixture.attached.has_exited(),
        "the earlier plan was applied"
    );
}

#[test]
fn a_closed_or_invalid_session_is_refused_with_no_plan() {
    let world: World = world_for_stop();
    let closed = json(
        &world.environment,
        &[
            "processes",
            "stop",
            "--end-session",
            "ses-claude_code-closed",
            "--yes",
        ],
    );
    assert_eq!(closed.error_code(), "session_not_open", "{}", closed.stdout);
    let invalid = json(
        &world.environment,
        &["processes", "stop", "--end-session", "pg-1-2", "--yes"],
    );
    assert_eq!(
        invalid.error_code(),
        "invalid_session",
        "{}",
        invalid.stdout
    );
    // An open session that the reading does not have.
    let gone = json(
        &world.environment,
        &[
            "processes",
            "stop",
            "--end-session",
            "ses-claude_code-99999-1",
            "--yes",
        ],
    );
    assert_eq!(gone.error_code(), "session_not_found", "{}", gone.stdout);
}

/// `processes show --command-line` (`GUI-09`): the arguments of a
/// disposable child show with the option and not without it, and no file
/// of the state directory of the test has the argument text.
#[test]
fn the_command_line_of_one_process_shows_only_on_request_and_is_not_stored() {
    let world: World = world_for_stop();
    let child: ChildGuard = spawn_child(false);
    let key: ProcessKey = key_of(&child);
    let target: String = svalnir_agent::platform::process::generation_id(key.pid, key.start_time)
        .unwrap()
        .to_string();
    // The child runs the test binary with `--ignored --exact NAME`.
    let marker: &str = "intervention_tests::child_entry";
    let plain = json(
        &world.environment,
        &["processes", "show", "--target", &target],
    );
    assert_eq!(plain.status, ExitStatus::Success, "{}", plain.stdout);
    assert!(!plain.stdout.contains(marker), "{}", plain.stdout);
    assert!(!plain.stdout.contains("command_line"), "{}", plain.stdout);

    let asked = json(
        &world.environment,
        &["processes", "show", "--target", &target, "--command-line"],
    );
    assert_eq!(asked.status, ExitStatus::Success, "{}", asked.stdout);
    let line = &asked.result()["command_line"];
    let arguments: Vec<&str> = line["arguments"]
        .as_array()
        .unwrap_or_else(|| panic!("{}", asked.stdout))
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(arguments.contains(&"--exact"), "{arguments:?}");
    assert!(arguments.contains(&marker), "{arguments:?}");
    assert_eq!(line["truncated"], false);
    assert!(asked.stderr.is_empty() || !asked.stderr.contains(marker));
    // The text form has the line and the statement.
    let text = crate::intervention_tests::run(
        &world.environment,
        &["processes", "show", "--target", &target, "--command-line"],
    );
    assert!(text.stdout.contains("Command line\n"), "{}", text.stdout);
    assert!(text.stdout.contains(marker), "{}", text.stdout);
    assert!(text.stdout.contains("does not store it"), "{}", text.stdout);
    // No file of the state directory, the journal and the logs of the
    // test included, has the argument text.
    if let Ok(state) = world.environment.state_directory() {
        let mut pending: Vec<std::path::PathBuf> = vec![state];
        while let Some(path) = pending.pop() {
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&path) {
                    pending.extend(entries.flatten().map(|entry| entry.path()));
                }
            } else if metadata.is_file() {
                let bytes: Vec<u8> = std::fs::read(&path).unwrap_or_default();
                assert!(
                    !bytes
                        .windows(marker.len())
                        .any(|window| window == marker.as_bytes()),
                    "{} has the argument text",
                    path.display()
                );
            }
        }
    }
    drop(child);
}
