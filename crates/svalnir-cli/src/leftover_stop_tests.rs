//! `processes stop --session` and `--closed-sessions` with disposable
//! children of the test (`docs/INTERFACES.md` section 4).
//!
//! The session report of the host does not show a child of the test as a
//! leftover: its parent, this test process, is alive. A seam of the test
//! makes the child a leftover in the report of the plan. The executor then
//! reads the host again before the signal, finds the child attached, and
//! sends no signal. No test signals a process that it did not start.

use std::sync::Arc;

use svalnir_core::session::{
    AttributedProcess, ProcessKey, Session, SessionAttribution, SessionId, SessionMarkers,
    SessionReport, SessionState,
};

use crate::environment::Environment;
use crate::intervention_tests::{ChildGuard, World, json, spawn_child, world_for_stop};
use crate::output::ExitStatus;
use crate::seams::SessionReading;

/// A report in which `child` is a leftover of a closed session of Gemini
/// CLI.
fn leftover_report(child: &ChildGuard) -> SessionReading {
    let pid = child.pid();
    let info = svalnir_agent::platform::process::DarwinProcessSource::new();
    let start = {
        use svalnir_agent::platform::process::ProcessSource as _;
        info.process_info(pid).unwrap().start_time
    };
    let key = ProcessKey {
        pid,
        start_time: start,
    };
    SessionReading(Arc::new(move |report: &mut SessionReport| {
        let id = SessionId::Closed(svalnir_core::session::AgentKind::GeminiCli);
        // The test process can run in a session of a coding agent, and the
        // child inherits its markers: the entry of the host is replaced.
        report.processes.retain(|process| process.process != key);
        for session in &mut report.sessions {
            session.processes.retain(|process| *process != key);
        }
        report.processes.push(AttributedProcess {
            process: key,
            markers: SessionMarkers::from_names(["GEMINI_CLI"]),
            attribution: SessionAttribution::Detached,
            agent: None,
            leftover: true,
            sessions: vec![id],
        });
        report.sessions.push(Session {
            id,
            kind: id.kind(),
            state: SessionState::Closed,
            agent: None,
            processes: vec![key],
        });
    }))
}

fn with_reading(world: &World, reading: SessionReading) -> Environment {
    let mut environment: Environment = world.environment.clone();
    environment.seams.test.session_reading = Some(reading);
    environment
}

#[test]
fn a_leftover_whose_facts_do_not_hold_on_the_host_gets_no_signal() {
    let world: World = world_for_stop();
    let mut child: ChildGuard = spawn_child(false);
    let environment: Environment = with_reading(&world, leftover_report(&child));
    let stop = json(
        &environment,
        &[
            "processes",
            "stop",
            "--closed-sessions",
            "--grace",
            "2s",
            "--yes",
        ],
    );
    let result = stop.result();
    let operation = &result["operation"];
    assert_eq!(
        operation["target_results"][0]["effect"], "Skipped",
        "{} {}",
        stop.stdout, stop.stderr
    );
    let code = &operation["target_results"][0]["failure"]["code"];
    assert!(
        code == "session_changed" || code == "session_fact_unknown",
        "{code}"
    );
    assert!(!child.has_exited(), "the command signaled the child");
    // The plan has one process target with the sealed facts.
    {
        use svalnir_core::action::{Journal as _, TargetBinding};
        let journal = crate::commands::session::open_journal(&world.environment)
            .ok()
            .unwrap();
        let plan_id = svalnir_core::id::PlanId::new(result["plan_id"].as_str().unwrap()).unwrap();
        let plan = journal.plan(&plan_id).unwrap().unwrap();
        let [bound] = plan.targets.as_slice() else {
            panic!("the plan has one target for the one leftover");
        };
        let TargetBinding::Process(binding) = &bound.binding else {
            panic!("a leftover is a target of one process");
        };
        assert_eq!(binding.process.pid, child.pid());
        assert_eq!(
            binding.session.as_ref().map(|facts| facts.attribution),
            Some(SessionAttribution::Detached)
        );
    }
}

#[test]
fn a_protected_leftover_is_left_out_with_its_reason() {
    let world: World = World::new();
    let program = std::env::current_exe().unwrap();
    let canonical = std::fs::canonicalize(&program).unwrap();
    world.activate(
        &format!(
            "schema_version = 1\n\n[protections]\nprotected_executable_paths = [\"{}\"]\n",
            canonical.display()
        ),
        "none",
    );
    let child: ChildGuard = spawn_child(false);
    let environment: Environment = with_reading(&world, leftover_report(&child));
    let stop = json(
        &environment,
        &["processes", "stop", "--closed-sessions", "--yes"],
    );
    assert_eq!(stop.status, ExitStatus::Unavailable, "{}", stop.stdout);
    let text: String = stop.stdout.clone();
    assert!(text.contains("target_not_eligible"), "{text}");
    assert!(text.contains("protected_executable_path"), "{text}");
    drop(child);
}

#[test]
fn a_session_that_is_not_closed_or_not_valid_is_refused() {
    let world: World = world_for_stop();
    let open = json(
        &world.environment,
        &[
            "processes",
            "stop",
            "--session",
            "ses-gemini_cli-unknown",
            "--yes",
        ],
    );
    assert_eq!(open.status, ExitStatus::Unavailable, "{}", open.stdout);
    assert!(
        open.stdout.contains("session_not_closed"),
        "{}",
        open.stdout
    );
    let invalid = json(
        &world.environment,
        &["processes", "stop", "--session", "pg-1-2", "--yes"],
    );
    assert_eq!(invalid.status, ExitStatus::Usage, "{}", invalid.stdout);
    assert!(
        invalid.stdout.contains("invalid_session"),
        "{}",
        invalid.stdout
    );
    // A selection with no leftover in the reading.
    let none = json(
        &world.environment,
        &[
            "processes",
            "stop",
            "--session",
            "ses-gemini_cli-closed",
            "--yes",
        ],
    );
    assert!(none.stdout.contains("no_leftover"), "{}", none.stdout);
}

/// Gives `child` the application association that macOS gives a process
/// whose responsible process is a terminal application.
fn attributed_to_terminal(environment: &mut Environment, child: &ChildGuard) {
    use svalnir_agent::platform::process::{ProcessSnapshot, ProcessSource as _};
    use svalnir_core::id::ApplicationInstanceId;
    use svalnir_core::process::{AttributionMethod, ProcessAssociation};

    let pid = child.pid();
    let start = svalnir_agent::platform::process::DarwinProcessSource::new()
        .process_info(pid)
        .unwrap()
        .start_time;
    environment.seams.test.process_reading = Some(crate::seams::ProcessReading(Arc::new(
        move |snapshot: &mut ProcessSnapshot| {
            for record in &mut snapshot.records {
                if record.identity.pid == pid && record.identity.start_time == start {
                    record.identity.association = ProcessAssociation::Application {
                        instance_id: ApplicationInstanceId::new("app-1-2").unwrap(),
                        bundle_identifier: "com.example.terminal".to_owned(),
                        attribution: AttributionMethod::ResponsibleProcess,
                    };
                }
            }
        },
    )));
}

#[test]
fn a_leftover_that_an_application_has_is_named_and_not_stopped() {
    let world: World = world_for_stop();
    let mut child: ChildGuard = spawn_child(false);
    let mut environment: Environment = with_reading(&world, leftover_report(&child));
    attributed_to_terminal(&mut environment, &child);
    let stop = json(
        &environment,
        &["processes", "stop", "--closed-sessions", "--yes"],
    );
    assert_eq!(stop.status, ExitStatus::Unavailable, "{}", stop.stdout);
    let text: String = stop.stdout.clone();
    assert!(text.contains("target_not_eligible"), "{text}");
    assert!(
        text.contains("attributed to application com.example.terminal"),
        "{text}"
    );
    assert!(
        text.contains(&format!("PID {} (", child.pid().get())),
        "{text}"
    );
    assert!(!child.has_exited(), "the command signaled the child");
    // No plan was made.
    assert_eq!(stop.error_code(), "target_not_eligible");
    assert!(text.contains("\"plan_id\":null"), "{text}");
}
