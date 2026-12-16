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

/// The first PID of the synthetic leftovers. macOS gives no process a PID
/// above 99999, so no process has one of these PIDs.
const SYNTHETIC_PID: i32 = 200_000;

/// A reading with `count` synthetic leftovers of the closed session of
/// Gemini CLI: copies of the inventory record of `child` with a PID that
/// no process has. The executor of a plan that binds them finds no
/// process, so no signal can reach a process.
fn many_leftovers(environment: &mut Environment, child: &ChildGuard, count: i32) {
    many_leftovers_with_root(environment, child, count, 0);
}

/// [`many_leftovers`], with the first `root` leftovers owned by root, so
/// that a hard protection leaves them out.
fn many_leftovers_with_root(
    environment: &mut Environment,
    child: &ChildGuard,
    count: i32,
    root: i32,
) {
    use svalnir_agent::platform::process::{
        DarwinProcessSource, ProcessSnapshot, ProcessSource as _, generation_id,
    };
    use svalnir_core::process::{Pid, ProcessAssociation};

    let pid = child.pid();
    let start = DarwinProcessSource::new()
        .process_info(pid)
        .unwrap()
        .start_time;
    let pids: Vec<Pid> = (0..count)
        .map(|index| Pid::new(SYNTHETIC_PID + index).unwrap())
        .collect();
    let snapshot_pids: Vec<Pid> = pids.clone();
    environment.seams.test.process_reading = Some(crate::seams::ProcessReading(Arc::new(
        move |snapshot: &mut ProcessSnapshot| {
            let template = snapshot
                .records
                .iter()
                .find(|record| record.identity.pid == pid && record.identity.start_time == start)
                .cloned()
                .unwrap_or_else(|| panic!("the inventory has no record of the child"));
            for synthetic in &snapshot_pids {
                let mut record = template.clone();
                record.identity.pid = *synthetic;
                record.identity.generation_id = generation_id(*synthetic, start).unwrap();
                record.identity.association = ProcessAssociation::Unattributed;
                if synthetic.get() < SYNTHETIC_PID + root {
                    record.identity.uid = svalnir_core::process::Uid::new(0);
                }
                snapshot.records.push(record);
            }
        },
    )));
    environment.seams.test.session_reading = Some(SessionReading(Arc::new(
        move |report: &mut SessionReport| {
            let id = SessionId::Closed(svalnir_core::session::AgentKind::GeminiCli);
            let keys: Vec<ProcessKey> = pids
                .iter()
                .map(|synthetic| ProcessKey {
                    pid: *synthetic,
                    start_time: start,
                })
                .collect();
            // Only the synthetic processes are leftovers of the reading.
            for process in &mut report.processes {
                process.leftover = false;
            }
            report.sessions.retain(|session| session.id != id);
            for key in &keys {
                report.processes.push(AttributedProcess {
                    process: *key,
                    markers: SessionMarkers::from_names(["GEMINI_CLI"]),
                    attribution: SessionAttribution::Detached,
                    agent: None,
                    leftover: true,
                    sessions: vec![id],
                });
            }
            report.sessions.push(Session {
                id,
                kind: id.kind(),
                state: SessionState::Closed,
                agent: None,
                processes: keys,
            });
        },
    )));
}

/// A holder of the coordinator lock of `world` that serves no request, in
/// place of an agent: each plan is recorded and queued, and nothing runs.
fn silent_agent(world: &World) -> svalnir_agent::journal::CoordinatorLock {
    use svalnir_agent::journal::{CoordinatorLock, CoordinatorRole};
    let journal = world.path("state").join("operations.sqlite");
    CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap()
}

const BATCH_STOP: [&str; 8] = [
    "processes",
    "stop",
    "--closed-sessions",
    "--force",
    "--no-wait",
    "--timeout",
    "1s",
    "--yes",
];

/// A world whose manual plans live 1 h, so that one plan can bind 64
/// leftovers.
fn world_with_long_plans() -> World {
    let world: World = World::new();
    world.activate(
        "schema_version = 1\n\n[agent]\nmanual_plan_ttl = \"1h\"\n",
        "none",
    );
    world
}

#[test]
fn more_than_64_leftovers_make_plans_of_64_64_and_2_targets_in_their_order() {
    let world: World = world_with_long_plans();
    let mut child: ChildGuard = spawn_child(false);
    let mut environment: Environment = world.environment.clone();
    many_leftovers(&mut environment, &child, 130);
    let lock = silent_agent(&world);
    let stop = json(&environment, &BATCH_STOP);
    assert_eq!(stop.status, ExitStatus::Success, "{}", stop.stdout);
    let result = stop.result();
    assert_eq!(result["batches"], 3, "{result}");
    let plans = result["plans"].as_array().unwrap();
    let targets: Vec<u64> = plans
        .iter()
        .map(|plan| plan["targets"].as_u64().unwrap())
        .collect();
    assert_eq!(targets, vec![64, 64, 2]);
    // Each plan is a request of its own in the queue.
    let mut requests: Vec<&str> = plans
        .iter()
        .map(|plan| plan["response"]["request_id"].as_str().unwrap())
        .collect();
    requests.dedup();
    assert_eq!(requests.len(), 3, "{result}");
    // The plans bind the leftovers in their order: by session, then by
    // process ID.
    let journal = crate::commands::session::open_journal(&world.environment)
        .ok()
        .unwrap();
    let mut bound: Vec<i32> = Vec::new();
    for plan in plans {
        use svalnir_core::action::{Journal as _, TargetBinding};
        let plan_id = svalnir_core::id::PlanId::new(plan["plan_id"].as_str().unwrap()).unwrap();
        let sealed = journal.plan(&plan_id).unwrap().unwrap();
        for target in &sealed.targets {
            let TargetBinding::Process(binding) = &target.binding else {
                panic!("a leftover is a target of one process");
            };
            bound.push(binding.process.pid.get());
        }
    }
    let expected: Vec<i32> = (0..130).map(|index| SYNTHETIC_PID + index).collect();
    assert_eq!(bound, expected);
    drop(lock);
    assert!(!child.has_exited(), "the command signaled the child");
}

#[test]
fn a_refusal_of_the_second_plan_makes_no_third_plan() {
    let world: World = world_with_long_plans();
    let mut child: ChildGuard = spawn_child(false);
    let mut environment: Environment = world.environment.clone();
    many_leftovers(&mut environment, &child, 130);
    environment.seams.test.answers = Some(Arc::new(std::sync::Mutex::new(
        ["y", "n"].into_iter().map(str::to_owned).collect(),
    )));
    let lock = silent_agent(&world);
    let stop = json(&environment, &BATCH_STOP[..7]);
    assert_eq!(stop.error_code(), "approval_declined", "{}", stop.stdout);
    let envelope = stop.envelope();
    let declined: &str = envelope["error"]["plan_id"].as_str().unwrap();
    // The warning names the first plan, which was applied.
    let earlier: Vec<&serde_json::Value> = envelope["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|warning| warning["code"] == "earlier_plan_applied")
        .collect();
    assert_eq!(earlier.len(), 1, "{envelope}");
    assert!(
        earlier[0]["message"]
            .as_str()
            .unwrap()
            .contains("64 process targets"),
        "{envelope}"
    );
    // The stop record names the declined second plan: no third plan was
    // made after it.
    let record = crate::commands::plan_store::load_stop(
        &world.environment,
        &crate::commands::plan_store::StopKey::Sessions("closed".to_owned()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(record.plan_id.as_str(), declined);
    {
        use svalnir_core::action::Journal as _;
        let journal = crate::commands::session::open_journal(&world.environment)
            .ok()
            .unwrap();
        let plan = journal
            .plan(&svalnir_core::id::PlanId::new(declined).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(plan.targets.len(), 64);
    }
    drop(lock);
    assert!(!child.has_exited(), "the command signaled the child");
}

#[test]
fn a_plan_binds_no_more_leftovers_than_its_lifetime_permits() {
    // The default lifetime of a manual plan (10 min) is shorter than the
    // steps of 64 leftovers: the plans are smaller, in the same order.
    let world: World = world_for_stop();
    let capacity: usize = svalnir_agent::client::leftover_capacity(
        svalnir_agent::client::StopMode::ImmediateForce,
        svalnir_core::quantity::Nanoseconds::new(10_000_000_000),
        svalnir_core::quantity::Nanoseconds::new(600_000_000_000),
    );
    assert!(capacity < 64, "{capacity}");
    let count: usize = capacity + 3;
    let mut child: ChildGuard = spawn_child(false);
    let mut environment: Environment = world.environment.clone();
    many_leftovers(&mut environment, &child, i32::try_from(count).unwrap());
    let lock = silent_agent(&world);
    let stop = json(&environment, &BATCH_STOP);
    assert_eq!(stop.status, ExitStatus::Success, "{}", stop.stdout);
    let result = stop.result();
    let plans = result["plans"].as_array().unwrap();
    let targets: Vec<u64> = plans
        .iter()
        .map(|plan| plan["targets"].as_u64().unwrap())
        .collect();
    assert_eq!(targets, vec![capacity as u64, 3], "{result}");
    drop(lock);
    assert!(!child.has_exited(), "the command signaled the child");
}

#[test]
fn a_batch_with_only_protected_leftovers_is_skipped_and_the_next_one_planned() {
    let world: World = world_with_long_plans();
    let mut child: ChildGuard = spawn_child(false);
    let mut environment: Environment = world.environment.clone();
    many_leftovers_with_root(&mut environment, &child, 130, 64);
    let lock = silent_agent(&world);
    let stop = json(&environment, &BATCH_STOP);
    assert_eq!(stop.status, ExitStatus::Success, "{}", stop.stdout);
    let envelope = stop.envelope();
    let targets: Vec<u64> = envelope["result"]["plans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|plan| plan["targets"].as_u64().unwrap())
        .collect();
    assert_eq!(targets, vec![64, 2], "{envelope}");
    let skipped: Vec<&serde_json::Value> = envelope["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|warning| warning["code"] == "batch_not_planned")
        .collect();
    assert_eq!(skipped.len(), 1, "{envelope}");
    assert!(
        skipped[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("plan 1 of 3"),
        "{envelope}"
    );
    drop(lock);
    assert!(!child.has_exited(), "the command signaled the child");
}

#[test]
fn an_interrupted_no_wait_batch_does_not_submit_another_plan() {
    let world = world_with_long_plans();
    let child = spawn_child(false);
    let mut environment = world.environment.clone();
    many_leftovers(&mut environment, &child, 130);
    let (interrupt, flag) = crate::interrupt::Interrupt::manual();
    environment.interrupt = interrupt;
    let _lock = silent_agent(&world);
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let result = json(&environment, &BATCH_STOP);
    assert_eq!(result.status, ExitStatus::Interrupted, "{}", result.stdout);
    assert_eq!(result.result()["plans"], serde_json::json!([]));
    assert!(
        crate::commands::plan_store::load_stop(
            &environment,
            &crate::commands::plan_store::StopKey::Sessions("closed".to_owned()),
        )
        .unwrap()
        .is_none()
    );
}
