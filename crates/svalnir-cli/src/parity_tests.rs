//! End-to-end tests of the two behaviors that the CLI shares with the
//! GPUI client: the stop of a group with a verified membership
//! (`processes stop --group`), and the cancel through the request queue
//! of the journal (`operations cancel`).
//!
//! A child of a test has no application and no job membership on the
//! host. A test gives disposable children of its own a verified managed-job
//! membership with the `process_reading` seam, so the plan binds them as
//! the members of one instance; the executor then signals each of them
//! directly, after it checks the identity of each one again. A stop
//! signals only children that the test started. A cancel test uses a
//! test thread in the place of the agent; it changes only the journal of
//! the test.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use svalnir_agent::journal::{
    CoordinatorLock, CoordinatorRole, JournalOptions, OperationJournal, RequestBody,
    RequestCompletion, RequestStatus,
};
use svalnir_agent::platform::process::{
    DarwinProcessSource, ProcessSnapshot, ProcessSource as _, generation_id,
};
use svalnir_core::action::{
    ActionError, ActionStage, ClientRole, DispatchState, ErrorCode, ErrorFamily, Journal as _,
    StopFence, TargetBinding,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{ApplicationInstanceId, OperationId, PlanId, RequestId};
use svalnir_core::process::{AttributionMethod, Pid, ProcessAssociation, ProcessStartTime};

use crate::environment::Environment;
use crate::intervention_tests::{
    ChildGuard, Outcome, World, json, run, serve_one_rearm, spawn_child, world_for_stop,
};
use crate::output::ExitStatus;
use crate::seams::{ProcessReading, WhileAsked};

/// Gives the processes `members` a verified managed-job membership in the
/// instance `instance` in each process reading of `processes stop`. The
/// reading of `replaced`, when it is given, has a different start time, as
/// for a process that the host replaced at the same PID after the reading.
///
/// A member is the generation that runs now: its PID and its start time.
/// A process that gets a member's PID after the member exits is not a
/// member, so a later reading binds no process that the test did not
/// start.
/// The job label of the members of a test group.
const GROUP_JOB: &str = "dev.po4yka.svalnir.test-group";

fn give_membership(
    environment: &mut Environment,
    instance: &str,
    members: Vec<Pid>,
    replaced: Option<Pid>,
) {
    let source = DarwinProcessSource::new();
    let members: Vec<(Pid, ProcessStartTime)> = members
        .into_iter()
        .map(|pid| (pid, source.process_info(pid).unwrap().start_time))
        .collect();
    let instance: ApplicationInstanceId = ApplicationInstanceId::new(instance).unwrap();
    // The executor reads the job of each member again before its signal.
    environment.seams.test.jobs = members
        .iter()
        .map(|(pid, _)| (*pid, GROUP_JOB.to_owned()))
        .collect();
    environment.seams.test.process_reading = Some(ProcessReading(Arc::new(
        move |snapshot: &mut ProcessSnapshot| {
            for record in &mut snapshot.records {
                let identity = &mut record.identity;
                if !members.contains(&(identity.pid, identity.start_time)) {
                    continue;
                }
                identity.association = ProcessAssociation::ManagedJob {
                    instance_id: instance.clone(),
                    label: GROUP_JOB.to_owned(),
                    attribution: AttributionMethod::LaunchdJob,
                };
                if Some(identity.pid) == replaced {
                    identity.start_time = ProcessStartTime::new(identity.start_time.get() + 1);
                    identity.generation_id =
                        generation_id(identity.pid, identity.start_time).unwrap();
                }
            }
        },
    )));
}

fn instance_of(child: &ChildGuard) -> String {
    format!("job-test-{}", child.pid().get())
}

fn this_process() -> Pid {
    Pid::new(i32::try_from(std::process::id()).unwrap()).unwrap()
}

fn stop_group(environment: &Environment, instance: &str, more: &[&str]) -> Outcome {
    let mut arguments: Vec<&str> = vec!["processes", "stop", "--group", instance];
    arguments.extend_from_slice(more);
    json(environment, &arguments)
}

/// The members of the target results, with their effects.
fn effects(outcome: &Outcome) -> Vec<(String, String)> {
    let mut effects: Vec<(String, String)> = outcome.result()["operation"]["target_results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| {
            (
                result["member"].as_str().unwrap_or_default().to_owned(),
                result["effect"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    effects.sort();
    effects
}

#[test]
fn a_group_stop_binds_each_verified_member_and_no_process_of_the_same_name() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let mut second: ChildGuard = spawn_child(false);
    // The same executable and the same name, with no membership.
    let mut other: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    let (first_target, second_target) = (first.target(), second.target());
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), second.pid()],
        None,
    );
    let stop = stop_group(&world.environment, &instance, &["--grace", "10s", "--yes"]);
    assert_eq!(
        stop.status,
        ExitStatus::Success,
        "{} {}",
        stop.stdout,
        stop.stderr
    );
    let result = stop.result();
    assert_eq!(result["wait"], "finished");
    assert_eq!(result["operation"]["state"], "Completed", "{}", stop.stdout);
    assert_eq!(result["operation"]["effects"]["exit_verified"], 2);
    let mut expected = vec![
        (first_target, "ExitVerified".to_owned()),
        (second_target, "ExitVerified".to_owned()),
    ];
    expected.sort();
    assert_eq!(effects(&stop), expected);
    assert!(first.has_exited());
    assert!(second.has_exited());
    assert!(!other.has_exited());

    // The plan has one application target with the two members.
    let journal = crate::commands::session::open_journal(&world.environment)
        .ok()
        .unwrap();
    let plan_id = PlanId::new(result["plan_id"].as_str().unwrap()).unwrap();
    let plan = journal.plan(&plan_id).unwrap().unwrap();
    let [bound] = plan.targets.as_slice() else {
        panic!("a stop plan has one target");
    };
    let TargetBinding::Application(binding) = &bound.binding else {
        panic!("the group is not an application target");
    };
    assert_eq!(binding.instance_id.as_str(), instance);
    assert_eq!(binding.members.len(), 2);
    drop(journal);

    // The operation is settled, so a repeated request reads the group
    // again. Its members are gone: no second plan and no second signal.
    let again = stop_group(&world.environment, &instance, &["--grace", "10s", "--yes"]);
    assert_eq!(again.error_code(), "group_not_found", "{}", again.stdout);
    let history = json(&world.environment, &["history"]);
    assert_eq!(history.result()["records"].as_array().unwrap().len(), 1);
}

#[test]
fn a_member_that_joins_after_a_settled_group_stop_is_in_the_next_plan() {
    let mut world: World = world_for_stop();
    // The first member ignores the request to exit, so the graceful stop
    // settles with the member still running.
    let mut first: ChildGuard = spawn_child(true);
    let mut later: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    let later_target: String = later.target();
    give_membership(&mut world.environment, &instance, vec![first.pid()], None);
    let stop = stop_group(&world.environment, &instance, &["--grace", "1s", "--yes"]);
    assert_eq!(stop.status, ExitStatus::Partial, "{}", stop.stdout);
    assert_eq!(stop.result()["operation"]["state"], "Incomplete");
    let first_plan = stop.result()["plan_id"].clone();

    // A second process joins the instance. The same request makes a new
    // plan from a new reading, with both members.
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), later.pid()],
        None,
    );
    let again = stop_group(&world.environment, &instance, &["--grace", "1s", "--yes"]);
    let result = again.result();
    assert_ne!(result["plan_id"], first_plan, "{}", again.stdout);
    assert_eq!(result["existing_operation"], false);
    assert!(
        effects(&again)
            .iter()
            .any(|(member, effect)| member == &later_target && effect == "ExitVerified"),
        "{}",
        again.stdout
    );
    assert!(later.has_exited());
    assert!(!first.has_exited());
}

#[test]
fn a_group_stop_has_a_text_form_and_a_question_that_name_the_group() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let target: String = first.target();
    let instance: String = instance_of(&first);
    give_membership(&mut world.environment, &instance, vec![first.pid()], None);
    // The question names the group and each bound process. A "no" sends
    // no signal.
    world.environment.seams.test.answers =
        Some(Arc::new(Mutex::new(std::collections::VecDeque::from([
            "no".to_owned(),
        ]))));
    let declined = run(
        &world.environment,
        &["processes", "stop", "--group", &instance, "--grace", "10s"],
    );
    assert_eq!(
        declined.status,
        ExitStatus::Unavailable,
        "{}",
        declined.stderr
    );
    assert!(
        declined.stderr.contains(&format!("instance {instance}")),
        "{}",
        declined.stderr
    );
    assert!(declined.stderr.contains(&target), "{}", declined.stderr);
    assert!(!first.has_exited());
    world.environment.seams.test.answers = None;
    let stop = run(
        &world.environment,
        &[
            "processes",
            "stop",
            "--group",
            &instance,
            "--grace",
            "10s",
            "--yes",
        ],
    );
    assert_eq!(stop.status, ExitStatus::Success, "{}", stop.stderr);
    assert!(stop.stdout.contains("): Completed"), "{}", stop.stdout);
    assert!(stop.stdout.contains(&target), "{}", stop.stdout);
    assert!(first.has_exited());
}

#[test]
fn a_member_that_exits_before_the_signal_is_recorded_as_already_exited() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let second: ChildGuard = spawn_child(false);
    let first_target: String = first.target();
    let second_target: String = second.target();
    let instance: String = instance_of(&first);
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), second.pid()],
        None,
    );
    // The second member exits after the plan and before the approval.
    let held: Arc<Mutex<Option<ChildGuard>>> = Arc::new(Mutex::new(Some(second)));
    world.environment.seams.test.answers =
        Some(Arc::new(Mutex::new(std::collections::VecDeque::from([
            "yes".to_owned(),
        ]))));
    world.environment.seams.test.while_asked = Some(WhileAsked(Arc::new({
        let held = Arc::clone(&held);
        move || drop(held.lock().unwrap().take())
    })));
    let stop = stop_group(&world.environment, &instance, &["--grace", "10s"]);
    assert!(held.lock().unwrap().is_none(), "the question was not asked");
    assert_eq!(
        stop.status,
        ExitStatus::Success,
        "{} {}",
        stop.stdout,
        stop.stderr
    );
    let mut expected = vec![
        (first_target, "ExitVerified".to_owned()),
        (second_target, "AlreadyExited".to_owned()),
    ];
    expected.sort();
    assert_eq!(effects(&stop), expected, "{}", stop.stdout);
    assert!(first.has_exited());
}

#[test]
fn a_member_whose_identity_changed_after_the_plan_gets_no_signal() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let mut second: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    let first_target: String = first.target();
    // The plan binds a generation of the second PID that the host does
    // not have at the signal.
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), second.pid()],
        Some(second.pid()),
    );
    let stop = stop_group(&world.environment, &instance, &["--grace", "2s", "--yes"]);
    let result = stop.result();
    let results = result["operation"]["target_results"].as_array().unwrap();
    let replaced = results
        .iter()
        .find(|result| result["member"] != first_target.as_str())
        .unwrap();
    // The check before the call found a different generation: no call.
    assert_eq!(replaced["effect"], "Skipped", "{}", stop.stdout);
    assert_eq!(replaced["failure"]["code"], "process_replaced");
    assert_eq!(replaced["dispatch"], "not_submitted");
    assert_eq!(replaced["evidence"]["native"]["kind"], "not_called");
    // The process at the PID is not the planned generation: it stays.
    assert!(!second.has_exited(), "{}", stop.stdout);
    assert!(first.has_exited(), "{}", stop.stdout);
    assert_eq!(stop.status, ExitStatus::Partial, "{}", stop.stdout);
}

#[test]
fn a_member_that_left_its_job_after_the_plan_gets_no_signal() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let mut second: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    let first_target: String = first.target();
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), second.pid()],
        None,
    );
    // The plan reads both children in the job; at the signal, the second
    // one is in a different job.
    let second_pid = second.pid();
    for (pid, label) in &mut world.environment.seams.test.jobs {
        if *pid == second_pid {
            *label = "dev.po4yka.svalnir.test-other".to_owned();
        }
    }
    let stop = stop_group(&world.environment, &instance, &["--grace", "2s", "--yes"]);
    let result = stop.result();
    let results = result["operation"]["target_results"].as_array().unwrap();
    let left = results
        .iter()
        .find(|result| result["member"] != first_target.as_str())
        .unwrap();
    assert_eq!(left["effect"], "Skipped", "{}", stop.stdout);
    assert_eq!(left["failure"]["code"], "membership_changed");
    assert_eq!(left["dispatch"], "not_submitted");
    assert_eq!(left["evidence"]["native"]["kind"], "not_called");
    assert!(!second.has_exited(), "{}", stop.stdout);
    assert!(first.has_exited(), "{}", stop.stdout);
    assert_eq!(stop.status, ExitStatus::Partial, "{}", stop.stdout);
}

#[test]
fn a_plan_that_expires_while_the_question_waits_signals_no_member() {
    let mut world: World = World::new();
    world.activate(
        "schema_version = 1\n\n[agent]\nmanual_plan_ttl = \"5s\"\n",
        "none",
    );
    let mut first: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    give_membership(&mut world.environment, &instance, vec![first.pid()], None);
    world.environment.seams.test.answers =
        Some(Arc::new(Mutex::new(std::collections::VecDeque::from([
            "yes".to_owned(),
        ]))));
    world.environment.seams.test.while_asked = Some(WhileAsked(Arc::new(|| {
        std::thread::sleep(Duration::from_millis(5500));
    })));
    let stop = stop_group(&world.environment, &instance, &["--grace", "10s"]);
    assert_eq!(stop.error_code(), "plan_expired", "{}", stop.stdout);
    assert_eq!(stop.status, ExitStatus::Conflict);
    let expired: String = stop.envelope()["error"]["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!first.has_exited());
    let history = json(&world.environment, &["history"]);
    assert_eq!(history.result()["records"], serde_json::json!([]));

    // The expired plan was never applied, so a new request makes a new
    // plan and does not use the stale one.
    world.environment.seams.test.while_asked = None;
    world.environment.seams.test.answers = None;
    let again = stop_group(&world.environment, &instance, &["--grace", "10s", "--yes"]);
    assert_eq!(again.status, ExitStatus::Success, "{}", again.stdout);
    assert_ne!(again.result()["plan_id"], expired.as_str());
    assert_eq!(again.result()["existing_operation"], false);
    assert!(first.has_exited());
}

#[test]
fn a_group_with_no_verified_member_and_a_protected_group_are_refused() {
    let mut world: World = world_for_stop();
    let mut first: ChildGuard = spawn_child(false);
    let instance: String = instance_of(&first);
    // With no membership evidence, a process of the same name is no group.
    let absent = stop_group(&world.environment, &instance, &["--yes"]);
    assert_eq!(absent.error_code(), "group_not_found", "{}", absent.stdout);
    assert_eq!(absent.status, ExitStatus::Conflict);
    assert_eq!(absent.envelope()["error"]["fields"][0], "group");

    // A group with this client in it is protected as a whole.
    give_membership(
        &mut world.environment,
        &instance,
        vec![first.pid(), this_process()],
        None,
    );
    // No `--force`: a protection is independent of the strategy, and a
    // regression then sends no immediate force signal to this process.
    let protected = stop_group(&world.environment, &instance, &["--yes"]);
    assert_eq!(
        protected.error_code(),
        "target_protected",
        "{}",
        protected.stdout
    );
    assert!(!first.has_exited());
}

/// A world with one operation that is not settled: a move to the Trash
/// whose effect is not known, so the operation is `UnknownOutcome`.
fn unsettled_operation() -> (World, String, PathBuf) {
    let (mut world, _tree, plan) = World::with_plan("trash");
    world.environment.seams.test.trash_gives_no_result = true;
    let apply = json(
        &world.environment,
        &["clean", "apply", "--plan", &plan, "--yes"],
    );
    let operation: String = apply.result()["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(apply.result()["operation"]["state"], "UnknownOutcome");
    let journal: PathBuf = world.path("state").join("operations.sqlite");
    (world, operation, journal)
}

fn request_status(journal: &Path, request: &str) -> Option<RequestStatus> {
    OperationJournal::open(journal, &JournalOptions::default())
        .unwrap()
        .request_status(&RequestId::new(request).unwrap())
        .unwrap()
}

fn cancel(environment: &Environment, operation: &str, more: &[&str]) -> Outcome {
    let mut arguments: Vec<&str> = vec!["operations", "cancel", "--operation", operation];
    arguments.extend_from_slice(more);
    json(environment, &arguments)
}

#[test]
fn a_cancel_with_an_agent_goes_to_the_queue_and_the_agent_decides_it() {
    let (world, operation, journal) = unsettled_operation();
    let (claimed, handle) = serve_one_rearm(
        journal,
        RequestCompletion::Stopped {
            fence: StopFence::Durable,
        },
    );
    let outcome = cancel(&world.environment, &operation, &[]);
    handle.join().unwrap();
    let request = claimed.recv().unwrap();
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(result["path"], "request_queue");
    assert_eq!(result["fence_written"], true);
    assert_eq!(result["acknowledgement"], "durable_stop_fence");
    assert_eq!(result["request_id"], request.request_id.as_str());
    assert_eq!(request.principal.role, ClientRole::Cli);
    // The agent decided the request: the client wrote no fence of its own,
    // and the agent of this test writes none.
    let show = json(
        &world.environment,
        &["operations", "show", "--operation", &operation],
    );
    assert_eq!(
        show.result()["operation"]["stop"]["durable_stop_fence"],
        false
    );
    assert_eq!(
        request.body,
        RequestBody::Cancel {
            operation_id: OperationId::new(operation.as_str()).unwrap(),
        }
    );
}

#[test]
fn a_cancel_that_the_agent_stops_only_in_its_executor_is_not_durable() {
    let (world, operation, journal) = unsettled_operation();
    let (_claimed, handle) = serve_one_rearm(
        journal,
        RequestCompletion::Stopped {
            fence: StopFence::CurrentInstance,
        },
    );
    let outcome = cancel(&world.environment, &operation, &[]);
    handle.join().unwrap();
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(result["acknowledgement"], "current_instance");
    assert_eq!(result["fence_written"], false);
    assert!(
        result["notes"].as_array().unwrap().iter().any(|note| note
            .as_str()
            .unwrap()
            .contains("did not take the stop fence")),
        "{result}"
    );
    // The client wrote no fence of its own.
    let show = json(
        &world.environment,
        &["operations", "show", "--operation", &operation],
    );
    assert_eq!(
        show.result()["operation"]["stop"]["durable_stop_fence"],
        false
    );
}

#[test]
fn a_cancel_that_the_agent_refuses_reports_the_code_of_the_agent() {
    let (world, operation, journal) = unsettled_operation();
    let (_claimed, handle) = serve_one_rearm(
        journal,
        RequestCompletion::Rejected {
            error: ActionError {
                code: ErrorCode::new("principal_mismatch").unwrap(),
                family: ErrorFamily::Authority,
                stage: ActionStage::Admission,
                dispatch: DispatchState::NotSubmitted,
                plan_id: None,
                operation_id: None,
                step_id: None,
            },
        },
    );
    let outcome = cancel(&world.environment, &operation, &[]);
    handle.join().unwrap();
    assert_eq!(
        outcome.error_code(),
        "principal_mismatch",
        "{}",
        outcome.stdout
    );
    assert_eq!(outcome.status, ExitStatus::Unavailable);
    assert_eq!(outcome.envelope()["error"]["operation_id"], operation);
    // The refused request wrote no fence.
    let show = json(
        &world.environment,
        &["operations", "show", "--operation", &operation],
    );
    assert_eq!(
        show.result()["operation"]["stop"]["durable_stop_fence"],
        false,
        "{}",
        show.stdout
    );
}

#[test]
fn a_cancel_that_the_agent_does_not_answer_in_the_wait_writes_the_fence() {
    let (world, operation, journal) = unsettled_operation();
    // A holder of the lock that serves no request, in place of an agent.
    let lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap();
    let started: Instant = Instant::now();
    let outcome = cancel(&world.environment, &operation, &["--timeout", "1s"]);
    assert!(started.elapsed() < Duration::from_secs(8));
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    // `--timeout` applies to the command.
    assert_eq!(outcome.envelope()["warnings"], serde_json::json!([]));
    let result = outcome.result();
    assert_eq!(result["path"], "stop_fence");
    assert_eq!(result["fence_written"], true);
    assert_eq!(result["acknowledgement"], "durable_stop_fence");
    let request: String = result["request_id"].as_str().unwrap().to_owned();
    assert!(
        result["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("did not serve")),
        "{result}"
    );
    // The request stays in the queue for the agent.
    assert_eq!(
        request_status(&journal, &request),
        Some(RequestStatus::Queued)
    );
    drop(lock);
    let show = json(
        &world.environment,
        &["operations", "show", "--operation", &operation],
    );
    assert_eq!(
        show.result()["operation"]["stop"]["durable_stop_fence"],
        true
    );
}

#[test]
fn the_timeout_of_a_cancel_bounds_the_wait_for_the_agent_and_the_settle_wait() {
    let (world, operation, journal) = unsettled_operation();
    // A holder of the lock that serves no request, in place of an agent.
    // The operation is `UnknownOutcome`, so it does not settle after the
    // fence, and the settle wait can end only at its bound.
    let lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap();
    let started: Instant = Instant::now();
    let outcome = cancel(&world.environment, &operation, &["--timeout", "3s"]);
    let elapsed: Duration = started.elapsed();
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    assert_eq!(outcome.result()["path"], "stop_fence");
    assert_eq!(outcome.result()["fence_written"], true);
    // The wait for the agent took the 3 s; no settle wait of 2 s came
    // after it, which made at least 5 s before. The margin is the
    // scheduling time of a loaded test host.
    assert!(elapsed >= Duration::from_secs(3), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(4_600), "{elapsed:?}");
    drop(lock);
}

#[test]
fn both_clients_wait_ten_seconds_for_the_agent_to_serve_a_cancel() {
    assert_eq!(
        svalnir_agent::client::cancel::CANCEL_WAIT,
        Duration::from_secs(10)
    );
}

#[test]
fn a_cancel_with_no_agent_writes_the_fence_and_no_request() {
    let (world, operation, journal) = unsettled_operation();
    let outcome = cancel(&world.environment, &operation, &[]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(result["path"], "stop_fence");
    assert_eq!(result["fence_written"], true);
    assert!(result["request_id"].is_null());
    assert_eq!(result["coordinator"], "not_running");

    // A client that holds the lock is not an agent: the client writes the
    // fence, and the queue gets no request.
    let lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Client).unwrap();
    let again = cancel(&world.environment, &operation, &[]);
    assert_eq!(again.status, ExitStatus::Success, "{}", again.stdout);
    assert_eq!(again.result()["path"], "stop_fence");
    assert!(again.result()["request_id"].is_null());
    let request: String = again.envelope()["request_id"].as_str().unwrap().to_owned();
    assert_eq!(request_status(&journal, &request), None);
    drop(lock);
}

#[test]
fn a_cancel_of_a_completed_operation_sends_nothing_also_with_an_agent() {
    let (world, _tree, plan) = World::with_plan("permanent");
    let apply = json(
        &world.environment,
        &["clean", "apply", "--plan", &plan, "--yes"],
    );
    let operation: String = apply.result()["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let journal: PathBuf = world.path("state").join("operations.sqlite");
    let lock = CoordinatorLock::try_acquire(&journal, CoordinatorRole::Agent).unwrap();
    let started: Instant = Instant::now();
    let outcome = cancel(&world.environment, &operation, &[]);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(result["acknowledgement"], "settled");
    assert_eq!(result["path"], "none");
    assert_eq!(result["fence_written"], false);
    assert!(result["request_id"].is_null());
    let request: String = outcome.envelope()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(request_status(&journal, &request), None);
    drop(lock);
}

/// The bundle of the test application of [`give_application`].
const APP_CONTENTS: &str = "/Applications/Svalnir Test.app/Contents";

/// Gives three children of the test an application membership in the
/// instance `instance` in each process reading of `processes stop`: `main`
/// is the registered process of the application, with its executable in
/// the bundle; `helper` is a helper in the bundle; and `outside` is a
/// process that the system attributes to the application although its
/// executable is outside the bundle, as a build daemon that a terminal of
/// the application started. The readings have executable paths that are
/// not those of the children, so the executor would refuse each signal:
/// the tests of this membership never approve a plan.
fn give_application(
    environment: &mut Environment,
    instance: &str,
    main: Pid,
    helper: Pid,
    outside: Pid,
) {
    let source = DarwinProcessSource::new();
    let generation = |pid: Pid| (pid, source.process_info(pid).unwrap().start_time);
    let (main, helper, outside) = (generation(main), generation(helper), generation(outside));
    let instance: ApplicationInstanceId = ApplicationInstanceId::new(instance).unwrap();
    environment.seams.test.process_reading = Some(ProcessReading(Arc::new(
        move |snapshot: &mut ProcessSnapshot| {
            for record in &mut snapshot.records {
                let identity = &mut record.identity;
                let key: (Pid, ProcessStartTime) = (identity.pid, identity.start_time);
                let (attribution, path): (AttributionMethod, Option<String>) = if key == main {
                    (
                        AttributionMethod::LaunchServices,
                        Some(format!("{APP_CONTENTS}/MacOS/test")),
                    )
                } else if key == helper {
                    (
                        AttributionMethod::ResponsibleProcess,
                        Some(format!(
                            "{APP_CONTENTS}/Frameworks/Helper.app/Contents/MacOS/Helper"
                        )),
                    )
                } else if key == outside {
                    (AttributionMethod::ResponsibleProcess, None)
                } else {
                    continue;
                };
                identity.association = ProcessAssociation::Application {
                    instance_id: instance.clone(),
                    bundle_identifier: "dev.po4yka.svalnir.test-app".to_owned(),
                    attribution,
                };
                if let (Some(executable), Some(path)) = (identity.executable.as_mut(), path) {
                    executable.path = LosslessPath::from_bytes(path).unwrap();
                }
            }
        },
    )));
}

/// The PIDs of the members of the one application target of a plan.
fn bound_members(environment: &Environment, plan: &str) -> Vec<i32> {
    let journal = crate::commands::session::open_journal(environment)
        .ok()
        .unwrap();
    let plan = journal.plan(&PlanId::new(plan).unwrap()).unwrap().unwrap();
    let [bound] = plan.targets.as_slice() else {
        panic!("a stop plan has one target");
    };
    let TargetBinding::Application(binding) = &bound.binding else {
        panic!("the group is not an application target");
    };
    let mut pids: Vec<i32> = binding
        .members
        .iter()
        .map(|member| member.pid.get())
        .collect();
    pids.sort_unstable();
    pids
}

/// Declines each question of the next requests.
fn decline(environment: &mut Environment) {
    environment.seams.test.answers =
        Some(Arc::new(Mutex::new(std::collections::VecDeque::from([
            "no".to_owned(),
            "no".to_owned(),
            "no".to_owned(),
        ]))));
}

#[test]
fn a_group_stop_binds_the_bundle_by_default_and_names_the_attributed_members_it_leaves_out() {
    let mut world: World = world_for_stop();
    let mut main: ChildGuard = spawn_child(false);
    let mut helper: ChildGuard = spawn_child(false);
    let mut outside: ChildGuard = spawn_child(false);
    let instance: String = format!("app-test-{}", main.pid().get());
    give_application(
        &mut world.environment,
        &instance,
        main.pid(),
        helper.pid(),
        outside.pid(),
    );
    decline(&mut world.environment);
    let mut expected_bundle: Vec<i32> = vec![main.pid().get(), helper.pid().get()];
    expected_bundle.sort_unstable();

    // The default membership binds the application process and its bundle
    // helper. The question and a warning name the member outside the
    // bundle with its PID.
    let first = stop_group(&world.environment, &instance, &["--grace", "10s"]);
    assert_eq!(first.error_code(), "approval_declined", "{}", first.stdout);
    let envelope = first.envelope();
    let plan: String = envelope["error"]["plan_id"].as_str().unwrap().to_owned();
    assert_eq!(bound_members(&world.environment, &plan), expected_bundle);
    let named = format!("PID {}", outside.pid().get());
    let warnings: Vec<&serde_json::Value> = envelope["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|warning| warning["code"] == "attributed_member_not_in_plan")
        .collect();
    assert_eq!(warnings.len(), 1, "{envelope}");
    let message: &str = warnings[0]["message"].as_str().unwrap();
    assert!(message.starts_with(&named), "{message}");
    assert!(message.contains("--include-attributed"), "{message}");
    assert!(first.stderr.contains("Not in the plan"), "{}", first.stderr);
    assert!(first.stderr.contains(&named), "{}", first.stderr);

    // The stop record keeps the choice. The same request finds the same
    // plan.
    let key = crate::commands::plan_store::StopKey::Group(
        ApplicationInstanceId::new(instance.as_str()).unwrap(),
    );
    let record = crate::commands::plan_store::load_stop(&world.environment, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.membership,
        Some(svalnir_agent::client::GroupMembership::Bundle)
    );
    let again = stop_group(&world.environment, &instance, &["--grace", "10s"]);
    assert_eq!(again.error_code(), "approval_declined", "{}", again.stdout);
    assert_eq!(again.envelope()["error"]["plan_id"], plan.as_str());

    // A request with the other choice is a different request. The earlier
    // plan is not settled, so it makes no second plan.
    let wider = stop_group(
        &world.environment,
        &instance,
        &["--grace", "10s", "--include-attributed"],
    );
    assert_eq!(wider.error_code(), "stop_plan_exists", "{}", wider.stdout);
    assert_eq!(wider.envelope()["error"]["plan_id"], plan.as_str());
    assert!(
        wider.envelope()["error"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "include_attributed"),
        "{}",
        wider.stdout
    );
    assert!(!main.has_exited());
    assert!(!helper.has_exited());
    assert!(!outside.has_exited());
}

#[test]
fn a_group_stop_with_the_attributed_members_binds_each_one_and_names_none() {
    let mut world: World = world_for_stop();
    let mut main: ChildGuard = spawn_child(false);
    let mut helper: ChildGuard = spawn_child(false);
    let mut outside: ChildGuard = spawn_child(false);
    let instance: String = format!("app-test-{}", main.pid().get());
    give_application(
        &mut world.environment,
        &instance,
        main.pid(),
        helper.pid(),
        outside.pid(),
    );
    decline(&mut world.environment);
    let stop = stop_group(
        &world.environment,
        &instance,
        &["--grace", "10s", "--include-attributed"],
    );
    assert_eq!(stop.error_code(), "approval_declined", "{}", stop.stdout);
    let envelope = stop.envelope();
    let plan: String = envelope["error"]["plan_id"].as_str().unwrap().to_owned();
    let mut expected: Vec<i32> = vec![main.pid().get(), helper.pid().get(), outside.pid().get()];
    expected.sort_unstable();
    assert_eq!(bound_members(&world.environment, &plan), expected);
    assert!(
        !envelope["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "attributed_member_not_in_plan"),
        "{envelope}"
    );
    assert!(
        stop.stderr.contains("outside its bundle"),
        "{}",
        stop.stderr
    );
    let key = crate::commands::plan_store::StopKey::Group(
        ApplicationInstanceId::new(instance.as_str()).unwrap(),
    );
    let record = crate::commands::plan_store::load_stop(&world.environment, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.membership,
        Some(svalnir_agent::client::GroupMembership::Attributed)
    );
    // The default request after it is a different request.
    let narrow = stop_group(&world.environment, &instance, &["--grace", "10s"]);
    assert_eq!(narrow.error_code(), "stop_plan_exists", "{}", narrow.stdout);
    assert!(!main.has_exited());
    assert!(!helper.has_exited());
    assert!(!outside.has_exited());
}
