//! Crash boundaries at the fault points of the production code
//! (`crate::fault`, `docs/VALIDATION.md` section 7, VAL-07).
//!
//! Each test stores a plan in a journal in its own temporary directory and
//! starts the test binary again as a child process. The child runs a
//! coordinator on that journal with the real process executor and ends
//! itself with `SIGKILL` at the fault point that the test names in
//! `crate::fault::FAULT_POINT_VARIABLE`. The test then starts a new
//! executor lifetime on the same journal and checks the recovery that
//! `docs/ACTION_CONTRACTS.md` section 12 specifies.
//!
//! The target of a stop plan is a second child that the test started (see
//! `super::children`); the coordinator child signals only that process.
//! The test of the critical-memory exception uses the synthetic process
//! host. A process exit is not a power failure.

use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use svalnir_core::action::{
    Escalation, Journal as _, Operation, OperationState, Plan, TargetEffect, TriggerClass,
};
use svalnir_core::id::{BootId, ClockDomainId, ExecutorEpochId, OperationId, PlanId};
use svalnir_core::quantity::Nanoseconds;

use super::super::{ApplyOutcome, Dependencies, Start, SystemProbe, code};
use super::children::{ChildGuard, HostClock, identity, spawn_child};
use super::support::{
    Bench, FailPoint, TrashMode, Tree, admitted, allowance, automatic_request, automatic_stop_plan,
    incident_id, open_journal, process_stop_content, refusal, run, stored_request,
};
use crate::executor::process::{
    DarwinProcessControl, ExecutorConfig, ExecutorContext, ProcessExecutor, SourceClock,
};
use crate::fault::{FAULT_POINT_VARIABLE, FaultPoint};
use crate::platform::process::{DarwinProcessSource, ProcessSource as _};

const BASE_VARIABLE: &str = "SVALNIR_TEST_FAULT_BASE";
const MODE_VARIABLE: &str = "SVALNIR_TEST_FAULT_MODE";
const CHILD_TEST: &str = "coordinator::tests::fault::fault_child_entry";
/// The longest time that a coordinator child runs.
const CHILD_LIMIT: Duration = Duration::from_secs(60);
/// The file in which the child of the volatile test writes its epoch.
const EPOCH_FILE: &str = "epoch";
const INCIDENT: &str = "incident_1";
/// The synthetic process of the volatile test.
const MEMBER: i32 = 4242;

/// The work of a coordinator child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Runs the stored manual stop plan with the real process executor.
    Stop,
    /// Runs an automatic stop under the critical-memory exception, with a
    /// durable journal that does not record.
    Volatile,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Volatile => "volatile",
        }
    }
}

/// The dependencies of a stop with the real process executor of the
/// lifetime `epoch`.
fn real_process(dependencies: &mut Dependencies, epoch: &str) {
    dependencies.clock = Box::new(HostClock(DarwinProcessSource::new()));
    dependencies.application = Box::new(ProcessExecutor::new(
        DarwinProcessSource::new(),
        DarwinProcessControl::new(),
        SourceClock(DarwinProcessSource::new()),
        ExecutorContext {
            boot_id: BootId::new("boot_1").unwrap(),
            clock_domain: ClockDomainId::new("clock_main").unwrap(),
            executor_epoch: ExecutorEpochId::new(epoch).unwrap(),
        },
        ExecutorConfig::default(),
    ));
    dependencies.probe = Box::new(SystemProbe::new(
        dependencies.roots.clone(),
        DarwinProcessSource::new(),
    ));
}

/// The body of a coordinator child. Without the variables, which only the
/// tests of this file set, it does nothing.
#[test]
#[ignore = "the entry of a child process that the tests of this file start"]
fn fault_child_entry() {
    let (Some(base), Ok(mode)) = (
        std::env::var_os(BASE_VARIABLE),
        std::env::var(MODE_VARIABLE),
    ) else {
        return;
    };
    let base: PathBuf = PathBuf::from(base);
    if mode == Mode::Volatile.name() {
        volatile_child(&base);
    } else {
        stop_child(&base);
    }
    panic!("the operation ended and reached no fault point");
}

fn stop_child(base: &Path) {
    let mut bench = Bench::on(Tree::at(base), false, TrashMode::Move, 0);
    let plan: Plan = open_journal(&bench.tree.database)
        .plan(&PlanId::new("plan_1").unwrap())
        .unwrap()
        .unwrap();
    let started = bench.start_with(|dependencies, config| {
        real_process(dependencies, "epoch_1");
        config.poll_interval = Nanoseconds::new(20_000_000);
    });
    let Start::Coordinating(mut coordinator) = started else {
        panic!("a different coordinator holds the lock");
    };
    let operation_id: OperationId = admitted(&mut coordinator, stored_request(&plan));
    let limit: Instant = Instant::now() + Duration::from_secs(30);
    while Instant::now() < limit {
        if coordinator.operation(&operation_id).unwrap().is_none() {
            break;
        }
        if !coordinator.step().worked {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn volatile_child(base: &Path) {
    let mut bench = Bench::on(Tree::at(base), true, TrashMode::Move, 0);
    let incident = incident_id(INCIDENT);
    bench.authority.open_incident(&incident, bench.clock.now());
    let member = bench.host.spawn(MEMBER);
    bench.host.world().exits_on_term.insert(MEMBER);
    let plan: Plan = automatic_stop_plan(
        "plan_1",
        &bench.authority,
        &incident,
        TriggerClass::GlobalCriticalMemory,
        vec![member],
        Escalation::None,
        bench.clock.now(),
    );
    let mut coordinator = bench.start();
    let epoch: ExecutorEpochId = coordinator.executor_epoch().clone();
    std::fs::write(base.join(EPOCH_FILE), epoch.as_str()).unwrap();
    // The durable journal does not record, so the exception applies.
    bench.fail(FailPoint::RecordPlan);
    bench.fail(FailPoint::Admit);
    bench.fail(FailPoint::CommitIntent);
    let request = automatic_request(&plan, allowance(&incident, &epoch, 3));
    let operation_id: OperationId = admitted(&mut coordinator, request);
    run(&mut coordinator, &bench.clock, &operation_id);
}

/// A child process that is killed and collected when the value is
/// dropped before it ended.
struct CoordinatorChild(Option<Child>);

impl CoordinatorChild {
    fn start(point: FaultPoint, mode: Mode, base: &Path) -> Self {
        let program: PathBuf = std::env::current_exe().unwrap();
        Self(Some(
            Command::new(program)
                .args(["--ignored", "--exact", CHILD_TEST, "--test-threads=1"])
                .env(FAULT_POINT_VARIABLE, point.name())
                .env(MODE_VARIABLE, mode.name())
                .env(BASE_VARIABLE, base)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ))
    }

    /// Waits for the end of the child and checks that it ended at its
    /// fault point.
    fn wait_for_fault(mut self, point: FaultPoint) {
        let limit: Instant = Instant::now() + CHILD_LIMIT;
        let child: &mut Child = self.0.as_mut().unwrap();
        let status: ExitStatus = loop {
            if let Some(status) = child.try_wait().unwrap() {
                self.0 = None;
                break status;
            }
            assert!(Instant::now() < limit, "the child did not end");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "the child did not end at {point:?}: {status:?}"
        );
    }
}

impl Drop for CoordinatorChild {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            // `Child::kill` addresses only the child of this value.
            if let Err(error) = child.kill() {
                eprintln!("the child was not killed: {error}");
            }
            if let Err(error) = child.wait() {
                eprintln!("the child was not collected: {error}");
            }
        }
    }
}

/// The state after a coordinator child ended at a fault point of a stop.
struct Crashed {
    bench: Bench,
    target: ChildGuard,
    plan: Plan,
    operation_id: OperationId,
}

/// Starts a target, stores a manual stop plan for it, and runs a
/// coordinator child that ends at `point`. With `ignores_term`, the
/// target ignores `SIGTERM`.
fn crash_stop_at(point: FaultPoint, ignores_term: bool) -> Crashed {
    crash_stop_with(point, ignores_term, Escalation::None)
}

/// [`crash_stop_at`] with the escalation `escalation`.
fn crash_stop_with(point: FaultPoint, ignores_term: bool, escalation: Escalation) -> Crashed {
    let target: ChildGuard = spawn_child(ignores_term);
    let tree = Tree::new();
    let now: u64 = DarwinProcessSource::new().monotonic_now().unwrap().get();
    let mut content = process_stop_content("plan_1", identity(target.pid()), escalation, now);
    if content.limits.grace.is_some() {
        content.limits.grace = Some(Nanoseconds::new(300_000_000));
    }
    let plan: Plan = Plan::seal(content).unwrap();
    open_journal(&tree.database).record_plan(&plan).unwrap();

    CoordinatorChild::start(point, Mode::Stop, tree.base()).wait_for_fault(point);

    let unsettled: Vec<Operation> = open_journal(&tree.database)
        .unsettled_operations(10)
        .unwrap();
    assert_eq!(unsettled.len(), 1, "the crash left no unsettled operation");
    let operation_id: OperationId = unsettled[0].operation_id().clone();
    Crashed {
        bench: Bench::on(tree, false, TrashMode::Move, 1),
        target,
        plan,
        operation_id,
    }
}

/// Starts the next executor lifetime with the real process executor and
/// runs its reconciliation and a few more steps.
fn restart(bench: &mut Bench) -> Box<super::support::TestCoordinator> {
    let started = bench.start_with(|dependencies, config| {
        real_process(dependencies, "epoch_2");
        config.poll_interval = Nanoseconds::new(20_000_000);
    });
    let Start::Coordinating(mut coordinator) = started else {
        panic!("a different coordinator holds the lock");
    };
    for _ in 0..5 {
        coordinator.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!coordinator.reconciliation_pending());
    coordinator
}

fn stored(bench: &Bench, operation_id: &OperationId) -> Operation {
    open_journal(&bench.tree.database)
        .operation(operation_id)
        .unwrap()
        .unwrap()
}

fn effects(operation: &Operation) -> Vec<TargetEffect> {
    operation.steps()[0]
        .results()
        .iter()
        .map(|result| result.effect.clone())
        .collect()
}

/// The target stays alive for 1 s: it got no signal that ended it. The
/// wait gives a signal of a late step the time to end the target.
fn assert_alive(target: &mut ChildGuard) {
    let end: Instant = Instant::now() + Duration::from_secs(1);
    while Instant::now() < end {
        assert!(
            target.0.try_wait().unwrap().is_none(),
            "the target got a signal that ended it"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A second stop plan for the same process. It conflicts with a lease of
/// the operation of the child when the lease is held.
fn second_request(crashed: &mut Crashed) -> super::super::ApplyRequest {
    let now: u64 = DarwinProcessSource::new().monotonic_now().unwrap().get();
    let content = process_stop_content(
        "plan_2",
        identity(crashed.target.pid()),
        Escalation::None,
        now,
    );
    let plan: Plan = Plan::seal(content).unwrap();
    crashed.bench.store(&plan);
    stored_request(&plan)
}

/// A step that issued no call: the restart settles it as skipped, the
/// target gets no signal, the old approval does not give a new dispatch,
/// and no lease stays.
fn assert_not_started(mut crashed: Crashed) {
    let mut coordinator = restart(&mut crashed.bench);
    let operation: Operation = stored(&crashed.bench, &crashed.operation_id);
    assert!(operation.state().is_settled(), "{:?}", operation.state());
    assert_ne!(operation.state(), &OperationState::Completed);
    assert_ne!(operation.state(), &OperationState::UnknownOutcome);
    assert_eq!(effects(&operation), vec![TargetEffect::Skipped]);
    assert!(
        !operation.steps()[0]
            .progress()
            .dispatch()
            .is_possibly_submitted()
    );
    assert!(!matches!(
        coordinator.apply(stored_request(&crashed.plan)),
        ApplyOutcome::Admitted { .. }
    ));
    assert_alive(&mut crashed.target);
    // No lease stays: a different plan for the same process is admitted.
    let request = second_request(&mut crashed);
    admitted(&mut coordinator, request);
}

/// A step whose call can have been issued, with a target that the
/// evidence does not settle: the restart keeps `UnknownOutcome` and the
/// lease, issues no call, and gives no force step.
fn assert_unknown_and_held(mut crashed: Crashed) {
    let mut coordinator = restart(&mut crashed.bench);
    let operation: Operation = stored(&crashed.bench, &crashed.operation_id);
    assert_eq!(operation.state(), &OperationState::UnknownOutcome);
    assert!(
        operation.steps()[0]
            .progress()
            .dispatch()
            .is_possibly_submitted()
    );
    // More steps of the new lifetime, past the grace period of 300 ms of a
    // plan with a force step, issue no call.
    for _ in 0..40 {
        coordinator.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_alive(&mut crashed.target);
    let request = second_request(&mut crashed);
    assert!(!matches!(
        coordinator.apply(request),
        ApplyOutcome::Admitted { .. }
    ));
}

#[test]
fn a_stop_that_ends_before_the_intent_commits_signals_nothing() {
    assert_not_started(crash_stop_at(FaultPoint::BeforeIntent, false));
}

#[test]
fn a_stop_that_ends_after_the_intent_signals_nothing() {
    assert_not_started(crash_stop_at(FaultPoint::AfterIntent, false));
}

#[test]
fn a_stop_that_ends_after_the_consumption_is_never_replayed() {
    // The target exits at `SIGTERM`. It is alive after the restart, so no
    // lifetime sent the signal, but that is not proof that the dead child
    // did not: the step stays unknown, and its lease stays.
    assert_unknown_and_held(crash_stop_at(FaultPoint::AfterConsume, false));
}

#[test]
fn a_stop_that_ends_in_the_native_call_keeps_the_unknown_outcome() {
    // The graceful signal was delivered and ignored. The plan has a force
    // step after a grace period of 300 ms. The restart does not send a
    // signal again and does not run the force step after the grace period:
    // a `SIGKILL` would end the target.
    assert_unknown_and_held(crash_stop_with(
        FaultPoint::AfterSignal,
        true,
        Escalation::ForceAfterGrace,
    ));
}

#[test]
fn a_stop_that_ends_before_its_result_commits_recovers_the_exit() {
    for point in [
        FaultPoint::BeforeStepResult,
        FaultPoint::BeforeOperationResult,
    ] {
        let mut crashed = crash_stop_at(point, false);
        let status: ExitStatus = crashed.target.0.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{point:?}");
        let mut coordinator = restart(&mut crashed.bench);
        let operation: Operation = stored(&crashed.bench, &crashed.operation_id);
        assert!(operation.state().is_settled(), "{point:?}: {operation:?}");
        assert_ne!(operation.state(), &OperationState::UnknownOutcome);
        let effect: &TargetEffect = &effects(&operation)[0];
        assert!(
            matches!(
                effect,
                TargetEffect::AlreadyExited | TargetEffect::ExitVerified
            ),
            "{point:?}: {effect:?}"
        );
        // The old approval does not target the process again.
        assert!(!matches!(
            coordinator.apply(stored_request(&crashed.plan)),
            ApplyOutcome::Admitted { .. }
        ));
    }
}

#[test]
fn a_volatile_intervention_that_ends_does_not_replenish_its_budget() {
    let tree = Tree::new();
    let base: PathBuf = tree.base().to_path_buf();
    CoordinatorChild::start(FaultPoint::AfterVolatileConsume, Mode::Volatile, &base)
        .wait_for_fault(FaultPoint::AfterVolatileConsume);
    let old_epoch = ExecutorEpochId::new(
        std::fs::read_to_string(base.join(EPOCH_FILE))
            .unwrap()
            .trim(),
    )
    .unwrap();

    // The durable journal has no record of the volatile operation.
    let journal = open_journal(&tree.database);
    assert_eq!(journal.unsettled_operations(10).unwrap(), Vec::new());
    drop(journal);

    let mut bench = Bench::on(tree, true, TrashMode::Move, 1);
    let incident = incident_id(INCIDENT);
    bench.authority.open_incident(&incident, bench.clock.now());
    let member = bench.host.spawn(MEMBER);
    bench.host.world().exits_on_term.insert(MEMBER);
    let mut coordinator = bench.start();
    assert_ne!(coordinator.executor_epoch(), &old_epoch);
    bench.clock.advance(101 * 1_000_000_000);
    let plan: Plan = automatic_stop_plan(
        "plan_2",
        &bench.authority,
        &incident,
        TriggerClass::GlobalCriticalMemory,
        vec![member],
        Escalation::None,
        bench.clock.now(),
    );
    // The allowance of the incident of the old epoch, while the pressure
    // continues: the lost volatile counts are not evidence of no usage.
    let error = refusal(
        &mut coordinator,
        automatic_request(&plan, allowance(&incident, &old_epoch, 3)),
    );
    assert_eq!(error.code.as_str(), code::BUDGET_EXHAUSTED);
    assert_eq!(coordinator.remaining_slots(&incident), Some(0));
    assert_eq!(bench.host.calls(), Vec::new());
}
