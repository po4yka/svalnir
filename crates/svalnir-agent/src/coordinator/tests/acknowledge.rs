//! An `UnknownOutcome` operation of an earlier lifetime holds its leases,
//! the coordinator reconciles it again at an interval, and an
//! acknowledgment releases the leases.

use svalnir_core::action::{ActionClass, ErrorFamily, Escalation, Journal as _, OperationState};
use svalnir_core::id::{OperationId, RequestId};

use super::super::{FileProbe, HELD_RECONCILIATION_INTERVAL, code};
use super::support::{
    Bench, FailPoint, TestCoordinator, admitted, cleanup_plan, open_journal, principal, queued,
    refusal, stop_plan, stored_request,
};
use crate::journal::{RequestBody, RequestCompletion, RequestStatus};

/// A bench whose journal has an `UnknownOutcome` operation of an earlier
/// lifetime: the entry `a` is at its name after a consumed dispatch, so
/// no evidence settles the step. Returns the coordinator of the new
/// lifetime after its reconciliation.
fn unknown_after_restart() -> (Bench, Box<TestCoordinator>, OperationId) {
    let mut bench = Bench::new();
    bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    bench.fail(FailPoint::RecordStep);
    bench.fail(FailPoint::RecordOperation);
    coordinator.step();
    drop(coordinator);
    bench.heal();
    // A replacement at the name of the entry is a different target.
    bench.tree.file("a");
    *bench.host.file_probe.lock().unwrap() = Some(FileProbe::PlannedObject);
    let mut coordinator = bench.start();
    coordinator.step();
    assert!(!coordinator.reconciliation_pending());
    let stored = open_journal(&bench.tree.database)
        .operation(&operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.state(), &OperationState::UnknownOutcome);
    (bench, coordinator, operation_id)
}

#[test]
fn a_reconciliation_of_more_than_one_page_reads_each_operation() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    let member = bench.host.spawn(4242);
    let cleanup = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    let stop = stop_plan("plan_2", vec![member], Escalation::None, bench.clock.now());
    bench.store(&cleanup);
    bench.store(&stop);
    let mut coordinator = bench.start();
    let operations = [
        admitted(&mut coordinator, stored_request(&cleanup)),
        admitted(&mut coordinator, stored_request(&stop)),
    ];
    drop(coordinator);

    bench.fail(FailPoint::SmallRecoveryPage);
    let mut coordinator = bench.start();
    coordinator.step();
    assert!(coordinator.reconciliation_pending());
    coordinator.step();
    assert!(!coordinator.reconciliation_pending());
    let journal = open_journal(&bench.tree.database);
    for operation in &operations {
        let stored = journal.operation(operation).unwrap().unwrap();
        assert!(stored.state().is_settled(), "{:?}", stored.state());
    }
    assert_eq!(bench.intents(), 0);
}

#[test]
fn a_held_operation_is_released_only_after_the_last_page() {
    use crate::journal::{CoordinatorLock, CoordinatorRole};
    use svalnir_core::id::ExecutorEpochId;

    let mut bench = Bench::new();
    *bench.host.file_probe.lock().unwrap() = Some(FileProbe::Unknown);
    let wall = |bench: &Bench| super::support::wall(bench.clock.now());
    let operations: Vec<OperationId> = {
        let lock =
            CoordinatorLock::try_acquire(&bench.tree.database, CoordinatorRole::Client).unwrap();
        let mut journal = open_journal(&bench.tree.database);
        let epoch = ExecutorEpochId::new("epoch_early").unwrap();
        journal
            .begin_coordination(&lock, &epoch, wall(&bench))
            .unwrap();
        (1..=3)
            .map(|number| {
                crate::journal::tests::acknowledgment::unknown_operation_of(
                    &mut journal,
                    &format!("plan_early_{number}"),
                    &format!("operation_early_{number}"),
                    epoch.as_str(),
                )
                .operation_id()
                .clone()
            })
            .collect()
    };

    bench.fail(FailPoint::SmallRecoveryPage);
    let mut coordinator = bench.start();
    for _ in 0..4 {
        coordinator.step();
    }
    assert!(!coordinator.reconciliation_pending());
    let held = |coordinator: &TestCoordinator| -> Vec<OperationId> {
        coordinator.ledger.held_unknown().cloned().collect()
    };
    assert_eq!(held(&coordinator), operations);

    open_journal(&bench.tree.database)
        .acknowledge_unknown_outcome(
            &operations[0],
            &principal(),
            wall(&bench),
            &ExecutorEpochId::new("epoch_1").unwrap(),
        )
        .unwrap();
    bench.clock.advance(HELD_RECONCILIATION_INTERVAL.get());
    coordinator.step();
    assert_eq!(held(&coordinator), operations);
    coordinator.step();
    assert_eq!(held(&coordinator), operations[1..]);
}

/// A plan for the entry `name` below the same cleanup root.
fn conflicting(bench: &Bench, plan: &str, name: &str) -> svalnir_core::action::Plan {
    bench.tree.file(name);
    let plan = cleanup_plan(
        plan,
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &[name],
        bench.clock.now(),
    );
    bench.store(&plan);
    plan
}

#[test]
fn an_unknown_operation_of_an_earlier_lifetime_holds_its_lease_until_it_is_settled() {
    let (bench, mut coordinator, operation_id) = unknown_after_restart();
    let second = conflicting(&bench, "plan_2", "c");
    // The conflicting plan is refused as for a live lease.
    let error = refusal(&mut coordinator, stored_request(&second));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);
    assert_eq!(error.family, ErrorFamily::Limits);

    // The entry goes. Before the interval, no new reconciliation reads it.
    *bench.host.file_probe.lock().unwrap() = Some(FileProbe::Absent);
    let progress = coordinator.step();
    assert!(progress.wake_at.is_some());
    let drained = coordinator.drain_step();
    assert!(!drained.worked);
    assert!(drained.wake_at.is_none());
    assert!(coordinator.step().wake_at.is_some());
    bench.clock.advance(HELD_RECONCILIATION_INTERVAL.get() / 2);
    coordinator.step();
    let error = refusal(&mut coordinator, stored_request(&second));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);

    // After the interval the reconciliation settles the operation and
    // releases its lease.
    bench.clock.advance(HELD_RECONCILIATION_INTERVAL.get());
    coordinator.step();
    let stored = open_journal(&bench.tree.database)
        .operation(&operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.state(), &OperationState::Completed);
    let third = conflicting(&bench, "plan_3", "d");
    admitted(&mut coordinator, stored_request(&third));
}

#[test]
fn an_acknowledgment_releases_the_lease_and_keeps_the_unknown_result() {
    let (mut bench, mut coordinator, operation_id) = unknown_after_restart();
    let second = conflicting(&bench, "plan_2", "c");
    assert_eq!(
        refusal(&mut coordinator, stored_request(&second))
            .code
            .as_str(),
        code::LEASE_UNAVAILABLE
    );

    let first = coordinator
        .acknowledge(&operation_id, &principal())
        .unwrap();
    assert!(!first.repeated);
    admitted(&mut coordinator, stored_request(&second));
    // The recorded result stays `UnknownOutcome`, with the
    // acknowledgment.
    let journal = open_journal(&bench.tree.database);
    assert_eq!(
        journal.operation(&operation_id).unwrap().unwrap().state(),
        &OperationState::UnknownOutcome
    );
    assert_eq!(
        journal.acknowledgment(&operation_id).unwrap(),
        Some(first.acknowledgment.clone())
    );
    drop(journal);
    // A repeated acknowledgment is the first one.
    let repeated = coordinator
        .acknowledge(&operation_id, &principal())
        .unwrap();
    assert!(repeated.repeated);
    assert_eq!(repeated.acknowledgment, first.acknowledgment);

    // An unknown operation and an operation in a different state are
    // refused.
    let error = coordinator
        .acknowledge(&OperationId::new("operation_none").unwrap(), &principal())
        .unwrap_err();
    assert_eq!(error.code.as_str(), code::OPERATION_NOT_FOUND);
    assert_eq!(error.family, ErrorFamily::Evidence);
    let plan_of_second = open_journal(&bench.tree.database)
        .operation_of_plan(&second.plan_id)
        .unwrap()
        .unwrap();
    let error = coordinator
        .acknowledge(plan_of_second.operation_id(), &principal())
        .unwrap_err();
    assert_eq!(error.code.as_str(), code::OPERATION_NOT_UNKNOWN_OUTCOME);
    assert_eq!(error.family, ErrorFamily::Request);

    // A restart does not hold the lease of the acknowledged operation.
    super::support::run(
        &mut coordinator,
        &bench.clock,
        plan_of_second.operation_id(),
    );
    assert!(coordinator.shutdown().is_ok());
    let mut coordinator = bench.start();
    coordinator.step();
    let third = conflicting(&bench, "plan_3", "d");
    admitted(&mut coordinator, stored_request(&third));
}

#[test]
fn a_queued_acknowledgment_is_served_by_the_coordinator() {
    let (bench, mut coordinator, operation_id) = unknown_after_restart();
    let body = RequestBody::Acknowledge {
        operation_id: operation_id.clone(),
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_1", body, bench.clock.now()))
        .unwrap();
    coordinator.step();
    let status = open_journal(&bench.tree.database)
        .request_status(&RequestId::new("request_1").unwrap())
        .unwrap();
    assert!(
        matches!(
            status,
            Some(RequestStatus::Completed {
                completion: RequestCompletion::Acknowledged {
                    repeated: false,
                    ..
                }
            })
        ),
        "{status:?}"
    );
    let second = conflicting(&bench, "plan_2", "c");
    admitted(&mut coordinator, stored_request(&second));
}

#[test]
fn a_consumed_step_that_the_reconciliation_cannot_settle_holds_its_lease() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    bench.fail(FailPoint::RecordStep);
    bench.fail(FailPoint::RecordOperation);
    coordinator.step();
    drop(coordinator);
    bench.heal();
    // The record of the consumed step is of a form that this build does
    // not recognize: the reconciliation writes nothing for the step, and
    // the operation keeps its state, which is not `UnknownOutcome`.
    bench.fail(FailPoint::RecoveryUnrecognized);
    let mut coordinator = bench.start();
    coordinator.step();
    assert!(!coordinator.reconciliation_pending());
    let stored = open_journal(&bench.tree.database)
        .operation(&operation_id)
        .unwrap()
        .unwrap();
    assert_ne!(stored.state(), &OperationState::UnknownOutcome);
    assert!(!stored.state().is_settled());

    // The step possibly issued a call: a conflicting plan is refused as
    // for a live lease.
    let second = conflicting(&bench, "plan_2", "c");
    let error = refusal(&mut coordinator, stored_request(&second));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);
    assert_eq!(error.family, ErrorFamily::Limits);
}
