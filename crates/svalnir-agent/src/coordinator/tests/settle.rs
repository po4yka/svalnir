//! The settled after-sample of the available capacity
//! (`docs/ACTION_CONTRACTS.md` section 9, "Settled after-sample"), with
//! injected samples and the controlled clock.

use svalnir_core::action::{
    ActionClass, AfterSample, AfterSampleState, OperationState, ResourceEffect,
};
use svalnir_core::quantity::{ByteDelta, Bytes, Nanoseconds};

use super::super::{AfterSampleLimits, OperationView, Phase};
use super::support::{
    Bench, SECOND, admitted, cleanup_plan, open_journal, run, settle_samples, stored_request,
};

/// Short limits: 2 s between samples, a bound of 100 bytes, 4 samples.
fn limits() -> AfterSampleLimits {
    AfterSampleLimits {
        interval: Nanoseconds::new(2 * SECOND),
        bound: Bytes::new(100),
        max_samples: 4,
    }
}

/// The single capacity effect of a view: its after value, its change, and
/// its after-sample state.
fn capacity(effects: &[ResourceEffect]) -> (Option<u64>, Option<ByteDelta>, AfterSample) {
    match effects {
        [
            ResourceEffect::Capacity(effect),
            ResourceEffect::FileWork(_),
        ]
        | [ResourceEffect::Capacity(effect)] => (
            effect.after().value().map(|bytes| bytes.get()),
            effect.delta(),
            effect.after_sample(),
        ),
        other => panic!("no single capacity effect: {other:?}"),
    }
}

/// Runs one removal of the file `a` with the capacity `samples` (the
/// before-sample first) and returns the bench, the coordinator, and the
/// view at the settlement of the operation.
fn removal(
    samples: &[Option<u64>],
) -> (
    Bench,
    Box<super::support::TestCoordinator>,
    svalnir_core::id::OperationId,
    OperationView,
) {
    let mut bench = Bench::new();
    bench.tree.file("a");
    bench.measurements.0.lock().unwrap().capacity = samples.iter().copied().collect();
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    coordinator.set_after_sample_limits(limits());
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    (bench, coordinator, operation_id, view)
}

#[test]
fn two_close_samples_settle_the_after_value() {
    let (bench, mut coordinator, operation_id, first) =
        removal(&[Some(1_000), Some(1_400), Some(1_450)]);
    assert_eq!(first.phase, Phase::Finished);
    assert_eq!(first.operation.state(), &OperationState::Completed);
    // At the settlement the after value is the first sample, and it is
    // pending.
    assert_eq!(
        capacity(&first.resource_effects),
        (
            Some(1_400),
            ByteDelta::new(400).ok(),
            AfterSample {
                state: AfterSampleState::Pending,
                samples: 1
            }
        )
    );
    assert_eq!(
        svalnir_core::action::WorkTotals::recorded(&first.resource_effects),
        Some(first.work)
    );
    let settled_at = bench.clock.now();
    let view = settle_samples(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(
        svalnir_core::action::WorkTotals::recorded(&view.resource_effects),
        Some(first.work)
    );
    // The second sample is within the bound of the first one.
    assert_eq!(
        capacity(&view.resource_effects),
        (
            Some(1_450),
            ByteDelta::new(450).ok(),
            AfterSample {
                state: AfterSampleState::Settled,
                samples: 2
            }
        )
    );
    // It came one interval later, on the controlled clock.
    assert_eq!(bench.clock.now(), settled_at + 2 * SECOND);
    // Each client reads the final record from the journal.
    let client = open_journal(&bench.tree.database);
    assert_eq!(
        client.resource_effects(&operation_id).unwrap(),
        view.resource_effects
    );
    // The outcome did not change.
    assert_eq!(
        client
            .try_operation(&operation_id)
            .unwrap()
            .unwrap()
            .state(),
        &OperationState::Completed
    );
    assert!(coordinator.shutdown().is_ok());
}

#[test]
fn samples_that_keep_changing_are_not_settled_at_the_limit() {
    let (bench, mut coordinator, operation_id, _) = removal(&[
        Some(1_000),
        Some(1_400),
        Some(1_600),
        Some(1_800),
        Some(2_000),
        Some(2_200),
    ]);
    let view = settle_samples(&mut coordinator, &bench.clock, &operation_id);
    // Four samples, each 200 bytes from the one before: the limit came
    // first. The record has the last sample.
    assert_eq!(
        capacity(&view.resource_effects),
        (
            Some(2_000),
            ByteDelta::new(1_000).ok(),
            AfterSample {
                state: AfterSampleState::NotSettled,
                samples: 4
            }
        )
    );
    let calls: u32 = bench.measurements.0.lock().unwrap().capacity_calls;
    // The before-sample, then four after-samples, and no more.
    assert_eq!(calls, 5);
    // No further step takes a sample or asks to wake for one.
    let progress = coordinator.step();
    assert_eq!(progress.wake_at, None);
    assert_eq!(bench.measurements.0.lock().unwrap().capacity_calls, 5);
    let client = open_journal(&bench.tree.database);
    assert_eq!(
        client.resource_effects(&operation_id).unwrap(),
        view.resource_effects
    );
}

#[test]
fn a_sample_with_no_value_is_not_settled() {
    let (bench, mut coordinator, operation_id, _) =
        removal(&[Some(1_000), Some(1_400), None, None, None]);
    let view = settle_samples(&mut coordinator, &bench.clock, &operation_id);
    let (after, delta, sample) = capacity(&view.resource_effects);
    assert_eq!((after, delta), (None, None));
    assert_eq!(sample.state, AfterSampleState::NotSettled);
    assert_eq!(sample.samples, 4);
}

#[test]
fn the_wait_holds_no_lease_and_a_step_never_sleeps() {
    let (bench, mut coordinator, operation_id, first) =
        removal(&[Some(1_000), Some(1_400), Some(1_450)]);
    assert_eq!(
        capacity(&first.resource_effects).2.state,
        AfterSampleState::Pending
    );
    // While the sample waits, a plan on the same cleanup root is admitted:
    // the first operation released its leases at its settlement.
    bench.tree.file("b");
    let second = cleanup_plan(
        "plan_2",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["b"],
        bench.clock.now(),
    );
    bench.store(&second);
    let second_id = admitted(&mut coordinator, stored_request(&second));
    // A step returns at once with the time of the next sample.
    let now = bench.clock.now();
    let progress = coordinator.step();
    assert!(progress.wake_at.is_some());
    assert_eq!(bench.clock.now(), now);
    let view = run(&mut coordinator, &bench.clock, &second_id);
    assert_eq!(view.operation.state(), &OperationState::Completed);
    let first = settle_samples(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(
        capacity(&first.resource_effects).2.state,
        AfterSampleState::Settled
    );
}

#[test]
fn a_coordinator_that_stops_records_the_sample_as_not_settled() {
    let (mut bench, coordinator, operation_id, first) =
        removal(&[Some(1_000), Some(1_400), Some(1_450)]);
    assert_eq!(
        capacity(&first.resource_effects).2.state,
        AfterSampleState::Pending
    );
    drop(coordinator.shutdown().unwrap());
    let client = open_journal(&bench.tree.database);
    let (after, _, sample) = capacity(&client.resource_effects(&operation_id).unwrap());
    assert_eq!(after, Some(1_400));
    assert_eq!(
        sample,
        AfterSample {
            state: AfterSampleState::NotSettled,
            samples: 1
        }
    );
    // A later lifetime takes no sample of an earlier one.
    let later = bench.start();
    let stored = later.operation(&operation_id).unwrap().unwrap();
    assert_eq!(
        capacity(&stored.resource_effects).2.state,
        AfterSampleState::NotSettled
    );
}

#[test]
fn a_limit_of_one_sample_is_not_settled_at_once() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    bench.measurements.0.lock().unwrap().capacity = [Some(1_000), Some(1_400)].into();
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    coordinator.set_after_sample_limits(AfterSampleLimits {
        max_samples: 1,
        ..limits()
    });
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(
        capacity(&view.resource_effects).2,
        AfterSample {
            state: AfterSampleState::NotSettled,
            samples: 1
        }
    );
    assert_eq!(coordinator.step().wake_at, None);
}

#[test]
fn a_stop_that_is_not_clean_still_records_the_sample_as_not_settled() {
    let mut bench = Bench::new();
    // The submission of the removal is not certain: the operation is
    // `UnknownOutcome` and stays parked with its leases, so the shutdown
    // is refused as not clean.
    bench.uncertain_submission = true;
    bench.tree.file("a");
    bench.measurements.0.lock().unwrap().capacity = [Some(1_000), Some(1_400)].into();
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    coordinator.set_after_sample_limits(limits());
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(view.operation.state(), &OperationState::UnknownOutcome);
    assert_eq!(
        capacity(&view.resource_effects).2.state,
        AfterSampleState::Pending
    );
    let Err((coordinator, _)) = coordinator.shutdown() else {
        panic!("a parked operation makes the stop not clean");
    };
    let client = open_journal(&bench.tree.database);
    assert_eq!(
        capacity(&client.resource_effects(&operation_id).unwrap()).2,
        AfterSample {
            state: AfterSampleState::NotSettled,
            samples: 1
        }
    );
    // The view of the parked operation has the final record too.
    let parked = coordinator.operation(&operation_id).unwrap().unwrap();
    assert_eq!(
        capacity(&parked.resource_effects).2.state,
        AfterSampleState::NotSettled
    );
}

#[test]
fn an_interval_of_zero_takes_one_sample_in_each_step() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    bench.measurements.0.lock().unwrap().capacity = [
        Some(1_000),
        Some(1_400),
        Some(1_600),
        Some(1_800),
        Some(2_000),
    ]
    .into();
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    coordinator.set_after_sample_limits(AfterSampleLimits {
        interval: Nanoseconds::new(0),
        ..limits()
    });
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    run(&mut coordinator, &bench.clock, &operation_id);
    let calls = bench.measurements.0.lock().unwrap().capacity_calls;
    bench.clock.advance(SECOND);
    coordinator.step();
    assert_eq!(
        bench.measurements.0.lock().unwrap().capacity_calls,
        calls + 1
    );
}

#[test]
fn sqlite_busy_preserves_the_frozen_sample_and_retries_only_its_write() {
    let (bench, mut coordinator, id, first) =
        removal(&[Some(1_000), Some(1_400), Some(1_450), Some(9_999)]);
    let mut blocker = rusqlite::Connection::open(&bench.tree.database).unwrap();
    let lock = blocker
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    bench.clock.advance(2 * SECOND);
    let (_, next) = coordinator.sample_after(bench.clock.reading().clock.now);
    assert_eq!(next.unwrap().get(), bench.clock.now() + 2 * SECOND);
    let pending = coordinator.operation(&id).unwrap().unwrap();
    assert!(pending.degraded_recording);
    assert_eq!(pending.operation, first.operation);
    assert_eq!(
        coordinator.journal().inner.resource_effects(&id).unwrap(),
        first.resource_effects
    );
    lock.rollback().unwrap();
    let final_view = settle_samples(&mut coordinator, &bench.clock, &id);
    assert!(!final_view.degraded_recording);
    assert_eq!(final_view.operation, first.operation);
    assert_eq!(
        capacity(&final_view.resource_effects),
        (
            Some(1_450),
            ByteDelta::new(450).ok(),
            AfterSample {
                state: AfterSampleState::Settled,
                samples: 2
            }
        )
    );
    assert_eq!(
        open_journal(&bench.tree.database)
            .resource_effects(&id)
            .unwrap(),
        final_view.resource_effects
    );
    assert_eq!(bench.measurements.0.lock().unwrap().capacity_calls, 3);
    assert_eq!(bench.intents(), 1);
    assert_eq!(coordinator.step().wake_at, None);
}

#[test]
fn persistent_full_journal_bounds_writes_without_resampling_or_replaying() {
    let (bench, mut coordinator, id, first) = removal(&[Some(1_000), Some(1_400), Some(1_450)]);
    bench.fail(super::support::FailPoint::EffectsFull);
    let started = bench.clock.now();
    let view = settle_samples(&mut coordinator, &bench.clock, &id);
    assert_eq!(bench.clock.now(), started + 6 * SECOND);
    assert!(view.degraded_recording);
    assert_eq!(view.operation, first.operation);
    assert_eq!(bench.measurements.0.lock().unwrap().capacity_calls, 3);
    assert_eq!(bench.intents(), 1);
    assert_eq!(coordinator.step().wake_at, None);
    assert_eq!(
        open_journal(&bench.tree.database)
            .resource_effects(&id)
            .unwrap(),
        first.resource_effects
    );
}

#[test]
fn shutdown_flushes_the_final_sample_without_changing_its_state() {
    let (bench, mut coordinator, id, _) = removal(&[Some(1_000), Some(1_400), Some(1_450)]);
    bench.fail(super::support::FailPoint::EffectsFull);
    bench.clock.advance(2 * SECOND);
    assert!(coordinator.step().wake_at.is_some());
    bench.heal();
    drop(coordinator.shutdown().unwrap());
    let effects = open_journal(&bench.tree.database)
        .resource_effects(&id)
        .unwrap();
    assert_eq!(
        capacity(&effects).2,
        AfterSample {
            state: AfterSampleState::Settled,
            samples: 2
        }
    );
    assert_eq!(bench.measurements.0.lock().unwrap().capacity_calls, 3);
}
