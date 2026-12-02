//! A rearm request of the queue reaches the controller of the agent.

use svalnir_core::action::Journal as _;
use svalnir_core::authority::Generation;
use svalnir_core::grant::AuthorityState;
use svalnir_core::id::{IncidentId, RequestId};
use svalnir_core::policy::PolicyId;
use svalnir_core::state::PressureState;

use super::{
    Bench, GIBIBYTE, SAMPLE, TestClock, TestIdle, journal_path, paused, user, validated_registry,
    wall,
};
use crate::journal::{
    AgentRecord, JournalOptions, OperationJournal, QueuedRequest, RequestBody, RequestCompletion,
    RequestStatus,
};

fn rearm_request(
    id: &str,
    incident_id: &IncidentId,
    generation: Generation,
    now: u64,
) -> QueuedRequest {
    QueuedRequest {
        request_id: RequestId::new(id).unwrap(),
        principal: svalnir_core::action::Principal {
            uid: user(),
            session: None,
            role: svalnir_core::action::ClientRole::Cli,
            client_name: None,
        },
        body: RequestBody::Rearm {
            policy: PolicyId::MemoryGuard,
            incident_id: incident_id.clone(),
            generation,
        },
        enqueued_at: wall(now),
    }
}

fn completion(bench: &Bench, id: &str) -> RequestCompletion {
    match bench
        .journal()
        .request_status(&RequestId::new(id).unwrap())
        .unwrap()
    {
        Some(RequestStatus::Completed { completion }) => completion,
        other => panic!("the request is not complete: {other:?}"),
    }
}

#[test]
fn a_queued_rearm_gives_a_new_generation_and_a_refused_one_changes_nothing() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    let active: AuthorityState = bench.seed_authority();
    let mut driver = bench.start();
    // Sustained critical pressure opens a memory incident. No application
    // is a candidate, so the controller makes no plan.
    for _ in 0..40 {
        driver.tick(Some(bench.sample(
            100 * GIBIBYTE,
            PressureState::Critical,
            Vec::new(),
        )));
        if driver.controller_state().memory_incident.is_some() {
            break;
        }
        bench.clock.advance(SAMPLE);
    }
    let record = driver
        .controller_state()
        .memory_incident
        .clone()
        .expect("a memory incident opened");
    assert_eq!(record.budget.generation, Generation::new(1));

    // A client queues a rearm of the current generation.
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-1",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    bench.clock.advance(SAMPLE);
    driver.tick(Some(bench.sample(
        100 * GIBIBYTE,
        PressureState::Critical,
        Vec::new(),
    )));
    assert_eq!(
        completion(&bench, "request-rearm-1"),
        RequestCompletion::Rearmed {
            incident_id: record.incident_id.clone(),
            previous_generation: Generation::new(1),
            new_generation: Generation::new(2),
        }
    );
    let generation = |state: &crate::controller::ControllerState| {
        state.memory_incident.as_ref().unwrap().budget.generation
    };
    assert_eq!(generation(driver.controller_state()), Generation::new(2));
    // The controller record of the journal has the new generation.
    assert_eq!(generation(&bench.controller_record()), Generation::new(2));

    // A pause is in effect: the next rearm is refused, and the generation
    // does not change.
    bench.write_authority(&paused(&active, bench.clock.now()));
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-2",
            &record.incident_id,
            Generation::new(2),
            bench.clock.now(),
        ))
        .unwrap();
    bench.clock.advance(SAMPLE);
    driver.tick(Some(bench.sample(
        100 * GIBIBYTE,
        PressureState::Critical,
        Vec::new(),
    )));
    match completion(&bench, "request-rearm-2") {
        RequestCompletion::Rejected { error } => {
            assert_eq!(error.code.as_str(), "automation_paused");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(generation(driver.controller_state()), Generation::new(2));
    assert_eq!(generation(&bench.controller_record()), Generation::new(2));
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
}

#[test]
fn a_pause_that_the_journal_has_before_the_claim_of_a_rearm_refuses_it() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    let active: AuthorityState = bench.seed_authority();
    let mut driver = bench.start();
    for _ in 0..40 {
        driver.tick(Some(bench.sample(
            100 * GIBIBYTE,
            PressureState::Critical,
            Vec::new(),
        )));
        if driver.controller_state().memory_incident.is_some() {
            break;
        }
        bench.clock.advance(SAMPLE);
    }
    let record = driver
        .controller_state()
        .memory_incident
        .clone()
        .expect("a memory incident opened");
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-1",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    // A client pauses the agent after the tick read the authority record
    // and before the coordinator claims the rearm request.
    let pause: AuthorityState = paused(&active, bench.clock.now());
    let path = journal_path(&bench.state);
    let at = wall(bench.clock.now());
    bench.footprint_hook.set(move || {
        let options = JournalOptions {
            full_fsync: false,
            ..JournalOptions::default()
        };
        OperationJournal::open(&path, &options)
            .unwrap()
            .put_agent_record(AgentRecord::Authority, &pause, None, at)
            .unwrap();
    });
    bench.clock.advance(SAMPLE);
    driver.tick(Some(bench.sample(
        100 * GIBIBYTE,
        PressureState::Critical,
        Vec::new(),
    )));
    match completion(&bench, "request-rearm-1") {
        RequestCompletion::Rejected { error } => {
            assert_eq!(error.code.as_str(), "automation_paused");
        }
        other => panic!("{other:?}"),
    }
    let generation = driver
        .controller_state()
        .memory_incident
        .as_ref()
        .unwrap()
        .budget
        .generation;
    assert_eq!(generation, Generation::new(1));
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
}

/// Opens a memory incident with sustained critical pressure and returns
/// its record. No application is a candidate, so no plan is made.
fn open_memory_incident(
    bench: &Bench,
    driver: &mut crate::runtime::Driver,
) -> crate::controller::MemoryIncidentRecord {
    for _ in 0..40 {
        driver.tick(Some(bench.sample(
            100 * GIBIBYTE,
            PressureState::Critical,
            Vec::new(),
        )));
        if driver.controller_state().memory_incident.is_some() {
            break;
        }
        bench.clock.advance(SAMPLE);
    }
    driver
        .controller_state()
        .memory_incident
        .clone()
        .expect("a memory incident opened")
}

/// Records an `UnknownOutcome` operation of an earlier executor lifetime
/// in the journal of `bench`, as a coordinator of that lifetime would.
fn record_unknown_operation(bench: &Bench, id: &str) -> svalnir_core::id::OperationId {
    use crate::journal::{CoordinatorLock, CoordinatorRole};
    let lock =
        CoordinatorLock::try_acquire(&journal_path(&bench.state), CoordinatorRole::Client).unwrap();
    let mut journal = bench.journal();
    // One earlier lifetime for each operation: a lifetime is registered
    // one time.
    let epoch_text: String = format!("epoch_of_{id}");
    let epoch = svalnir_core::id::ExecutorEpochId::new(epoch_text.clone()).unwrap();
    journal
        .begin_coordination(&lock, &epoch, wall(bench.clock.now()))
        .unwrap();
    let operation = crate::journal::tests::acknowledgment::unknown_operation_of(
        &mut journal,
        &format!("plan_{id}"),
        id,
        &epoch_text,
    );
    operation.operation_id().clone()
}

/// Writes the stored controller record with `change` applied.
fn change_controller_record(
    bench: &Bench,
    change: impl FnOnce(&mut crate::controller::ControllerState),
) {
    let mut record = bench.controller_record();
    change(&mut record);
    bench
        .journal()
        .put_agent_record(
            AgentRecord::Controller,
            &record,
            None,
            wall(bench.clock.now()),
        )
        .unwrap();
}

fn acknowledge_request(
    id: &str,
    operation_id: &svalnir_core::id::OperationId,
    now: u64,
) -> QueuedRequest {
    QueuedRequest {
        request_id: RequestId::new(id).unwrap(),
        principal: svalnir_core::action::Principal {
            uid: user(),
            session: None,
            role: svalnir_core::action::ClientRole::Cli,
            client_name: None,
        },
        body: RequestBody::Acknowledge {
            operation_id: operation_id.clone(),
        },
        enqueued_at: wall(now),
    }
}

fn critical_tick(bench: &Bench, driver: &mut crate::runtime::Driver) {
    bench.clock.advance(SAMPLE);
    driver.tick(Some(bench.sample(
        100 * GIBIBYTE,
        PressureState::Critical,
        Vec::new(),
    )));
}

#[test]
fn an_acknowledgment_of_the_unknown_operation_of_an_incident_permits_a_rearm() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    bench.seed_authority();
    let mut driver = bench.start();
    let record = open_memory_incident(&bench, &mut driver);
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);

    // An operation of the incident ended with an effect that is not known.
    let operation_id = record_unknown_operation(&bench, "operation_unknown");
    change_controller_record(&bench, |state| {
        let incident = state.memory_incident.as_mut().unwrap();
        incident.unknown_outcome = true;
        incident.unknown_effects.add(Some(&operation_id));
    });
    let mut driver = bench.start();
    assert!(
        driver
            .controller_state()
            .memory_incident
            .as_ref()
            .unwrap()
            .unknown_outcome
    );

    // The rearm is refused while the outcome is unknown.
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-1",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    match completion(&bench, "request-rearm-1") {
        RequestCompletion::Rejected { error } => {
            assert_eq!(error.code.as_str(), "incident_outcome_unknown");
        }
        other => panic!("{other:?}"),
    }

    // The user acknowledges the operation. The controller record of the
    // incident has the decision, and the operation keeps its result.
    bench
        .journal()
        .enqueue_request(&acknowledge_request(
            "request-acknowledge-1",
            &operation_id,
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    assert!(matches!(
        completion(&bench, "request-acknowledge-1"),
        RequestCompletion::Acknowledged {
            repeated: false,
            ..
        }
    ));
    critical_tick(&bench, &mut driver);
    for state in [driver.controller_state().clone(), bench.controller_record()] {
        let incident = state.memory_incident.unwrap();
        assert!(!incident.unknown_outcome);
        assert!(incident.unknown_effects.is_empty());
    }
    let journal = bench.journal();
    assert!(journal.acknowledgment(&operation_id).unwrap().is_some());
    assert_eq!(
        journal.operation(&operation_id).unwrap().unwrap().state(),
        &svalnir_core::action::OperationState::UnknownOutcome
    );
    drop(journal);

    // A rearm is then admitted.
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-2",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    assert_eq!(
        completion(&bench, "request-rearm-2"),
        RequestCompletion::Rearmed {
            incident_id: record.incident_id.clone(),
            previous_generation: Generation::new(1),
            new_generation: Generation::new(2),
        }
    );
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
}

#[test]
fn an_acknowledgment_of_an_operation_of_no_incident_changes_no_incident() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    bench.seed_authority();
    let mut driver = bench.start();
    let record = open_memory_incident(&bench, &mut driver);
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);

    // The incident has an unknown effect with no operation, for example a
    // plan that was in progress at a restart before its admission; a
    // manual operation with an unknown outcome belongs to no incident.
    let manual = record_unknown_operation(&bench, "operation_manual");
    change_controller_record(&bench, |state| {
        let incident = state.memory_incident.as_mut().unwrap();
        incident.unknown_outcome = true;
        incident.unknown_effects.add(None);
    });
    let mut driver = bench.start();
    let before = driver.controller_state().clone();
    bench
        .journal()
        .enqueue_request(&acknowledge_request(
            "request-acknowledge-manual",
            &manual,
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    critical_tick(&bench, &mut driver);
    assert!(matches!(
        completion(&bench, "request-acknowledge-manual"),
        RequestCompletion::Acknowledged { .. }
    ));
    // The acknowledgment is recorded and the incident still has its
    // unknown outcome: the rearm stays refused.
    assert!(bench.journal().acknowledgment(&manual).unwrap().is_some());
    let incident = driver.controller_state().memory_incident.clone().unwrap();
    assert!(incident.unknown_outcome);
    assert!(incident.unknown_effects.without_operation);
    assert_eq!(incident.unknown_effects.operations, Vec::new());
    assert_eq!(
        incident.unknown_effects,
        before.memory_incident.unwrap().unknown_effects
    );
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-1",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    match completion(&bench, "request-rearm-1") {
        RequestCompletion::Rejected { error } => {
            assert_eq!(error.code.as_str(), "incident_outcome_unknown");
        }
        other => panic!("{other:?}"),
    }
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
}

#[test]
fn an_acknowledgment_with_no_agent_is_read_at_the_next_start() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    bench.seed_authority();
    let mut driver = bench.start();
    let record = open_memory_incident(&bench, &mut driver);
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
    let operation_id = record_unknown_operation(&bench, "operation_unknown");
    change_controller_record(&bench, |state| {
        let incident = state.memory_incident.as_mut().unwrap();
        incident.unknown_outcome = true;
        incident.unknown_effects.add(Some(&operation_id));
    });
    // A client is the transient coordinator: it records the
    // acknowledgment, and no controller runs.
    {
        use crate::journal::{CoordinatorLock, CoordinatorRole};
        let lock =
            CoordinatorLock::try_acquire(&journal_path(&bench.state), CoordinatorRole::Client)
                .unwrap();
        let mut journal = bench.journal();
        let epoch = svalnir_core::id::ExecutorEpochId::new("epoch_client").unwrap();
        journal
            .begin_coordination(&lock, &epoch, wall(bench.clock.now()))
            .unwrap();
        journal
            .acknowledge_unknown_outcome(
                &operation_id,
                &svalnir_core::action::Principal {
                    uid: user(),
                    session: None,
                    role: svalnir_core::action::ClientRole::Cli,
                    client_name: None,
                },
                wall(bench.clock.now()),
                &epoch,
            )
            .unwrap();
    }
    // The start reads the acknowledgment into the controller record.
    let mut driver = bench.start();
    let incident = driver.controller_state().memory_incident.clone().unwrap();
    assert!(!incident.unknown_outcome);
    assert!(
        !bench
            .controller_record()
            .memory_incident
            .unwrap()
            .unknown_outcome
    );
    bench
        .journal()
        .enqueue_request(&rearm_request(
            "request-rearm-1",
            &record.incident_id,
            Generation::new(1),
            bench.clock.now(),
        ))
        .unwrap();
    critical_tick(&bench, &mut driver);
    assert!(matches!(
        completion(&bench, "request-rearm-1"),
        RequestCompletion::Rearmed { .. }
    ));
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
}
