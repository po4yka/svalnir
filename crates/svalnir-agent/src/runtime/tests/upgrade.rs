//! The upgrade step of `docs/ARCHITECTURE.md` section 14 (VAL-16): the
//! agent stops, its binaries are replaced, and a new agent starts on the
//! same state directory. The test simulates the replacement with a clean
//! stop of the driver and a new driver of a new executor lifetime on the
//! same journal.

use std::path::PathBuf;
use std::sync::atomic::Ordering;

use svalnir_core::action::{Journal as _, OperationState, Plan};
use svalnir_core::grant::AuthorityState;
use svalnir_core::id::OperationId;

use super::{
    Bench, ShutdownReport, TestClock, TestIdle, apply_request, trash_plan_of, validated_registry,
};
use crate::controller::tests::support::paused;
use crate::coordinator::code::LEASE_UNAVAILABLE;
use crate::journal::{OperationJournal, RequestCompletion, RequestStatus};

fn completion(
    journal: &OperationJournal,
    request: &svalnir_core::id::RequestId,
) -> RequestCompletion {
    match journal.request_status(request).unwrap() {
        Some(RequestStatus::Completed { completion }) => completion,
        other => panic!("the request is not complete: {other:?}"),
    }
}

#[test]
fn a_paused_agent_keeps_the_pause_the_pending_plan_and_the_leases_across_a_replacement() {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    let active: AuthorityState = bench.seed_authority();
    let first: PathBuf = bench.file("first-file");
    let second: PathBuf = bench.file("second-file");
    let mut driver = bench.start();
    driver.tick(None);

    // A manual Trash plan whose step has an unknown outcome: the backend
    // moves the entry and gives no result.
    bench.trash_unknown.store(true, Ordering::SeqCst);
    let unknown_plan: Plan = trash_plan_of(&bench, "plan-unknown", &["first-file"]);
    let mut client: OperationJournal = bench.journal();
    client.record_plan(&unknown_plan).unwrap();
    let request = apply_request(&unknown_plan, "request-unknown", bench.clock.now());
    client.enqueue_request(&request).unwrap();
    for _ in 0..3 {
        driver.tick(None);
    }
    let operation_id: OperationId = match completion(&client, &request.request_id) {
        RequestCompletion::Operation { operation_id } => operation_id,
        other => panic!("{other:?}"),
    };
    let before = client.operation(&operation_id).unwrap().unwrap();
    assert_eq!(before.state(), &OperationState::UnknownOutcome);
    // A different object is at the name of the entry.
    assert_eq!(std::fs::read(&first).unwrap(), b"another object");
    bench.trash_unknown.store(false, Ordering::SeqCst);

    // The user pauses the automation, and a second plan waits in the
    // journal with no request.
    bench.write_authority(&paused(&active, bench.clock.now()));
    driver.tick(None);
    assert!(driver.controller_status().unwrap().paused);
    let pending: Plan = trash_plan_of(&bench, "plan-pending", &["second-file"]);
    client.record_plan(&pending).unwrap();

    // The agent stops for the replacement of the binaries, as `agent
    // uninstall` stops it, and the new agent starts on the same state.
    // The stop is not clean: an `UnknownOutcome` operation is not settled
    // until an acknowledgment, and it keeps its leases.
    let report: ShutdownReport = driver.shutdown(&mut TestIdle(bench.clock.clone()));
    assert!(!report.clean);
    let mut driver = bench.start();
    driver.tick(None);
    driver.tick(None);

    // The pause stays.
    assert!(driver.controller_status().unwrap().paused);
    // The operation keeps its result, and the plan stays in the journal.
    let after = client.operation(&operation_id).unwrap().unwrap();
    assert_eq!(after.state(), &OperationState::UnknownOutcome);
    assert_eq!(after, before);
    assert_eq!(
        client.plan(&pending.plan_id).unwrap(),
        Some(pending.clone())
    );
    assert!(second.exists());

    // The `UnknownOutcome` operation keeps its leases: an apply of the
    // pending plan on the same cleanup root is refused, and moves nothing.
    let request = apply_request(&pending, "request-pending", bench.clock.now());
    client.enqueue_request(&request).unwrap();
    for _ in 0..3 {
        driver.tick(None);
    }
    match completion(&client, &request.request_id) {
        RequestCompletion::Rejected { error } => {
            assert_eq!(error.code.as_str(), LEASE_UNAVAILABLE);
        }
        other => panic!("{other:?}"),
    }
    assert!(second.exists());
    let _report: ShutdownReport = driver.shutdown(&mut TestIdle(bench.clock.clone()));
}
