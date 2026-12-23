//! The request queue service: a client writes a request, the coordinator
//! executes it, and the client reads the result.

use std::fs;
use std::path::PathBuf;

use svalnir_core::action::{ActionClass, ErrorFamily, Journal as _, OperationState, StopFence};
use svalnir_core::id::{OperationId, RequestId};

use super::super::{Start, code};
use super::support::{
    Bench, Tree, admitted, approval, cleanup_plan, open_journal, queued, run, stored_request,
};
use crate::journal::{RequestBody, RequestCompletion, RequestStatus};
use crate::protection::ProtectedLocations;

fn completion(bench: &Bench, request: &str) -> RequestCompletion {
    let status = open_journal(&bench.tree.database)
        .request_status(&RequestId::new(request).unwrap())
        .unwrap();
    match status {
        Some(RequestStatus::Completed { completion }) => completion,
        other => panic!("the request {request} is not complete: {other:?}"),
    }
}

#[test]
fn a_transient_coordinator_serves_a_request_that_was_queued_before_its_start() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let body = RequestBody::Apply {
        approval: approval(&plan),
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_1", body, bench.clock.now()))
        .unwrap();
    let mut coordinator = bench.start();
    // One step claims the request, admits the plan, and completes the
    // request with the operation identity.
    coordinator.step();
    let RequestCompletion::Operation { operation_id } = completion(&bench, "request_1") else {
        panic!("the request has no operation");
    };
    run(&mut coordinator, &bench.clock, &operation_id);
    assert!(!file.exists());
    assert!(coordinator.shutdown().is_ok());
    let stored = open_journal(&bench.tree.database)
        .operation(&operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.state(), &OperationState::Completed);
}

#[test]
fn a_queued_request_that_is_refused_has_its_rejection_and_no_operation() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    // The client did not store the plan.
    let mut client = open_journal(&bench.tree.database);
    let apply = RequestBody::Apply {
        approval: approval(&plan),
    };
    client
        .enqueue_request(&queued("request_1", apply, bench.clock.now()))
        .unwrap();
    let cancel = RequestBody::Cancel {
        operation_id: OperationId::new("operation_none").unwrap(),
    };
    client
        .enqueue_request(&queued("request_2", cancel, bench.clock.now()))
        .unwrap();
    let mut coordinator = bench.start();
    assert!(coordinator.serve_queue());
    assert!(coordinator.serve_queue());
    assert!(!coordinator.serve_queue());
    let RequestCompletion::Rejected { error } = completion(&bench, "request_1") else {
        panic!("the apply was not rejected");
    };
    assert_eq!(error.code.as_str(), code::PLAN_NOT_FOUND);
    let RequestCompletion::Rejected { error } = completion(&bench, "request_2") else {
        panic!("the cancel was not rejected");
    };
    assert_eq!(error.code.as_str(), code::OPERATION_NOT_FOUND);
    assert_eq!(error.family, ErrorFamily::Request);
    assert!(file.exists());
    assert_eq!(client.unsettled_operation_count().unwrap(), 0);
}

#[test]
fn a_queued_cancel_stops_the_operation_with_a_durable_fence() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    let second = bench.tree.file("b");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a", "b"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    coordinator.step();
    let cancel = RequestBody::Cancel {
        operation_id: operation_id.clone(),
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_1", cancel, bench.clock.now()))
        .unwrap();
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(
        completion(&bench, "request_1"),
        RequestCompletion::Stopped {
            fence: StopFence::Durable
        }
    );
    assert_eq!(view.operation.state(), &OperationState::Partial);
    assert!(second.exists());
}

#[test]
fn a_request_that_a_pending_reconciliation_stopped_is_held_and_executed_after_it() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut client = open_journal(&bench.tree.database);
    let apply = RequestBody::Apply {
        approval: approval(&plan),
    };
    client
        .enqueue_request(&queued("request_1", apply, bench.clock.now()))
        .unwrap();
    let cancel = RequestBody::Cancel {
        operation_id: OperationId::new("operation_none").unwrap(),
    };
    client
        .enqueue_request(&queued("request_2", cancel, bench.clock.now()))
        .unwrap();
    let database = bench.tree.database.clone();
    let status = |request: &str| {
        open_journal(&database)
            .request_status(&RequestId::new(request).unwrap())
            .unwrap()
    };
    let mut coordinator = bench.start();
    // The journal reports a pending reconciliation at the admission. The
    // request is not rejected: it stays claimed with no completion.
    bench.fail(super::support::FailPoint::AdmitSequence);
    assert!(coordinator.serve_queue());
    assert!(coordinator.reconciliation_pending());
    assert!(!matches!(
        status("request_1"),
        Some(RequestStatus::Completed { .. })
    ));
    // The held request is first: no later request is claimed before it.
    assert!(!coordinator.serve_queue());
    assert_eq!(status("request_2"), Some(RequestStatus::Queued));
    assert!(file.exists());

    bench.heal();
    // The reconciliation completes, and then this lifetime executes the
    // held request.
    for _ in 0..4 {
        coordinator.step();
    }
    let RequestCompletion::Operation { operation_id } = completion(&bench, "request_1") else {
        panic!("the held request has no operation");
    };
    run(&mut coordinator, &bench.clock, &operation_id);
    assert!(!file.exists());
    assert!(matches!(
        status("request_2"),
        Some(RequestStatus::Completed { .. })
    ));
}

#[test]
fn a_request_delivered_again_after_a_restart_answers_with_the_earlier_operation() {
    for agent_only in [false, true] {
        check_redelivery(agent_only);
    }
}

fn check_redelivery(agent_only: bool) {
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
    let mut first = bench.start();
    let operation_id: OperationId = admitted(&mut first, stored_request(&plan));
    // The lifetime ends before it completes the request.
    drop(first);
    let approval = approval(&plan);
    let body = if agent_only {
        RequestBody::AgentApply { approval }
    } else {
        RequestBody::Apply { approval }
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_1", body, bench.clock.now()))
        .unwrap();
    // The plan is expired in the next lifetime.
    bench.clock.advance(365 * 24 * 3600 * 1_000_000_000);
    let mut second = bench.start();
    for _ in 0..20 {
        second.step();
        bench.clock.advance(1_000_000_000);
    }
    assert_eq!(
        completion(&bench, "request_1"),
        RequestCompletion::Operation { operation_id }
    );
    let operations = open_journal(&bench.tree.database)
        .recent_operations(10)
        .unwrap();
    assert_eq!(operations.len(), 1);
}

/// A manual plan of the file `Library/Mail/message` below the root of the
/// tree, with the root as the home directory of the coordinator: the
/// target is in a location that macOS guards.
fn guarded_mail_plan(bench: &Bench) -> (svalnir_core::action::Plan, PathBuf) {
    guarded_plan(bench, "Library/Mail")
}

/// A plan with the target `DIRECTORY/message` below the home directory of
/// the authority, which is the root of the tree.
fn guarded_plan(bench: &Bench, directory: &str) -> (svalnir_core::action::Plan, PathBuf) {
    let mail: PathBuf = bench.tree.root.join(directory);
    fs::create_dir_all(&mail).unwrap();
    let file: PathBuf = mail.join("message");
    fs::write(&file, b"mail").unwrap();
    bench.authority.records().locations = ProtectedLocations::from_resolved(
        Some(bench.tree.root.clone()),
        Some(PathBuf::from("/svalnir-test-no-state")),
    );
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &[format!("{directory}/message").as_str()],
        bench.clock.now(),
    );
    (plan, file)
}

#[test]
fn a_queued_plan_with_a_target_in_a_consent_folder_is_refused() {
    // Desktop, Documents, and Downloads need the consent of the user or
    // Full Disk Access, which the agent can have and the writer of the
    // request is not known to have (owner decision of 2026-12-04).
    for folder in ["Downloads", "Documents", "Desktop"] {
        let mut bench = Bench::new();
        let (plan, file) = guarded_plan(&bench, folder);
        bench.store(&plan);
        let body = RequestBody::Apply {
            approval: approval(&plan),
        };
        let mut client = open_journal(&bench.tree.database);
        client
            .enqueue_request(&queued("request_1", body, bench.clock.now()))
            .unwrap();
        let mut coordinator = bench.start();
        assert!(coordinator.serve_queue());
        let RequestCompletion::Rejected { error } = completion(&bench, "request_1") else {
            panic!("the apply of a target in {folder} was not rejected");
        };
        assert_eq!(error.code.as_str(), crate::rules::ACCESS_NOT_GRANTED);
        assert!(file.exists());
    }
}

#[test]
fn a_queued_plan_with_a_target_in_a_guarded_location_is_refused() {
    // A different process wrote the plan and the request. It is not known
    // to have Full Disk Access, so the coordinator does not open a guarded
    // location for it (`docs/THREAT_MODEL.md` section 1).
    let mut bench = Bench::new();
    let (plan, file) = guarded_mail_plan(&bench);
    bench.store(&plan);
    let body = RequestBody::Apply {
        approval: approval(&plan),
    };
    let mut client = open_journal(&bench.tree.database);
    client
        .enqueue_request(&queued("request_1", body, bench.clock.now()))
        .unwrap();
    let mut coordinator = bench.start();
    assert!(coordinator.serve_queue());
    let RequestCompletion::Rejected { error } = completion(&bench, "request_1") else {
        panic!("the apply was not rejected");
    };
    assert_eq!(error.code.as_str(), crate::rules::ACCESS_NOT_GRANTED);
    assert_eq!(error.family, ErrorFamily::Eligibility);
    assert!(file.exists());
    assert_eq!(client.unsettled_operation_count().unwrap(), 0);
}

#[test]
fn a_guarded_target_is_refused_for_the_queue_also_with_a_different_case_of_the_home_directory() {
    // The plan names the guarded location with a different case of the
    // home directory, so the text of the target does not have the home
    // directory as its prefix. The identity of the location still matches
    // on a volume that ignores case; on one that does not, the spelling
    // names a different directory and the test has nothing to show.
    let mut bench = Bench::new();
    let (_, file) = guarded_mail_plan(&bench);
    let upper: PathBuf = bench.tree.base().join("ROOT");
    if !upper.join("Library").join("Mail").exists() {
        return;
    }
    let mut tree = Tree::at(bench.tree.base());
    tree.root = upper;
    let plan = cleanup_plan(
        "plan_2",
        &tree,
        &ActionClass::DeleteSelectedFiles,
        &["Library/Mail/message"],
        bench.clock.now(),
    );
    bench.store(&plan);
    open_journal(&bench.tree.database)
        .enqueue_request(&queued(
            "request_1",
            RequestBody::Apply {
                approval: approval(&plan),
            },
            bench.clock.now(),
        ))
        .unwrap();
    let mut coordinator = bench.start();
    assert!(coordinator.serve_queue());
    let RequestCompletion::Rejected { error } = completion(&bench, "request_1") else {
        panic!("the apply was not rejected");
    };
    assert_eq!(error.code.as_str(), crate::rules::ACCESS_NOT_GRANTED);
    assert!(file.exists());
}

#[test]
fn a_plan_with_a_guarded_target_that_the_client_applies_in_its_own_process_is_admitted() {
    // A client that is the coordinator acts with the privacy limits of its
    // own process, so the check of the queue does not apply.
    let mut bench = Bench::new();
    let (plan, file) = guarded_mail_plan(&bench);
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    run(&mut coordinator, &bench.clock, &operation_id);
    assert!(!file.exists());
}

#[test]
fn only_the_agent_admits_an_agent_request() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    let body = RequestBody::AgentApply {
        approval: approval(&plan),
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_1", body, bench.clock.now()))
        .unwrap();
    let mut coordinator = bench.start();
    coordinator.step();
    let RequestCompletion::Rejected { error } = completion(&bench, "request_1") else {
        panic!("client admitted agent-only work")
    };
    assert_eq!(error.code.as_str(), code::AGENT_NOT_RUNNING);
    assert!(file.exists());
    assert_eq!(bench.intents(), 0);
    drop(coordinator);

    let body = RequestBody::AgentApply {
        approval: approval(&plan),
    };
    open_journal(&bench.tree.database)
        .enqueue_request(&queued("request_2", body, bench.clock.now()))
        .unwrap();
    let Start::Coordinating(mut agent) = bench.start_with(|_, config| {
        config.role = crate::journal::CoordinatorRole::Agent;
    }) else {
        panic!("a different coordinator holds the lock")
    };
    for _ in 0..4 {
        agent.step();
    }
    let RequestCompletion::Operation { operation_id } = completion(&bench, "request_2") else {
        panic!("the agent refused its request")
    };
    run(&mut agent, &bench.clock, &operation_id);
    assert!(!file.exists());
}
