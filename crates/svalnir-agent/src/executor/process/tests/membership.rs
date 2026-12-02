//! The membership check immediately before each call, with a synthetic
//! host (`docs/INTERFACES.md` section 4, owner decisions of 2026-12-02).
//! No test in this file has a live process.

use svalnir_core::action::{
    DispatchState, ErrorFamily, Escalation, NativeResult, RequestEnvelope, TargetEffect,
    TargetResult,
};
use svalnir_core::policy::ProtectionFact;

use super::super::{
    ApplicationRequest, GenerationState, ProcessSignal, StepInput, StepReport, StepRun, code,
};
use super::fake::{
    BUNDLE, Host, NativeCall, application, force, graceful, helper, job, member, receipt,
};
use crate::platform::process::QueryFailure;

fn begin(host: &Host, envelope: &RequestEnvelope) -> StepRun {
    let receipt = receipt();
    host.executor()
        .begin(StepInput {
            envelope,
            receipt: &receipt,
            protection: ProtectionFact::NotProtected,
            graceful: None,
            stop: None,
        })
        .unwrap()
}

fn finished(run: StepRun) -> StepReport {
    match run {
        StepRun::Finished(report) => report,
        StepRun::Observing(_) => panic!("a call left a member to observe"),
    }
}

fn assert_skipped(result: &TargetResult, code: &str, family: &ErrorFamily) {
    assert_eq!(result.effect, TargetEffect::Skipped);
    assert_eq!(result.dispatch, DispatchState::NotSubmitted);
    assert_eq!(result.evidence.native, NativeResult::NotCalled);
    let failure = result.failure.as_ref().unwrap();
    assert_eq!(failure.code.as_str(), code);
    assert_eq!(&failure.family, family);
}

fn application_call(request: ApplicationRequest) -> NativeCall {
    NativeCall::Application(
        100,
        request,
        BUNDLE.to_owned(),
        b"/Applications/Example.app/Contents/MacOS/Example100".to_vec(),
    )
}

#[test]
fn a_job_member_that_left_its_job_after_the_plan_gets_no_signal() {
    // A different job, and no job.
    for current in [Some("com.example.other".to_owned()), None] {
        for envelope in [
            graceful(Escalation::None, vec![member(100, 10, job())]),
            force(Escalation::ImmediateForce, vec![member(100, 10, job())]),
        ] {
            let host: Host = Host::new().with_process(100, 10);
            host.change(|world| {
                world.jobs.insert(100, current.clone());
            });
            let report = finished(begin(&host, &envelope));
            assert_skipped(
                &report.members[0].result,
                code::MEMBERSHIP_CHANGED,
                &ErrorFamily::Eligibility,
            );
            // The identity check after the membership check found the
            // planned generation running.
            assert_eq!(report.members[0].state, Some(GenerationState::Running));
            assert_eq!(host.calls(), Vec::new());
            assert_eq!(report.submitted_at, None);
        }
    }
}

#[test]
fn a_job_member_whose_membership_cannot_be_read_gets_no_signal() {
    for failure in [QueryFailure::Unsupported, QueryFailure::Failed(5)] {
        let host: Host = Host::new().with_process(100, 10);
        host.change(|world| {
            world.job_failures.insert(100, failure);
        });
        let report = finished(begin(
            &host,
            &graceful(Escalation::None, vec![member(100, 10, job())]),
        ));
        assert_skipped(
            &report.members[0].result,
            code::MEMBERSHIP_UNKNOWN,
            &ErrorFamily::Evidence,
        );
        assert_eq!(host.calls(), Vec::new());
    }
}

#[test]
fn only_the_member_that_left_gets_no_signal() {
    let host: Host = Host::new()
        .with_process(100, 10)
        .with_process(101, 10)
        .with_process(102, 10);
    host.change(|world| {
        world.jobs.insert(101, None);
        world.exits_on_call.insert(100);
        world.exits_on_call.insert(102);
    });
    let members = vec![
        member(100, 10, job()),
        member(101, 10, job()),
        member(102, 10, job()),
    ];
    let run = begin(&host, &graceful(Escalation::None, members));
    let term = ProcessSignal::Graceful(super::super::GracefulSignal::Terminate);
    assert_eq!(
        host.calls(),
        vec![NativeCall::Signal(100, term), NativeCall::Signal(102, term)]
    );
    let StepRun::Observing(observation) = run else {
        panic!("the calls left members to observe");
    };
    let report = finished(observation.poll(&host.executor(), None).unwrap());
    assert_eq!(report.members[0].result.effect, TargetEffect::ExitVerified);
    assert_skipped(
        &report.members[1].result,
        code::MEMBERSHIP_CHANGED,
        &ErrorFamily::Eligibility,
    );
    assert_eq!(report.members[2].result.effect, TargetEffect::ExitVerified);
}

#[test]
fn a_replaced_generation_is_reported_as_replaced_before_a_changed_membership() {
    // The PID has a new generation in no job: the identity check gives the
    // reason, as for a member with no membership check.
    let host: Host = Host::new().with_process(100, 20);
    host.change(|world| {
        world.jobs.insert(100, None);
    });
    let report = finished(begin(
        &host,
        &force(Escalation::ImmediateForce, vec![member(100, 10, job())]),
    ));
    assert_skipped(
        &report.members[0].result,
        code::PROCESS_REPLACED,
        &ErrorFamily::Evidence,
    );
    assert_eq!(report.members[0].state, Some(GenerationState::Replaced));
    assert_eq!(host.calls(), Vec::new());
}

#[test]
fn a_member_that_exited_after_the_plan_is_already_exited() {
    let host: Host = Host::new();
    let report = finished(begin(
        &host,
        &force(Escalation::ImmediateForce, vec![member(100, 10, job())]),
    ));
    assert_eq!(report.members[0].result.effect, TargetEffect::AlreadyExited);
    assert_eq!(host.calls(), Vec::new());
}

#[test]
fn a_helper_with_a_different_responsible_process_gets_no_force_signal() {
    let host: Host = Host::new()
        .with_process(100, 10)
        .with_process(101, 10)
        .with_process(102, 10);
    host.change(|world| {
        world.exits_on_call.insert(100);
        world.exits_on_call.insert(101);
        // Helper 101 has the application process as its responsible
        // process. The process 102 has a different one: it is not a
        // helper of the instance now.
        world.responsible.insert(101, 100);
        world.responsible.insert(102, 7);
    });
    let members = vec![
        member(100, 10, application()),
        member(101, 10, helper()),
        member(102, 10, helper()),
    ];
    let run = begin(&host, &force(Escalation::ImmediateForce, members));
    assert_eq!(
        host.calls(),
        vec![
            application_call(ApplicationRequest::ForceTerminate),
            NativeCall::Signal(101, ProcessSignal::Kill),
        ]
    );
    let StepRun::Observing(observation) = run else {
        panic!("the calls left members to observe");
    };
    let report = finished(observation.poll(&host.executor(), None).unwrap());
    assert_eq!(report.members[1].result.effect, TargetEffect::ExitVerified);
    assert_skipped(
        &report.members[2].result,
        code::MEMBERSHIP_CHANGED,
        &ErrorFamily::Eligibility,
    );
}

#[test]
fn a_helper_whose_application_exited_keeps_its_membership() {
    // The application process exited before the force step. The helper
    // keeps the responsible process that it started with.
    let host: Host = Host::new().with_process(101, 10);
    host.change(|world| {
        world.exits_on_call.insert(101);
        world.responsible.insert(101, 100);
    });
    let members = vec![member(100, 10, application()), member(101, 10, helper())];
    let run = begin(&host, &force(Escalation::ImmediateForce, members));
    assert_eq!(
        host.calls(),
        vec![NativeCall::Signal(101, ProcessSignal::Kill)]
    );
    let StepRun::Observing(observation) = run else {
        panic!("the call left the helper to observe");
    };
    let report = finished(observation.poll(&host.executor(), None).unwrap());
    assert_eq!(report.members[0].result.effect, TargetEffect::AlreadyExited);
    assert_eq!(report.members[1].result.effect, TargetEffect::ExitVerified);
}

#[test]
fn a_helper_with_no_registered_process_in_the_binding_gets_no_signal() {
    let host: Host = Host::new().with_process(101, 10);
    host.change(|world| {
        world.responsible.insert(101, 100);
    });
    let report = finished(begin(
        &host,
        &force(Escalation::ImmediateForce, vec![member(101, 10, helper())]),
    ));
    assert_skipped(
        &report.members[0].result,
        code::MEMBERSHIP_UNKNOWN,
        &ErrorFamily::Evidence,
    );
    assert_eq!(host.calls(), Vec::new());
}
