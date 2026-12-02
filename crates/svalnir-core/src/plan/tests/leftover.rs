//! Tests of the builder of a manual stop of the leftovers of closed
//! coding-agent sessions, and of the limit of the rule "System executable".

use super::{Fixture, SECOND, USER, path};
use crate::action::{ActionClass, PlanError, TargetBinding, TriggerClass};
use crate::id::{BootId, ProcessGenerationId, StepId, TargetId};
use crate::plan::{
    LeftoverStopRequest, LeftoverTarget, MAX_LEFTOVER_TARGETS, OmissionReason, PlanBuildError,
    PlanOutcome, StopLimits, StopStepIds, StopStrategy, build_leftover_stop_plan,
};
use crate::policy::{
    ControlPlaneProcess, HardProtectionEntry, HardProtectionExplanation, LeftoverLimit,
    ProtectionContext, ProtectionFact, explain_process_target_protection, hard_protection,
    process_target_protection,
};
use crate::process::{
    ExecutableIdentity, Pid, ProcessAssociation, ProcessIdentity, ProcessStartTime,
};
use crate::quantity::Nanoseconds;
use crate::session::{SessionAttribution, SessionFacts, SessionMarkers};

const CONTROL_PLANE: [ControlPlaneProcess; 1] = [ControlPlaneProcess {
    pid: match Pid::new(900) {
        Ok(pid) => pid,
        Err(_) => panic!("900 is a process ID"),
    },
    start_time: ProcessStartTime::new(1),
}];

const PROTECTION: ProtectionContext<'static> = ProtectionContext {
    principal: USER,
    control_plane: Some(&CONTROL_PLANE),
};

/// A process of the user with no application or job evidence.
fn process(generation: &str, pid: i32, executable: &str) -> ProcessIdentity {
    ProcessIdentity {
        generation_id: ProcessGenerationId::new(generation).unwrap(),
        pid: Pid::new(pid).unwrap(),
        start_time: ProcessStartTime::new(1_794_830_400_000_000),
        uid: USER,
        boot_id: BootId::new("boot_1").unwrap(),
        executable: Some(ExecutableIdentity {
            path: path(executable),
            file: None,
            code_signature: None,
        }),
        association: ProcessAssociation::Unattributed,
    }
}

fn leftover_facts() -> SessionFacts {
    SessionFacts {
        markers: SessionMarkers::from_names(["GEMINI_CLI"]),
        attribution: SessionAttribution::Detached,
        leftover: true,
    }
}

fn limits() -> StopLimits {
    StopLimits {
        execution_deadline: Nanoseconds::new(120 * SECOND),
        verification_window: Nanoseconds::new(5 * SECOND),
        max_grace: Nanoseconds::new(30 * SECOND),
        max_verification_window: Nanoseconds::new(10 * SECOND),
        max_execution_deadline: Nanoseconds::new(120 * SECOND),
    }
}

fn target(index: usize, process: &ProcessIdentity) -> LeftoverTarget<'_> {
    LeftoverTarget {
        target_id: TargetId::new(format!("target_{index}")).unwrap(),
        process,
        facts: leftover_facts(),
        steps: StopStepIds {
            graceful: StepId::new(format!("graceful_{index}")).unwrap(),
            force: StepId::new(format!("force_{index}")).unwrap(),
        },
    }
}

fn build(
    fixture: &Fixture,
    targets: Vec<LeftoverTarget<'_>>,
    strategy: StopStrategy,
) -> PlanOutcome {
    build_leftover_stop_plan(
        &fixture.context(),
        &LeftoverStopRequest {
            targets,
            protection: &PROTECTION,
            strategy,
            limits: limits(),
        },
    )
    .unwrap()
}

#[test]
fn one_plan_has_a_process_target_for_each_leftover_with_its_facts() {
    let fixture: Fixture = Fixture::new();
    let first = process(
        "gen_server",
        4_300,
        "/Users/u/project/node_modules/.bin/server",
    );
    let second = process("gen_watch", 4_301, "/opt/homebrew/bin/watcher");
    let outcome: PlanOutcome = build(
        &fixture,
        vec![target(0, &first), target(1, &second)],
        StopStrategy::ForceAfterGrace {
            grace: Nanoseconds::new(10 * SECOND),
        },
    );
    let plan = outcome.plan.as_ref().unwrap();
    assert_eq!(plan.targets.len(), 2);
    for (bound, expected) in plan.targets.iter().zip([&first, &second]) {
        let TargetBinding::Process(binding) = &bound.binding else {
            panic!("a leftover is a target of one process");
        };
        assert_eq!(&binding.process, expected);
        assert_eq!(binding.session, Some(leftover_facts()));
    }
    let classes: Vec<(&str, &ActionClass)> = plan
        .steps
        .iter()
        .map(|step| (step.step_id.as_str(), &step.action_class))
        .collect();
    assert_eq!(
        classes,
        vec![
            ("graceful_0", &ActionClass::RequestApplicationExit),
            ("force_0", &ActionClass::ForceApplicationExit),
            ("graceful_1", &ActionClass::RequestApplicationExit),
            ("force_1", &ActionClass::ForceApplicationExit),
        ]
    );
    assert_eq!(plan.trigger.class, TriggerClass::Manual);
    assert_eq!(outcome.preview.targets.len(), 2);
    assert_eq!(outcome.preview.omitted.len(), 0);
}

#[test]
fn a_leftover_that_runs_a_system_executable_is_not_protected_in_a_manual_plan() {
    let fixture: Fixture = Fixture::new();
    let script = process("gen_python", 4_310, "/usr/bin/python3");
    let outcome: PlanOutcome = build(&fixture, vec![target(0, &script)], StopStrategy::Graceful);
    assert!(outcome.plan.is_some(), "{:?}", outcome.preview.omitted);
    // With no limit, the rule "System executable" protects it.
    assert_eq!(
        hard_protection(std::slice::from_ref(&script), &PROTECTION),
        ProtectionFact::Protected
    );
}

#[test]
fn an_automatic_plan_never_gets_the_limit() {
    let facts: SessionFacts = leftover_facts();
    for trigger in [
        TriggerClass::GlobalCriticalMemory,
        TriggerClass::ApplicationBudget,
        TriggerClass::DiskPressure,
    ] {
        assert_eq!(LeftoverLimit::for_target(&trigger, Some(&facts)), None);
    }
    assert!(LeftoverLimit::for_target(&TriggerClass::Manual, Some(&facts)).is_some());
    let script = process("gen_python", 4_310, "/usr/bin/python3");
    let automatic: Option<LeftoverLimit> =
        LeftoverLimit::for_target(&TriggerClass::GlobalCriticalMemory, Some(&facts));
    assert_eq!(
        process_target_protection(&script, &PROTECTION, automatic),
        ProtectionFact::Protected
    );
    // A process target with session facts in an automatic plan is refused
    // by the check of the plan, as each process target is.
    let mut binding = crate::action::ProcessBinding {
        process: script,
        session: Some(facts),
    };
    assert_eq!(
        binding.hard_protection(&PROTECTION, &TriggerClass::GlobalCriticalMemory),
        ProtectionFact::Protected
    );
    assert_eq!(
        binding.hard_protection(&PROTECTION, &TriggerClass::Manual),
        ProtectionFact::NotProtected
    );
    binding.session = None;
    assert_eq!(
        binding.hard_protection(&PROTECTION, &TriggerClass::Manual),
        ProtectionFact::Protected
    );
}

#[test]
fn facts_that_are_not_those_of_a_leftover_give_no_limit() {
    let script = process("gen_python", 4_310, "/usr/bin/python3");
    for facts in [
        SessionFacts {
            leftover: false,
            ..leftover_facts()
        },
        SessionFacts {
            attribution: SessionAttribution::Unknown,
            ..leftover_facts()
        },
        SessionFacts {
            markers: SessionMarkers::default(),
            ..leftover_facts()
        },
    ] {
        let limit = LeftoverLimit::for_target(&TriggerClass::Manual, Some(&facts));
        assert_eq!(limit, None);
        assert_eq!(
            process_target_protection(&script, &PROTECTION, limit),
            ProtectionFact::Protected
        );
    }
}

#[test]
fn each_other_rule_of_the_catalog_still_protects_a_leftover() {
    let limit = LeftoverLimit::for_target(&TriggerClass::Manual, Some(&leftover_facts()));
    let entry = |process: &ProcessIdentity| match explain_process_target_protection(
        process,
        &PROTECTION,
        limit,
    ) {
        HardProtectionExplanation::Protected { entry, .. } => Some(entry),
        HardProtectionExplanation::NotProtected | HardProtectionExplanation::Unknown { .. } => None,
    };
    // A Svalnir executable below a system directory.
    let control = process("gen_svalnir", 4_320, "/usr/libexec/svalnir-agent");
    assert_eq!(
        entry(&control),
        Some(HardProtectionEntry::ControlPlaneExecutable)
    );
    // The control plane, root, another user, and `launchd`.
    let plane = process("gen_plane", 900, "/usr/bin/python3");
    let mut plane = plane;
    plane.start_time = ProcessStartTime::new(1);
    assert_eq!(
        entry(&plane),
        Some(HardProtectionEntry::ControlPlaneProcess)
    );
    let mut other = process("gen_other", 4_321, "/usr/bin/python3");
    other.uid = crate::process::Uid::new(502);
    assert_eq!(entry(&other), Some(HardProtectionEntry::DifferentOwner));
    let mut launchd = process("gen_launchd", 1, "/sbin/launchd");
    launchd.pid = Pid::new(1).unwrap();
    assert_eq!(entry(&launchd), Some(HardProtectionEntry::Launchd));
    // A bundle identifier of the login session.
    let mut finder = process("gen_finder", 4_322, "/usr/bin/python3");
    finder.association = ProcessAssociation::Application {
        instance_id: crate::id::ApplicationInstanceId::new("app_finder").unwrap(),
        bundle_identifier: "com.apple.finder".to_owned(),
        attribution: crate::process::AttributionMethod::LaunchServices,
    };
    assert_eq!(
        entry(&finder),
        Some(HardProtectionEntry::SessionApplication)
    );
    // With no known control plane the fact is not known.
    let unknown = ProtectionContext {
        principal: USER,
        control_plane: None,
    };
    let script = process("gen_python", 4_310, "/usr/bin/python3");
    assert_eq!(
        process_target_protection(&script, &unknown, limit),
        ProtectionFact::Unknown
    );
}

#[test]
fn a_protected_leftover_is_left_out_with_its_reason_and_the_others_stay() {
    let fixture: Fixture = Fixture::new();
    let server = process("gen_server", 4_300, "/Users/u/project/server");
    let tool = process("gen_tool", 4_330, "/Users/u/bin/svalnir");
    let mut member = process("gen_member", 4_331, "/Users/u/bin/helper");
    member.association = ProcessAssociation::Application {
        instance_id: crate::id::ApplicationInstanceId::new("app_x").unwrap(),
        bundle_identifier: "com.example.x".to_owned(),
        attribution: crate::process::AttributionMethod::LaunchServices,
    };
    let outcome: PlanOutcome = build(
        &fixture,
        vec![target(0, &server), target(1, &tool), target(2, &member)],
        StopStrategy::Graceful,
    );
    let plan = outcome.plan.as_ref().unwrap();
    assert_eq!(plan.targets.len(), 1);
    assert_eq!(plan.targets[0].target_id.as_str(), "target_0");
    let omitted: Vec<(&str, &[OmissionReason])> = outcome
        .preview
        .omitted
        .iter()
        .map(|omission| (omission.target_id.as_str(), omission.reasons.as_slice()))
        .collect();
    assert_eq!(
        omitted,
        vec![
            ("target_1", [OmissionReason::HardProtected].as_slice()),
            (
                "target_2",
                [OmissionReason::MembershipNotVerified].as_slice()
            ),
        ]
    );
    // With each leftover protected, there is no plan.
    let none: PlanOutcome = build(&fixture, vec![target(1, &tool)], StopStrategy::Graceful);
    assert!(none.plan.is_none());
    assert_eq!(none.preview.omitted.len(), 1);
}

#[test]
fn the_builder_refuses_facts_that_are_not_a_leftover_and_too_many_targets() {
    let fixture: Fixture = Fixture::new();
    let server = process("gen_server", 4_300, "/Users/u/project/server");
    let mut attached = target(0, &server);
    attached.facts.attribution = SessionAttribution::Attached;
    let refused = build_leftover_stop_plan(
        &fixture.context(),
        &LeftoverStopRequest {
            targets: vec![attached],
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: limits(),
        },
    );
    assert_eq!(
        refused.unwrap_err(),
        PlanBuildError::Plan(PlanError::Binding)
    );
    let processes: Vec<ProcessIdentity> = (0..=MAX_LEFTOVER_TARGETS)
        .map(|index| {
            process(
                &format!("gen_{index}"),
                5_000 + i32::try_from(index).unwrap(),
                "/Users/u/project/server",
            )
        })
        .collect();
    let many = build_leftover_stop_plan(
        &fixture.context(),
        &LeftoverStopRequest {
            targets: processes
                .iter()
                .enumerate()
                .map(|(index, process)| target(index, process))
                .collect(),
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: limits(),
        },
    );
    assert!(matches!(
        many,
        Err(PlanBuildError::TooManyEntries { count, .. }) if count == MAX_LEFTOVER_TARGETS + 1
    ));
    let duplicate = build_leftover_stop_plan(
        &fixture.context(),
        &LeftoverStopRequest {
            targets: vec![target(0, &server), target(0, &server)],
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: limits(),
        },
    );
    assert_eq!(duplicate.unwrap_err(), PlanBuildError::DuplicateIdentity);
}

#[test]
fn the_check_of_a_plan_refuses_sealed_facts_that_are_not_a_leftover() {
    let fixture: Fixture = Fixture::new();
    let server = process("gen_server", 4_300, "/Users/u/project/server");
    let outcome: PlanOutcome = build(&fixture, vec![target(0, &server)], StopStrategy::Graceful);
    let plan = outcome.plan.unwrap();
    let mut content: crate::action::PlanContent = (*plan).clone();
    let TargetBinding::Process(binding) = &mut content.targets[0].binding else {
        panic!("a process target");
    };
    binding.session = Some(SessionFacts {
        leftover: false,
        ..leftover_facts()
    });
    assert_eq!(
        crate::action::Plan::seal(content).unwrap_err(),
        PlanError::Binding
    );
}

#[test]
fn a_deadline_that_does_not_end_before_the_plan_expires_is_refused() {
    let fixture: Fixture = Fixture::new();
    let server = process("gen_server", 4_300, "/Users/u/project/server");
    let mut long: StopLimits = limits();
    // The lifetime of the fixture is 600 s.
    long.execution_deadline = Nanoseconds::new(600 * SECOND);
    long.max_execution_deadline = long.execution_deadline;
    let refused = build_leftover_stop_plan(
        &fixture.context(),
        &LeftoverStopRequest {
            targets: vec![target(0, &server)],
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: long,
        },
    );
    assert_eq!(refused.unwrap_err(), PlanBuildError::Limits);
}

#[test]
fn the_check_of_a_plan_bounds_the_targets_with_session_facts() {
    let fixture: Fixture = Fixture::new();
    let server = process("gen_server", 4_300, "/Users/u/project/server");
    let outcome: PlanOutcome = build(&fixture, vec![target(0, &server)], StopStrategy::Graceful);
    let plan = outcome.plan.unwrap();
    let mut content: crate::action::PlanContent = (*plan).clone();
    let first_target = content.targets[0].clone();
    let first_step = content.steps[0].clone();
    for index in 1..=MAX_LEFTOVER_TARGETS {
        let mut added = first_target.clone();
        added.target_id = TargetId::new(format!("target_{index}")).unwrap();
        if let TargetBinding::Process(binding) = &mut added.binding {
            binding.process.generation_id =
                ProcessGenerationId::new(format!("gen_{index}")).unwrap();
        }
        let mut step = first_step.clone();
        step.step_id = StepId::new(format!("graceful_{index}")).unwrap();
        step.target_id = added.target_id.clone();
        content.targets.push(added);
        content.steps.push(step);
    }
    assert_eq!(content.targets.len(), MAX_LEFTOVER_TARGETS + 1);
    assert_eq!(
        crate::action::Plan::seal(content.clone()).unwrap_err(),
        PlanError::Count
    );
    content.targets.pop();
    content.steps.pop();
    assert!(crate::action::Plan::seal(content).is_ok());
}

fn end_target(index: usize, process: &ProcessIdentity) -> crate::plan::SessionEndTarget<'_> {
    crate::plan::SessionEndTarget {
        target_id: TargetId::new(format!("target_{index}")).unwrap(),
        process,
        steps: StopStepIds {
            graceful: StepId::new(format!("graceful_{index}")).unwrap(),
            force: StepId::new(format!("force_{index}")).unwrap(),
        },
    }
}

fn build_end(fixture: &Fixture, targets: Vec<crate::plan::SessionEndTarget<'_>>) -> PlanOutcome {
    crate::plan::build_session_end_plan(
        &fixture.context(),
        &crate::plan::SessionEndRequest {
            targets,
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: limits(),
        },
    )
    .unwrap()
}

#[test]
fn the_end_of_an_open_session_binds_each_process_with_no_session_facts() {
    let fixture: Fixture = Fixture::new();
    let agent = process("gen_agent", 4_400, "/Users/u/.local/bin/claude");
    let server = process(
        "gen_server",
        4_401,
        "/Users/u/project/node_modules/.bin/vite",
    );
    let outcome: PlanOutcome = build_end(
        &fixture,
        vec![end_target(0, &agent), end_target(1, &server)],
    );
    let plan = outcome.plan.as_ref().unwrap();
    let bound: Vec<&ProcessIdentity> = plan
        .targets
        .iter()
        .map(|target| match &target.binding {
            TargetBinding::Process(binding) => {
                // No sealed facts: the limit of the rule "System
                // executable" never applies to the end of a session.
                assert_eq!(binding.session, None);
                &binding.process
            }
            _ => panic!("a process of a session is a target of one process"),
        })
        .collect();
    assert_eq!(bound, vec![&agent, &server]);
    assert_eq!(plan.trigger.class, TriggerClass::Manual);
}

#[test]
fn the_end_of_an_open_session_keeps_each_hard_protection() {
    let fixture: Fixture = Fixture::new();
    let agent = process("gen_agent", 4_400, "/Users/u/.local/bin/claude");
    let system = process("gen_python", 4_410, "/usr/bin/python3");
    let outcome: PlanOutcome = build_end(
        &fixture,
        vec![end_target(0, &agent), end_target(1, &system)],
    );
    assert_eq!(outcome.plan.as_ref().unwrap().targets.len(), 1);
    assert_eq!(outcome.preview.omitted.len(), 1);
    assert_eq!(
        outcome.preview.omitted[0].reasons,
        vec![OmissionReason::HardProtected]
    );
}

#[test]
fn the_end_of_an_open_session_has_at_most_64_targets() {
    let fixture: Fixture = Fixture::new();
    let processes: Vec<ProcessIdentity> = (0..=MAX_LEFTOVER_TARGETS)
        .map(|index| {
            process(
                &format!("gen_{index}"),
                5_000 + i32::try_from(index).unwrap(),
                "/Users/u/project/bin/tool",
            )
        })
        .collect();
    let targets = processes
        .iter()
        .enumerate()
        .map(|(index, process)| end_target(index, process))
        .collect();
    let refused = crate::plan::build_session_end_plan(
        &fixture.context(),
        &crate::plan::SessionEndRequest {
            targets,
            protection: &PROTECTION,
            strategy: StopStrategy::Graceful,
            limits: limits(),
        },
    );
    assert!(matches!(
        refused,
        Err(PlanBuildError::TooManyEntries { .. })
    ));
}
