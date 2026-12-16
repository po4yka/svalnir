use svalnir_core::action::{TargetBinding, TriggerClass};
use svalnir_core::id::ApplicationInstanceId;
use svalnir_core::id::{MembershipSnapshotId, ProcessGenerationId};
use svalnir_core::observation::{MetricKind, Scope, Unit, metric};
use svalnir_core::policy::ApplicationCandidate;
use svalnir_core::policy::{ForegroundStatus, ProtectionFact, SessionProcessCandidate};
use svalnir_core::process::{AttributionMethod, ProcessAssociation};
use svalnir_core::quantity::Bytes;
use svalnir_core::session::{
    AgentKind, SessionAttribution, SessionFacts, SessionMarkers, SessionState,
};
use svalnir_core::state::PressureState;

use super::support::{
    GIBIBYTE, application, job_member, memory, observation, observations, validated_registry,
};
use super::{Bench, applies};
use crate::controller::Observations;

const ELIGIBLE: &str = "eligible_groups = [\"background-user-applications\", \"managed-jobs\"]\n";
const WITH_IDLE: &str = "eligible_groups = [\"background-user-applications\", \"managed-jobs\"]\n\n[[memory_guard.idle_sessions]]\nagent = \"claude_code\"\nidle_period = \"30m\"\n";

fn idle_process(idle_minutes: u64, at: u64) -> SessionProcessCandidate {
    let mut process = job_member(5_001, "instance-session", "session");
    process.association = ProcessAssociation::Unattributed;
    let generation: ProcessGenerationId = process.generation_id.clone();
    SessionProcessCandidate {
        candidate_id: MembershipSnapshotId::new("ses-pg-5001").unwrap(),
        process,
        kind: AgentKind::ClaudeCode,
        facts: SessionFacts {
            idle: Some(svalnir_core::session::IdleSessionEvidence {
                agent: svalnir_core::session::ProcessKey {
                    pid: svalnir_core::process::Pid::new(9021).unwrap(),
                    start_time: svalnir_core::process::ProcessStartTime::new(1),
                },
                kind: AgentKind::ClaudeCode,
                session_digest: svalnir_core::digest::ContentDigest::of_bytes(b"session"),
                since: svalnir_core::time::WallTime::from_unix(10, 0).unwrap(),
                observed_at: svalnir_core::time::WallTime::from_unix(
                    10 + i64::try_from(idle_minutes * 60).unwrap(),
                    0,
                )
                .unwrap(),
            }),
            markers: SessionMarkers::from_names(["CLAUDE_CODE_CHILD_SESSION"]),
            attribution: SessionAttribution::Attached,
            leftover: false,
        },
        state: SessionState::Open,
        agent_process: false,
        foreground: ForegroundStatus::Background,
        footprint: observation(
            metric::PROCESS_FOOTPRINT_BYTES,
            Scope::process(generation),
            Some(Bytes::new(GIBIBYTE)),
            Unit::Byte,
            MetricKind::Gauge,
            at,
        ),
        hard_protection: ProtectionFact::NotProtected,
    }
}

fn editor(at: u64) -> ApplicationCandidate {
    let mut process = job_member(4_001, "instance-editor", "editor");
    process.association = ProcessAssociation::Application {
        instance_id: ApplicationInstanceId::new("instance-editor").unwrap(),
        bundle_identifier: "com.example.Editor".to_owned(),
        attribution: AttributionMethod::LaunchServices,
    };
    application("members-editor", vec![process], 8 * GIBIBYTE, at)
}

fn with_sessions(pressure: PressureState, idle_minutes: u64) -> impl Fn(u64) -> Observations {
    move |at| {
        let mut made: Observations = observations(Some(100 * GIBIBYTE), Some(pressure.clone()), at);
        made.memory = memory(Some(pressure.clone()), at, vec![editor(at)]);
        made.memory.session_processes = vec![idle_process(idle_minutes, at)];
        made
    }
}

fn first_plan(
    bench: &mut Bench,
    observe: impl Fn(u64) -> Observations,
) -> Option<svalnir_core::action::Plan> {
    for _ in 0..6 {
        let output = bench.step(&observe(bench.now), &[]);
        if let Some(apply) = applies(&output).first() {
            return Some(apply.plan.clone());
        }
        bench.advance(super::SAMPLE);
    }
    None
}

#[test]
fn under_critical_pressure_the_idle_session_process_is_stopped_first() {
    let mut bench = Bench::with(validated_registry(), &[(ELIGIBLE, WITH_IDLE)]);
    let plan = first_plan(&mut bench, with_sessions(PressureState::Critical, 31)).unwrap();
    assert_eq!(plan.trigger.class, TriggerClass::GlobalCriticalMemory);
    assert_eq!(plan.targets.len(), 1);
    let TargetBinding::Process(binding) = &plan.targets[0].binding else {
        panic!(
            "the target is not one process: {:?}",
            plan.targets[0].binding
        );
    };
    assert_eq!(binding.process.pid.get(), 5_001);
    let facts = binding.session.as_ref().unwrap();
    assert_eq!(facts.attribution, SessionAttribution::Attached);
    assert!(!facts.leftover);
}

#[test]
fn without_pressure_nothing_is_stopped() {
    let mut bench = Bench::with(validated_registry(), &[(ELIGIBLE, WITH_IDLE)]);
    assert!(first_plan(&mut bench, with_sessions(PressureState::Normal, 120)).is_none());
}

#[test]
fn without_the_table_the_session_process_is_no_target() {
    let mut bench = Bench::new();
    let plan = first_plan(&mut bench, with_sessions(PressureState::Critical, 120)).unwrap();
    assert!(matches!(
        plan.targets[0].binding,
        TargetBinding::Application(_)
    ));
}
