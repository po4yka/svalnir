use serde_json::Value;

use super::{BASE_CONFIG, GIB, Harness, USER, app, memory_snapshot, observation, process};
use crate::id::{MembershipSnapshotId, ProcessGenerationId};
use crate::observation::{MetricKind, Reading, Scope, Unit, metric};
use crate::policy::{
    AdmissionTrigger, ApplicationDecision, ApplicationKind, CandidateDecision, DecisionReason,
    EvaluationClock, ForegroundStatus, InterventionPlan, MemoryEvaluation, MemorySnapshot,
    PolicyId, ProtectionFact, ReasonDetail, RevisionLabel, RevisionSource, SessionProcessCandidate,
    SimulationInput, SimulationReport, TriggerState, plan_intervention, simulate,
};
use crate::process::{ProcessAssociation, Uid};
use crate::quantity::Bytes;
use crate::session::{AgentKind, SessionAttribution, SessionFacts, SessionMarkers, SessionState};
use crate::state::PressureState;
use crate::time::WallTime;

const IDLE_TABLE: &str =
    "\n[[memory_guard.idle_sessions]]\nagent = \"claude_code\"\nidle_period = \"45m\"\n";

fn harness() -> Harness {
    Harness::with_config(&format!("{BASE_CONFIG}{IDLE_TABLE}"))
}

fn session_process(name: &str, footprint: u64, idle: u64, seconds: u64) -> SessionProcessCandidate {
    let generation: String = format!("gen_session_{name}");
    let mut identity = process(name, &generation, ProcessAssociation::Unattributed);
    if let Some(executable) = &mut identity.executable {
        executable.path =
            crate::file::LosslessPath::from_bytes(format!("/Users/tester/.local/bin/{name}"))
                .unwrap();
    }
    SessionProcessCandidate {
        candidate_id: MembershipSnapshotId::new(format!("ses_{generation}")).unwrap(),
        footprint: observation(
            metric::PROCESS_FOOTPRINT_BYTES,
            Scope::process(ProcessGenerationId::new(&generation).unwrap()),
            Reading::Available(Bytes::new(footprint)),
            Unit::Byte,
            MetricKind::Gauge,
            seconds,
        ),
        process: identity,
        kind: AgentKind::ClaudeCode,
        facts: SessionFacts {
            idle: Some(crate::session::IdleSessionEvidence {
                agent: crate::session::ProcessKey {
                    pid: crate::process::Pid::new(9021).unwrap(),
                    start_time: crate::process::ProcessStartTime::new(1),
                },
                kind: AgentKind::ClaudeCode,
                session_digest: crate::digest::ContentDigest::of_bytes(b"session"),
                since: WallTime::from_unix(10, 0).unwrap(),
                observed_at: WallTime::from_unix(10 + i64::try_from(idle * 60).unwrap(), 0)
                    .unwrap(),
            }),
            markers: SessionMarkers::from_names(["CLAUDE_CODE_CHILD_SESSION"]),
            attribution: SessionAttribution::Attached,
            leftover: false,
        },
        state: SessionState::Open,
        agent_process: false,
        foreground: ForegroundStatus::Background,
        hard_protection: ProtectionFact::NotProtected,
    }
}

fn snapshot(
    pressure: PressureState,
    seconds: u64,
    sessions: Vec<SessionProcessCandidate>,
) -> MemorySnapshot {
    let mut snapshot: MemorySnapshot =
        memory_snapshot(pressure, seconds, vec![app("Editor", 20 * GIB, seconds)]);
    snapshot.session_processes = sessions;
    snapshot
}

fn hold(
    harness: &mut Harness,
    pressure: &PressureState,
    to: u64,
    sessions: &[SessionProcessCandidate],
) -> (MemoryEvaluation, MemorySnapshot) {
    let mut last: Option<(MemoryEvaluation, MemorySnapshot)> = None;
    for seconds in (0..=to).step_by(5) {
        let sessions: Vec<SessionProcessCandidate> = sessions
            .iter()
            .map(|candidate| {
                let mut candidate: SessionProcessCandidate = candidate.clone();
                candidate.footprint = observation(
                    metric::PROCESS_FOOTPRINT_BYTES,
                    candidate.footprint.scope.clone(),
                    candidate.footprint.reading.clone(),
                    Unit::Byte,
                    MetricKind::Gauge,
                    seconds,
                );
                candidate
            })
            .collect();
        let current: MemorySnapshot = snapshot(pressure.clone(), seconds, sessions);
        last = Some((harness.memory(seconds, &current), current));
    }
    last.unwrap()
}

fn plan_at(
    harness: &Harness,
    seconds: u64,
    evaluation: &MemoryEvaluation,
    snapshot: &MemorySnapshot,
) -> InterventionPlan {
    let clock: EvaluationClock = harness.clock(seconds);
    plan_intervention(&harness.context(&clock), evaluation, snapshot)
}

fn decision<'a>(plan: &'a InterventionPlan, id: &str) -> &'a ApplicationDecision {
    plan.decisions
        .iter()
        .find(|decision| decision.membership_snapshot.as_str() == id)
        .unwrap()
}

#[test]
fn no_pressure_admits_no_session_candidate() {
    let mut harness: Harness = harness();
    let idle = session_process("node", 3 * GIB, 90, 0);
    let (evaluation, snapshot) = hold(&mut harness, &PressureState::Normal, 30, &[idle]);
    assert_eq!(evaluation.global.state, TriggerState::Normal);
    let plan: InterventionPlan = plan_at(&harness, 30, &evaluation, &snapshot);
    let session: &ApplicationDecision = decision(&plan, "ses_gen_session_node");
    assert_eq!(session.kind, Some(ApplicationKind::SessionProcess));
    assert_eq!(session.decision, CandidateDecision::Eligible);
    assert_eq!(session.admission, Vec::new());
    assert!(!plan.first.admissible_now);
    assert_eq!(plan.first.admission_trigger, None);
}

#[test]
fn pressure_selects_the_idle_session_before_a_larger_background_application() {
    let mut harness: Harness = harness();
    let idle = session_process("node", GIB, 90, 0);
    let (evaluation, snapshot) = hold(&mut harness, &PressureState::Critical, 15, &[idle]);
    assert_eq!(evaluation.global.state, TriggerState::Ready);
    let plan: InterventionPlan = plan_at(&harness, 15, &evaluation, &snapshot);
    assert!(plan.first.admissible_now, "{:?}", plan.first.blocked_by);
    assert_eq!(
        plan.first.target.as_ref().map(MembershipSnapshotId::as_str),
        Some("ses_gen_session_node")
    );
    assert_eq!(
        plan.first.admission_trigger,
        Some(AdmissionTrigger::GlobalPressure)
    );
    assert_eq!(plan.first.instance_id, None);
    assert_eq!(decision(&plan, "ses_gen_session_node").rank, Some(1));
    assert_eq!(decision(&plan, "members_Editor").rank, Some(2));
}

#[test]
fn without_a_table_entry_a_session_process_is_not_a_candidate() {
    let mut harness: Harness = Harness::new();
    let idle = session_process("node", GIB, 90, 0);
    let (evaluation, snapshot) = hold(&mut harness, &PressureState::Critical, 15, &[idle]);
    let plan: InterventionPlan = plan_at(&harness, 15, &evaluation, &snapshot);
    let session: &ApplicationDecision = decision(&plan, "ses_gen_session_node");
    assert_ne!(session.decision, CandidateDecision::Eligible);
    assert_eq!(
        plan.first.target.as_ref().map(MembershipSnapshotId::as_str),
        Some("members_Editor")
    );
}

#[track_caller]
fn assert_excluded(candidate: SessionProcessCandidate, detail: ReasonDetail) {
    let mut harness: Harness = harness();
    let (evaluation, snapshot) = hold(&mut harness, &PressureState::Critical, 15, &[candidate]);
    let plan: InterventionPlan = plan_at(&harness, 15, &evaluation, &snapshot);
    let session: &ApplicationDecision = decision(&plan, "ses_gen_session_node");
    assert_ne!(session.decision, CandidateDecision::Eligible);
    assert!(
        session.reasons.iter().any(|reason| reason.detail == detail),
        "{:?}",
        session.reasons
    );
    assert!(!session.first_intervention);
    assert_eq!(
        plan.first.target.as_ref().map(MembershipSnapshotId::as_str),
        Some("members_Editor")
    );
}

#[test]
fn a_protected_process_is_never_a_session_candidate() {
    let mut protected = session_process("node", GIB, 90, 0);
    protected.hard_protection = ProtectionFact::Protected;
    assert_excluded(protected, ReasonDetail::ProductProtection);
    let mut unknown = session_process("node", GIB, 90, 0);
    unknown.hard_protection = ProtectionFact::Unknown;
    assert_excluded(unknown, ReasonDetail::ProtectionUnknown);
}

#[test]
fn a_session_shorter_than_the_idle_period_or_busy_gives_no_candidate() {
    assert_excluded(
        session_process("node", GIB, 44, 0),
        ReasonDetail::SessionNotIdle,
    );
    let mut busy = session_process("node", GIB, 90, 0);
    busy.facts.idle = None;
    assert_excluded(busy, ReasonDetail::SessionNotIdle);
}

#[test]
fn the_agent_process_and_an_unknown_session_give_no_candidate() {
    let mut agent = session_process("node", GIB, 90, 0);
    agent.agent_process = true;
    assert_excluded(agent, ReasonDetail::SessionAgentProcess);
    let mut unknown_state = session_process("node", GIB, 90, 0);
    unknown_state.state = SessionState::Unknown;
    assert_excluded(unknown_state, ReasonDetail::SessionUnknown);
    let mut unknown_attribution = session_process("node", GIB, 90, 0);
    unknown_attribution.facts.attribution = SessionAttribution::Unknown;
    assert_excluded(unknown_attribution, ReasonDetail::SessionUnknown);
    let mut leftover = session_process("node", GIB, 90, 0);
    leftover.facts.attribution = SessionAttribution::Detached;
    leftover.facts.leftover = true;
    leftover.state = SessionState::Closed;
    assert_excluded(leftover, ReasonDetail::SessionNotIdle);
}

#[test]
fn foreground_other_user_and_instance_members_give_no_candidate() {
    let mut foreground = session_process("node", GIB, 90, 0);
    foreground.foreground = ForegroundStatus::Foreground;
    assert_excluded(foreground, ReasonDetail::ForegroundProtected);
    let mut other = session_process("node", GIB, 90, 0);
    other.process.uid = Uid::new(USER.get() + 1);
    assert_excluded(other, ReasonDetail::OtherUser);
    let mut member = session_process("node", GIB, 90, 0);
    member.process.association = super::application_association("Terminal");
    assert_excluded(member, ReasonDetail::SessionProcessInInstance);
}

#[test]
fn a_protected_executable_path_excludes_a_session_process() {
    let mut harness: Harness = Harness::with_config(&format!(
        "{}{IDLE_TABLE}",
        BASE_CONFIG.replace(
            "protected_executable_paths = [\"/Applications/Keep.app\"]",
            "protected_executable_paths = [\"/Applications/Keep.app\", \"~/.local/bin\"]"
        )
    ));
    let idle = session_process("node", GIB, 90, 0);
    let (evaluation, snapshot) = hold(&mut harness, &PressureState::Critical, 15, &[idle]);
    let plan: InterventionPlan = plan_at(&harness, 15, &evaluation, &snapshot);
    let session: &ApplicationDecision = decision(&plan, "ses_gen_session_node");
    assert!(
        session
            .reasons
            .iter()
            .any(|reason| reason.reason == DecisionReason::UserExcluded
                && reason.detail == ReasonDetail::ProtectedExecutablePath),
        "{:?}",
        session.reasons
    );
}

#[test]
fn a_simulation_with_recorded_observations_names_the_session_candidate() {
    let mut harness: Harness = harness();
    let idle = session_process("node", GIB, 90, 0);
    let (_, snapshot) = hold(
        &mut harness,
        &PressureState::Critical,
        10,
        std::slice::from_ref(&idle),
    );
    let snapshot: MemorySnapshot = {
        let mut next: MemorySnapshot = snapshot;
        next.pressure = memory_snapshot(PressureState::Critical, 15, Vec::new()).pressure;
        next
    };
    let clock: EvaluationClock = harness.clock(15);
    let revision: RevisionLabel =
        RevisionLabel::new(RevisionSource::Proposed, "proposal:config.toml").unwrap();
    let state = crate::policy::PolicyState {
        disk: harness.disk.clone(),
        memory: harness.memory.clone(),
    };
    let report: SimulationReport = simulate(&SimulationInput {
        policy: PolicyId::MemoryGuard,
        revision: &revision,
        context: harness.context(&clock),
        snapshot_time: WallTime::from_unix(1_800_000_000, 0).unwrap(),
        state: &state,
        disk: &crate::policy::DiskSnapshot::default(),
        memory: &snapshot,
    })
    .unwrap();
    let value: Value = serde_json::to_value(&report).unwrap();
    let session: &Value = value["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["kind"] == "session_process")
        .unwrap();
    assert_eq!(session["name"], "claude_code session: node");
    assert_eq!(session["rank"], 1);
    assert_eq!(value["first_actions"][0]["target"], "ses_gen_session_node");
}
