use std::borrow::Cow;
use std::cmp::Reverse;

use serde::{Deserialize, Serialize};

use super::control::{
    CandidateDecision, Cooldown, EvaluationContext, MAX_APPLICATION_CANDIDATES,
    MAX_CANDIDATE_PROCESSES, MAX_COOLDOWNS, MAX_CORROBORATING, PathSet, PolicyInputError,
    ProtectionFact, TriggerState, check_count, decision_of, is_canonical,
};
use super::disk::state_reason;
use super::evidence::{
    CorroboratingEvidence, EvidenceProblem, EvidenceReport, ScopeCheck, Usable, assess, binding,
    nanoseconds, report as evidence_report, sample_age,
};
use super::reason::{DecisionReason, Explanation, ReasonDetail, push_reason};
use super::window::{
    QualificationWindow, QualifyingSample, WindowEvidence, WindowReport, WindowStep, advance,
};
use crate::config::{
    AppBudget, BundleId, EligibleGroup, GlobalTrigger, IdleSessionEntry, MemoryGuard,
    ValidatedConfig,
};
use crate::file::LosslessPath;
use crate::grant::ProtectionTable;
use crate::id::{ApplicationInstanceId, MembershipSnapshotId};
use crate::observation::{Coverage, MetricId, Observation, Sample, Scope, ScopeKind, metric};
use crate::process::{ProcessAssociation, ProcessIdentity, VerifiedMembership};
use crate::quantity::{Bytes, Nanoseconds};
use crate::session::{AgentKind, SessionAttribution, SessionFacts, SessionState};
use crate::state::PressureState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForegroundStatus {
    Foreground,
    Background,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationCandidate {
    pub processes: Vec<ProcessIdentity>,
    pub membership_snapshot: MembershipSnapshotId,
    pub foreground: ForegroundStatus,
    pub footprint: Observation<Bytes>,
    pub hard_protection: ProtectionFact,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcessCandidate {
    pub candidate_id: MembershipSnapshotId,
    pub process: ProcessIdentity,
    pub kind: AgentKind,
    pub facts: SessionFacts,
    pub state: SessionState,
    pub agent_process: bool,
    pub foreground: ForegroundStatus,
    pub footprint: Observation<Bytes>,
    pub hard_protection: ProtectionFact,
}

impl SessionProcessCandidate {
    pub fn name(&self) -> String {
        let executable: String = self.process.executable.as_ref().map_or_else(
            || format!("pid {}", self.process.pid.get()),
            |executable| {
                let bytes: &[u8] = executable.path.as_bytes();
                let last: &[u8] = bytes.rsplit(|byte| *byte == b'/').next().unwrap_or(bytes);
                String::from_utf8_lossy(last).into_owned()
            },
        );
        format!("{} session: {executable}", self.kind.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEvidence {
    pub coverage: Coverage,
    pub sample: Sample,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemorySnapshot {
    pub pressure: Option<Observation<PressureState>>,
    pub corroborating: Vec<CorroboratingEvidence>,
    pub applications: Vec<ApplicationCandidate>,
    pub session_processes: Vec<SessionProcessCandidate>,
    pub inventory: Option<InventoryEvidence>,
    pub application_list_may_be_stale: bool,
}

impl MemorySnapshot {
    fn bounded(&self) -> (Cow<'_, Self>, bool) {
        if self.corroborating.len() <= MAX_CORROBORATING
            && self.applications.len() <= MAX_APPLICATION_CANDIDATES
            && self.session_processes.len() <= MAX_APPLICATION_CANDIDATES
        {
            return (Cow::Borrowed(self), false);
        }
        let cut: bool = self.applications.len() > MAX_APPLICATION_CANDIDATES
            || self.session_processes.len() > MAX_APPLICATION_CANDIDATES;
        let mut bounded: Self = self.clone();
        bounded.corroborating.truncate(MAX_CORROBORATING);
        if bounded.applications.len() > MAX_APPLICATION_CANDIDATES {
            bounded
                .applications
                .sort_by(|left, right| left.membership_snapshot.cmp(&right.membership_snapshot));
            bounded.applications.truncate(MAX_APPLICATION_CANDIDATES);
            bounded.application_list_may_be_stale = true;
        }
        if bounded.session_processes.len() > MAX_APPLICATION_CANDIDATES {
            bounded
                .session_processes
                .sort_by(|left, right| left.candidate_id.cmp(&right.candidate_id));
            bounded
                .session_processes
                .truncate(MAX_APPLICATION_CANDIDATES);
        }
        (Cow::Owned(bounded), cut)
    }
}

fn membership_too_large(candidate: &ApplicationCandidate) -> bool {
    candidate.processes.len() > MAX_CANDIDATE_PROCESSES
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BudgetState {
    pub budget_id: String,
    pub stop_window: QualificationWindow,
    pub recovery_window: QualificationWindow,
    pub latched: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct MemoryIncident {
    pub consumed_slots: u32,
    pub reserved_slots: u32,
    pub outstanding_operation: bool,
}

impl MemoryIncident {
    fn slots_left(&self, ceiling: u32) -> u32 {
        ceiling
            .saturating_sub(self.consumed_slots)
            .saturating_sub(self.reserved_slots)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApplicationCooldown {
    pub application: String,
    pub cooldown: Cooldown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct MemoryGuardState {
    pub critical_window: QualificationWindow,
    pub recovery_window: QualificationWindow,
    pub global_latched: bool,
    pub budgets: Vec<BudgetState>,
    pub incident: Option<MemoryIncident>,
    pub cooldowns: Vec<ApplicationCooldown>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalPressureTrigger {
    pub state: TriggerState,
    pub pressure: Option<PressureState>,
    pub required_pressure: PressureState,
    pub evidence: EvidenceReport,
    pub corroborating_metrics: Vec<MetricId>,
    pub critical_window: WindowReport,
    pub recovery_window: WindowReport,
    pub latched: bool,
    pub reasons: Vec<Explanation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FootprintLevel {
    BelowSoft,
    Soft,
    Stop,
    NotRunning,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetTrigger {
    pub budget_id: String,
    pub bundle_id: String,
    pub state: TriggerState,
    pub level: FootprintLevel,
    pub advisory: bool,
    pub footprint: Option<Bytes>,
    pub instance_id: Option<ApplicationInstanceId>,
    pub evidence: EvidenceReport,
    pub stop_window: WindowReport,
    pub recovery_window: WindowReport,
    pub latched: bool,
    pub reasons: Vec<Explanation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEvaluation {
    pub global: GlobalPressureTrigger,
    pub budgets: Vec<BudgetTrigger>,
    pub slots_remaining: u32,
    pub next_state: MemoryGuardState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationKind {
    Application,
    ManagedJob,
    SessionProcess,
}

#[derive(Debug, Clone, Copy)]
struct Identity<'a> {
    kind: ApplicationKind,
    instance_id: &'a ApplicationInstanceId,
    name: &'a str,
}

fn verified_identity(candidate: &ApplicationCandidate) -> Result<Identity<'_>, ReasonDetail> {
    let mut identity: Option<Identity<'_>> = None;
    for process in &candidate.processes {
        let one: Identity<'_> = match process.association.verified_membership() {
            Some(VerifiedMembership::Application {
                instance_id,
                bundle_identifier,
            }) => Identity {
                kind: ApplicationKind::Application,
                instance_id,
                name: bundle_identifier,
            },
            Some(VerifiedMembership::ManagedJob { instance_id, label }) => Identity {
                kind: ApplicationKind::ManagedJob,
                instance_id,
                name: label,
            },
            None => return Err(ReasonDetail::MembershipUnverified),
        };
        match identity {
            None => identity = Some(one),
            Some(first)
                if first.kind == one.kind
                    && first.instance_id == one.instance_id
                    && first.name == one.name => {}
            Some(_) => return Err(ReasonDetail::MembersInconsistent),
        }
    }
    identity.ok_or(ReasonDetail::MembershipUnverified)
}

fn claimed_bundle_ids(processes: &[ProcessIdentity]) -> impl Iterator<Item = &str> {
    processes
        .iter()
        .filter_map(|process| match &process.association {
            ProcessAssociation::Application {
                bundle_identifier, ..
            } => Some(bundle_identifier.as_str()),
            _ => None,
        })
}

fn bundle_matches(protected: &BundleId, claimed: &str) -> bool {
    protected.as_str().eq_ignore_ascii_case(claimed)
}

fn protected_path_set(config: &ValidatedConfig, home: Option<&LosslessPath>) -> PathSet {
    PathSet::resolve(
        config
            .protections()
            .protected_executable_paths
            .iter()
            .chain(&config.memory_guard().protected_executable_paths),
        home,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ConfiguredProtectionMatch {
    pub table: ProtectionTable,
    pub detail: ReasonDetail,
    pub entry: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ConfiguredProtections {
    pub matches: Vec<ConfiguredProtectionMatch>,
    pub home_unresolved: bool,
    pub executable_unknown: bool,
    pub path_not_canonical: bool,
}

pub fn configured_protections(
    config: &ValidatedConfig,
    home: Option<&LosslessPath>,
    processes: &[ProcessIdentity],
) -> ConfiguredProtections {
    let protections = config.protections();
    let guard: &MemoryGuard = config.memory_guard();
    let mut result: ConfiguredProtections = ConfiguredProtections {
        home_unresolved: protected_path_set(config, home).unresolved,
        ..ConfiguredProtections::default()
    };
    let tables = [
        (
            ProtectionTable::Protections,
            &protections.protected_bundle_ids,
            &protections.protected_executable_paths,
        ),
        (
            ProtectionTable::MemoryGuard,
            &guard.protected_bundle_ids,
            &guard.protected_executable_paths,
        ),
    ];
    for (table, bundle_ids, paths) in tables {
        for protected in bundle_ids {
            if claimed_bundle_ids(processes).any(|claimed| bundle_matches(protected, claimed)) {
                result.matches.push(ConfiguredProtectionMatch {
                    table,
                    detail: ReasonDetail::ProtectedBundleId,
                    entry: protected.as_str().to_owned(),
                });
            }
        }
        for path in paths {
            let entry: PathSet = PathSet::resolve(std::iter::once(path), home);
            if processes
                .iter()
                .filter_map(|process| process.executable.as_ref())
                .any(|executable| entry.covers(&executable.path))
            {
                result.matches.push(ConfiguredProtectionMatch {
                    table,
                    detail: ReasonDetail::ProtectedExecutablePath,
                    entry: path.to_string(),
                });
            }
        }
    }
    let has_paths: bool = !protections.protected_executable_paths.is_empty()
        || !guard.protected_executable_paths.is_empty();
    result.executable_unknown =
        has_paths && processes.iter().any(|process| process.executable.is_none());
    result.path_not_canonical = !processes
        .iter()
        .filter_map(|process| process.executable.as_ref())
        .all(|executable| is_canonical(&executable.path));
    result
}

fn subject_of(
    prefix: &str,
    identity: &Identity<'_>,
    candidate: &ApplicationCandidate,
) -> Vec<String> {
    let mut generations: Vec<String> = candidate
        .processes
        .iter()
        .map(|process| process.generation_id.as_str().to_owned())
        .collect();
    generations.sort_unstable();
    let mut subject: Vec<String> = vec![
        prefix.to_owned(),
        identity.instance_id.as_str().to_owned(),
        candidate.membership_snapshot.as_str().to_owned(),
    ];
    subject.extend(generations);
    subject
}

struct Timing {
    max_age: Nanoseconds,
    max_gap: Nanoseconds,
    recovery_stable: Nanoseconds,
}

pub fn evaluate_memory_guard(
    context: &EvaluationContext<'_>,
    state: &MemoryGuardState,
    snapshot: &MemorySnapshot,
) -> Result<MemoryEvaluation, PolicyInputError> {
    let (bounded, _cut): (Cow<'_, MemorySnapshot>, bool) = snapshot.bounded();
    let snapshot: &MemorySnapshot = &bounded;
    check_count(
        "application cooldowns",
        state.cooldowns.len(),
        MAX_COOLDOWNS,
    )?;
    let guard: &MemoryGuard = context.config.memory_guard();
    let agent = context.config.agent();
    let timing: Timing = Timing {
        max_age: nanoseconds(agent.decision_sample_max_age),
        max_gap: nanoseconds(agent.max_qualifying_sample_gap),
        recovery_stable: nanoseconds(guard.recovery_stable_for),
    };

    let (mut global, critical_window, recovery_window) =
        evaluate_global(context, guard, &timing, state, snapshot);
    let mut budgets: Vec<BudgetTrigger> = Vec::with_capacity(guard.app_budgets.len());
    let mut next_budgets: Vec<BudgetState> = Vec::with_capacity(guard.app_budgets.len());
    for budget in &guard.app_budgets {
        let prior: BudgetState = state
            .budgets
            .iter()
            .find(|entry| entry.budget_id == budget.id.as_str())
            .cloned()
            .unwrap_or_else(|| BudgetState {
                budget_id: budget.id.as_str().to_owned(),
                stop_window: QualificationWindow::Idle,
                recovery_window: QualificationWindow::Idle,
                latched: false,
            });
        let (trigger, next) = evaluate_budget(context, &timing, budget, &prior, snapshot);
        budgets.push(trigger);
        next_budgets.push(next);
    }

    let latched: bool = global.latched || next_budgets.iter().any(|budget| budget.latched);
    let incident: Option<MemoryIncident> = match state.incident {
        Some(incident) if latched || incident.outstanding_operation => Some(incident),
        Some(_) => None,
        None => latched.then(MemoryIncident::default),
    };
    let ceiling: u32 = guard.max_applications_per_incident.get();
    let slots_remaining: u32 = incident.map_or(ceiling, |incident| incident.slots_left(ceiling));
    apply_incident(
        &mut global.state,
        &mut global.reasons,
        incident,
        slots_remaining,
    );
    for budget in &mut budgets {
        apply_incident(
            &mut budget.state,
            &mut budget.reasons,
            incident,
            slots_remaining,
        );
    }

    Ok(MemoryEvaluation {
        next_state: MemoryGuardState {
            critical_window,
            recovery_window,
            global_latched: global.latched,
            budgets: next_budgets,
            incident,
            cooldowns: state.cooldowns.clone(),
        },
        global,
        budgets,
        slots_remaining,
    })
}

fn apply_incident(
    state: &mut TriggerState,
    reasons: &mut Vec<Explanation>,
    incident: Option<MemoryIncident>,
    slots_remaining: u32,
) {
    if *state == TriggerState::Ready {
        if incident.is_some_and(|incident| incident.outstanding_operation) {
            *state = TriggerState::Acting;
        } else if slots_remaining == 0 {
            *state = TriggerState::Exhausted;
            push_reason(
                reasons,
                Explanation::new(
                    DecisionReason::BudgetExhausted,
                    ReasonDetail::ApplicationSlotsExhausted,
                ),
            );
        }
    }
    if let Some(reason) = state_reason(*state) {
        push_reason(reasons, reason);
    }
}

fn assess_pressure<'a>(
    context: &EvaluationContext<'_>,
    timing: &Timing,
    snapshot: &'a MemorySnapshot,
) -> Result<Usable<'a, PressureState>, EvidenceProblem> {
    let Some(observation) = &snapshot.pressure else {
        return Err(EvidenceProblem::Missing);
    };
    let usable: Usable<'a, PressureState> = assess(
        observation,
        &metric::MEMORY_PRESSURE,
        ScopeCheck::Kind(&ScopeKind::Host),
        context.clock,
        timing.max_age,
    )?;
    if !usable.value.is_recognized() {
        return Err(EvidenceProblem::Unrecognized);
    }
    let corroborated: bool = snapshot
        .corroborating
        .iter()
        .any(|evidence| evidence.corroborates(context.clock, timing.max_age));
    if !corroborated {
        return Err(EvidenceProblem::CorroborationMissing);
    }
    Ok(usable)
}

fn evaluate_global(
    context: &EvaluationContext<'_>,
    guard: &MemoryGuard,
    timing: &Timing,
    state: &MemoryGuardState,
    snapshot: &MemorySnapshot,
) -> (
    GlobalPressureTrigger,
    QualificationWindow,
    QualificationWindow,
) {
    let sustain: Nanoseconds = nanoseconds(guard.sustain_for);
    let required_pressure: PressureState = match guard.global_trigger {
        GlobalTrigger::Critical => PressureState::Critical,
    };
    let corroborating_metrics: Vec<MetricId> = snapshot
        .corroborating
        .iter()
        .filter(|evidence| evidence.corroborates(context.clock, timing.max_age))
        .map(|evidence| evidence.metric_id.clone())
        .collect();
    let assessed = assess_pressure(context, timing, snapshot);
    let evidence: EvidenceReport = match &snapshot.pressure {
        Some(observation) => {
            evidence_report(observation, context.clock, assessed.as_ref().err().cloned())
        }
        None => EvidenceReport::missing(metric::MEMORY_PRESSURE, EvidenceProblem::Missing),
    };

    let usable: Usable<'_, PressureState> = match assessed {
        Ok(usable) => usable,
        Err(problem) => {
            let unusable = || WindowEvidence::Unusable(problem.clone());
            let critical: WindowStep =
                advance(&state.critical_window, unusable(), sustain, timing.max_gap);
            let recovery: WindowStep = advance(
                &state.recovery_window,
                unusable(),
                timing.recovery_stable,
                timing.max_gap,
            );
            let trigger: GlobalPressureTrigger = GlobalPressureTrigger {
                state: TriggerState::Blocked,
                pressure: None,
                required_pressure,
                evidence,
                corroborating_metrics,
                critical_window: critical.report,
                recovery_window: recovery.report,
                latched: state.global_latched,
                reasons: vec![problem.explanation()],
            };
            return (trigger, critical.window, recovery.window);
        }
    };
    let pressure: &PressureState = usable.value;
    let holds = |predicate: bool| {
        if predicate {
            WindowEvidence::Holds(usable.qualifying(context.clock, vec!["host".to_owned()]))
        } else {
            WindowEvidence::Contradicts
        }
    };
    let critical: WindowStep = advance(
        &state.critical_window,
        holds(*pressure == required_pressure),
        sustain,
        timing.max_gap,
    );
    let mut latched: bool = state.global_latched || critical.report.qualified;
    let recovery: WindowStep = advance(
        &state.recovery_window,
        holds(latched && *pressure == PressureState::Normal),
        timing.recovery_stable,
        timing.max_gap,
    );
    if recovery.report.qualified {
        latched = false;
    }
    let trigger_state: TriggerState = if critical.report.qualified {
        TriggerState::Ready
    } else if *pressure == required_pressure {
        TriggerState::Qualifying
    } else if *pressure == PressureState::Normal {
        if latched {
            TriggerState::Recovering
        } else {
            TriggerState::Normal
        }
    } else if latched {
        TriggerState::Held
    } else {
        TriggerState::Advisory
    };
    let trigger: GlobalPressureTrigger = GlobalPressureTrigger {
        state: trigger_state,
        pressure: Some(pressure.clone()),
        required_pressure,
        evidence,
        corroborating_metrics,
        critical_window: critical.report,
        recovery_window: recovery.report,
        latched,
        reasons: Vec::new(),
    };
    (trigger, critical.window, recovery.window)
}

enum BudgetSubject<'a> {
    Running(&'a ApplicationCandidate, Identity<'a>),
    Absent(&'a Sample),
    Unusable(EvidenceProblem),
}

fn budget_subject<'a>(
    context: &EvaluationContext<'_>,
    timing: &Timing,
    budget: &AppBudget,
    snapshot: &'a MemorySnapshot,
) -> BudgetSubject<'a> {
    let bundle_id: &str = budget.bundle_id.as_str();
    let mut running: Vec<(&ApplicationCandidate, Identity<'_>)> = Vec::new();
    let mut oversize: bool = false;
    for candidate in &snapshot.applications {
        if membership_too_large(candidate) {
            oversize = true;
            if claimed_bundle_ids(&candidate.processes)
                .any(|claimed| claimed.eq_ignore_ascii_case(bundle_id))
            {
                return BudgetSubject::Unusable(EvidenceProblem::MembershipUnverified);
            }
            continue;
        }
        match verified_identity(candidate) {
            Ok(identity) => {
                if identity.kind == ApplicationKind::Application
                    && identity.name.eq_ignore_ascii_case(bundle_id)
                {
                    running.push((candidate, identity));
                }
            }
            Err(_) => {
                if claimed_bundle_ids(&candidate.processes)
                    .any(|claimed| claimed.eq_ignore_ascii_case(bundle_id))
                {
                    return BudgetSubject::Unusable(EvidenceProblem::MembershipUnverified);
                }
            }
        }
    }
    match running.as_slice() {
        [(candidate, identity)] => BudgetSubject::Running(candidate, *identity),
        [] => {
            let unrecognized: bool = snapshot.applications.iter().any(|candidate| {
                candidate
                    .processes
                    .iter()
                    .any(|process| process.association == ProcessAssociation::Unrecognized)
            });
            if unrecognized || oversize || snapshot.application_list_may_be_stale {
                return BudgetSubject::Unusable(EvidenceProblem::MembershipUnverified);
            }
            let Some(inventory) = &snapshot.inventory else {
                return BudgetSubject::Unusable(EvidenceProblem::Missing);
            };
            if inventory.coverage != Coverage::Complete {
                return BudgetSubject::Unusable(EvidenceProblem::InventoryIncomplete);
            }
            match sample_age(&inventory.sample, context.clock, timing.max_age) {
                Ok(_) => BudgetSubject::Absent(&inventory.sample),
                Err(problem) => BudgetSubject::Unusable(problem),
            }
        }
        _ => BudgetSubject::Unusable(EvidenceProblem::AmbiguousInstances),
    }
}

struct BudgetFacts {
    level: FootprintLevel,
    footprint: Option<Bytes>,
    instance_id: Option<ApplicationInstanceId>,
    evidence: EvidenceReport,
    stop: WindowEvidence,
    recovery: WindowEvidence,
    recovery_required: Nanoseconds,
    problem: Option<EvidenceProblem>,
}

fn budget_facts(
    context: &EvaluationContext<'_>,
    timing: &Timing,
    budget: &AppBudget,
    snapshot: &MemorySnapshot,
) -> BudgetFacts {
    let metric_id: MetricId = metric::APPLICATION_ATTRIBUTED_FOOTPRINT_BYTES;
    let unusable = |problem: EvidenceProblem, evidence: EvidenceReport, instance_id| BudgetFacts {
        level: FootprintLevel::Unknown,
        footprint: None,
        instance_id,
        evidence,
        stop: WindowEvidence::Unusable(problem.clone()),
        recovery: WindowEvidence::Unusable(problem.clone()),
        recovery_required: timing.recovery_stable,
        problem: Some(problem),
    };
    match budget_subject(context, timing, budget, snapshot) {
        BudgetSubject::Unusable(problem) => {
            let evidence: EvidenceReport = EvidenceReport::missing(metric_id, problem.clone());
            unusable(problem, evidence, None)
        }
        BudgetSubject::Absent(sample) => {
            let subject: Vec<String> = vec![budget.id.as_str().to_owned(), "absent".to_owned()];
            let mut evidence: EvidenceReport =
                EvidenceReport::missing(metric_id, EvidenceProblem::Missing);
            evidence.problem = None;
            evidence.usable = true;
            evidence.sample_id = Some(sample.sample_id.clone());
            evidence.captured_at = Some(sample.captured_at);
            evidence.sampled_at = Some(sample.started_monotonic_ns);
            evidence.age = context
                .clock
                .now
                .checked_duration_since(sample.started_monotonic_ns);
            BudgetFacts {
                level: FootprintLevel::NotRunning,
                footprint: None,
                instance_id: None,
                evidence,
                stop: WindowEvidence::Contradicts,
                recovery: WindowEvidence::Holds(QualifyingSample {
                    binding: binding(sample, context.clock, subject),
                    at: sample.started_monotonic_ns,
                    sample_id: sample.sample_id.clone(),
                }),
                recovery_required: timing.recovery_stable.max(nanoseconds(budget.cooldown)),
                problem: None,
            }
        }
        BudgetSubject::Running(candidate, identity) => {
            let instance_id: Option<ApplicationInstanceId> = Some(identity.instance_id.clone());
            let scope: Scope = Scope::application(candidate.membership_snapshot.clone());
            let usable = match assess(
                &candidate.footprint,
                &metric_id,
                ScopeCheck::Exact(&scope),
                context.clock,
                timing.max_age,
            ) {
                Ok(usable) => usable,
                Err(problem) => {
                    let evidence: EvidenceReport =
                        evidence_report(&candidate.footprint, context.clock, Some(problem.clone()));
                    return unusable(problem, evidence, instance_id);
                }
            };
            let footprint: Bytes = *usable.value;
            let holds = |predicate: bool| {
                if predicate {
                    let subject: Vec<String> = subject_of(budget.id.as_str(), &identity, candidate);
                    WindowEvidence::Holds(usable.qualifying(context.clock, subject))
                } else {
                    WindowEvidence::Contradicts
                }
            };
            let level: FootprintLevel = if footprint >= budget.footprint_stop {
                FootprintLevel::Stop
            } else if footprint >= budget.footprint_soft {
                FootprintLevel::Soft
            } else {
                FootprintLevel::BelowSoft
            };
            BudgetFacts {
                level,
                footprint: Some(footprint),
                instance_id,
                evidence: evidence_report(&candidate.footprint, context.clock, None),
                stop: holds(footprint >= budget.footprint_stop),
                recovery: holds(footprint <= budget.footprint_recover),
                recovery_required: timing.recovery_stable,
                problem: None,
            }
        }
    }
}

fn evaluate_budget(
    context: &EvaluationContext<'_>,
    timing: &Timing,
    budget: &AppBudget,
    prior: &BudgetState,
    snapshot: &MemorySnapshot,
) -> (BudgetTrigger, BudgetState) {
    let facts: BudgetFacts = budget_facts(context, timing, budget, snapshot);
    let stop: WindowStep = advance(
        &prior.stop_window,
        facts.stop,
        nanoseconds(budget.over_limit_for),
        timing.max_gap,
    );
    let mut latched: bool = prior.latched || stop.report.qualified;
    let recovery_evidence: WindowEvidence = match facts.recovery {
        WindowEvidence::Holds(_) if !latched => WindowEvidence::Contradicts,
        other => other,
    };
    let recovering: bool = matches!(recovery_evidence, WindowEvidence::Holds(_));
    let recovery: WindowStep = advance(
        &prior.recovery_window,
        recovery_evidence,
        facts.recovery_required,
        timing.max_gap,
    );
    if recovery.report.qualified {
        latched = false;
    }

    let mut reasons: Vec<Explanation> = Vec::new();
    let state: TriggerState = if let Some(problem) = &facts.problem {
        reasons.push(problem.explanation());
        TriggerState::Blocked
    } else if stop.report.qualified {
        TriggerState::Ready
    } else if facts.level == FootprintLevel::Stop {
        TriggerState::Qualifying
    } else if latched && recovering {
        TriggerState::Recovering
    } else if latched {
        TriggerState::Held
    } else if facts.level == FootprintLevel::Soft {
        TriggerState::Advisory
    } else {
        TriggerState::Normal
    };
    let trigger: BudgetTrigger = BudgetTrigger {
        budget_id: budget.id.as_str().to_owned(),
        bundle_id: budget.bundle_id.as_str().to_owned(),
        state,
        level: facts.level,
        advisory: matches!(facts.level, FootprintLevel::Soft | FootprintLevel::Stop),
        footprint: facts.footprint,
        instance_id: facts.instance_id,
        evidence: facts.evidence,
        stop_window: stop.report,
        recovery_window: recovery.report,
        latched,
        reasons,
    };
    let next: BudgetState = BudgetState {
        budget_id: prior.budget_id.clone(),
        stop_window: stop.window,
        recovery_window: recovery.window,
        latched,
    };
    (trigger, next)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "trigger", rename_all = "snake_case")]
pub enum AdmissionTrigger {
    GlobalPressure,
    ApplicationBudget { budget_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationDecision {
    pub membership_snapshot: MembershipSnapshotId,
    pub instance_id: Option<ApplicationInstanceId>,
    pub kind: Option<ApplicationKind>,
    pub name: Option<String>,
    pub process_count: usize,
    pub foreground: ForegroundStatus,
    pub budget_id: Option<String>,
    pub footprint: Option<Bytes>,
    pub evidence: EvidenceReport,
    pub decision: CandidateDecision,
    pub reasons: Vec<Explanation>,
    pub rank: Option<u32>,
    pub admission: Vec<AdmissionTrigger>,
    pub first_intervention: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForceEscalation {
    Permitted,
    NotAllowedByPolicy,
    NotGranted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirstIntervention {
    pub admissible_now: bool,
    pub blocked_by: Vec<Explanation>,
    pub target: Option<MembershipSnapshotId>,
    pub instance_id: Option<ApplicationInstanceId>,
    pub admission_trigger: Option<AdmissionTrigger>,
    pub first_step: &'static str,
    pub grace_period: Nanoseconds,
    pub force_escalation: ForceEscalation,
    pub observe_after_action: Nanoseconds,
    pub slots_remaining: u32,
    pub slots_limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterventionPlan {
    pub decisions: Vec<ApplicationDecision>,
    pub first: FirstIntervention,
}

struct ApplicationChecks<'a> {
    context: &'a EvaluationContext<'a>,
    guard: &'a MemoryGuard,
    evaluation: &'a MemoryEvaluation,
    protected_paths: PathSet,
    has_protected_paths: bool,
    max_age: Nanoseconds,
    list_may_be_stale: bool,
    list_cut: bool,
}

struct Checked<'a> {
    decision: ApplicationDecision,
    identity: Option<Identity<'a>>,
    session: Option<&'a SessionProcessCandidate>,
    group_eligible: bool,
    budget: Option<&'a BudgetTrigger>,
}

impl<'a> ApplicationChecks<'a> {
    fn bundle_protected(&self, candidate: &ApplicationCandidate) -> bool {
        let protections = self.context.config.protections();
        claimed_bundle_ids(&candidate.processes).any(|claimed| {
            protections
                .protected_bundle_ids
                .iter()
                .chain(&self.guard.protected_bundle_ids)
                .any(|protected| bundle_matches(protected, claimed))
        })
    }

    fn group_eligible(&self, kind: ApplicationKind) -> bool {
        let group: EligibleGroup = match kind {
            ApplicationKind::Application => EligibleGroup::BackgroundUserApplications,
            ApplicationKind::ManagedJob => EligibleGroup::ManagedJobs,
            ApplicationKind::SessionProcess => return false,
        };
        self.guard.eligible_groups.contains(&group)
    }

    fn target_reasons(
        &self,
        candidate: &ApplicationCandidate,
        unverified: Option<ReasonDetail>,
        in_scope: bool,
    ) -> Vec<Explanation> {
        use DecisionReason as Reason;
        use ReasonDetail as Detail;
        let mut reasons: Vec<Explanation> = Vec::new();
        let mut add = |reason: Reason, detail: Detail| {
            push_reason(&mut reasons, Explanation::new(reason, detail));
        };
        let executables_known: bool = candidate
            .processes
            .iter()
            .all(|process| process.executable.is_some());

        if candidate.hard_protection == ProtectionFact::Protected {
            add(Reason::HardProtected, Detail::ProductProtection);
        }
        if self.bundle_protected(candidate) {
            add(Reason::UserExcluded, Detail::ProtectedBundleId);
        }
        let path_protected: bool = candidate
            .processes
            .iter()
            .filter_map(|process| process.executable.as_ref())
            .any(|executable| self.protected_paths.covers(&executable.path));
        if path_protected {
            add(Reason::UserExcluded, Detail::ProtectedExecutablePath);
        }
        if self.guard.protect_foreground && candidate.foreground == ForegroundStatus::Foreground {
            add(Reason::UserExcluded, Detail::ForegroundProtected);
        }
        if candidate
            .processes
            .iter()
            .any(|process| process.uid != self.context.principal)
        {
            add(Reason::TargetNotEligible, Detail::OtherUser);
        }
        if unverified.is_none() && !in_scope {
            add(Reason::TargetNotEligible, Detail::GroupNotEligible);
        }
        if candidate.hard_protection == ProtectionFact::Unknown {
            add(Reason::MetricUnavailable, Detail::ProtectionUnknown);
        }
        if self.protected_paths.unresolved {
            add(Reason::MetricUnavailable, Detail::HomeDirectoryUnknown);
        }
        let paths_canonical: bool = candidate
            .processes
            .iter()
            .filter_map(|process| process.executable.as_ref())
            .all(|executable| is_canonical(&executable.path));
        if !paths_canonical {
            add(Reason::MetricUnavailable, Detail::PathNotCanonical);
        }
        if self.has_protected_paths && !executables_known {
            add(Reason::MetricUnavailable, Detail::ExecutableUnknown);
        }
        if self.guard.protect_foreground && candidate.foreground == ForegroundStatus::Unknown {
            add(Reason::MetricUnavailable, Detail::ForegroundUnknown);
        }
        if let Some(detail) = unverified {
            add(Reason::MetricUnavailable, detail);
        }
        reasons
    }

    fn check(&self, candidate: &'a ApplicationCandidate) -> Checked<'a> {
        let verified: Result<Identity<'a>, ReasonDetail> = verified_identity(candidate);
        let identity: Option<Identity<'a>> = verified.as_ref().ok().copied();
        let budget: Option<&'a BudgetTrigger> = identity.and_then(|identity| {
            self.evaluation.budgets.iter().find(|budget| {
                identity.kind == ApplicationKind::Application
                    && budget.bundle_id.eq_ignore_ascii_case(identity.name)
            })
        });
        let group_eligible: bool =
            identity.is_some_and(|identity| self.group_eligible(identity.kind));
        let mut reasons: Vec<Explanation> = self.target_reasons(
            candidate,
            verified.err(),
            group_eligible || budget.is_some(),
        );
        let mut add = |explanation: Explanation| push_reason(&mut reasons, explanation);
        if membership_too_large(candidate) {
            add(Explanation::new(
                DecisionReason::MetricUnavailable,
                ReasonDetail::MembershipTooLarge,
            ));
        }
        if self.list_may_be_stale
            && identity.is_none_or(|identity| identity.kind == ApplicationKind::Application)
        {
            add(Explanation::new(
                DecisionReason::MetricStale,
                ReasonDetail::ApplicationListStale,
            ));
        }

        if self.list_cut {
            add(Explanation::new(
                DecisionReason::MetricStale,
                ReasonDetail::ApplicationListCut,
            ));
        }

        let scope: Scope = Scope::application(candidate.membership_snapshot.clone());
        let assessed = assess(
            &candidate.footprint,
            &metric::APPLICATION_ATTRIBUTED_FOOTPRINT_BYTES,
            ScopeCheck::Exact(&scope),
            self.context.clock,
            self.max_age,
        );
        let footprint: Option<Bytes> = assessed.as_ref().ok().map(|usable| *usable.value);
        let problem: Option<EvidenceProblem> = assessed.err();
        if let Some(problem) = &problem {
            add(problem.explanation());
        }
        if let Some(identity) = identity {
            let cooldown: Option<Explanation> = self
                .evaluation
                .next_state
                .cooldowns
                .iter()
                .filter(|entry| entry.application.eq_ignore_ascii_case(identity.name))
                .find_map(|entry| entry.cooldown.reason(self.context.clock));
            if let Some(explanation) = cooldown {
                add(explanation);
            }
        }

        let decision: ApplicationDecision = ApplicationDecision {
            membership_snapshot: candidate.membership_snapshot.clone(),
            instance_id: identity.map(|identity| identity.instance_id.clone()),
            kind: identity.map(|identity| identity.kind),
            name: identity.map(|identity| identity.name.to_owned()),
            process_count: candidate.processes.len(),
            foreground: candidate.foreground,
            budget_id: budget.map(|budget| budget.budget_id.clone()),
            footprint,
            evidence: evidence_report(&candidate.footprint, self.context.clock, problem),
            decision: decision_of(&reasons),
            reasons,
            rank: None,
            admission: Vec::new(),
            first_intervention: false,
        };
        Checked {
            decision,
            identity,
            session: None,
            group_eligible,
            budget,
        }
    }

    fn session_reasons(&self, candidate: &SessionProcessCandidate) -> Vec<Explanation> {
        use DecisionReason as Reason;
        use ReasonDetail as Detail;
        let mut reasons: Vec<Explanation> = Vec::new();
        let mut add = |reason: Reason, detail: Detail| {
            push_reason(&mut reasons, Explanation::new(reason, detail));
        };
        let process: &ProcessIdentity = &candidate.process;
        let processes: &[ProcessIdentity] = std::slice::from_ref(process);
        match candidate.hard_protection {
            ProtectionFact::Protected => add(Reason::HardProtected, Detail::ProductProtection),
            ProtectionFact::Unknown => add(Reason::MetricUnavailable, Detail::ProtectionUnknown),
            ProtectionFact::NotProtected => {}
        }
        let protections = self.context.config.protections();
        let bundle_protected: bool = claimed_bundle_ids(processes).any(|claimed| {
            protections
                .protected_bundle_ids
                .iter()
                .chain(&self.guard.protected_bundle_ids)
                .any(|protected| bundle_matches(protected, claimed))
        });
        if bundle_protected {
            add(Reason::UserExcluded, Detail::ProtectedBundleId);
        }
        match &process.executable {
            Some(executable) => {
                if self.protected_paths.covers(&executable.path) {
                    add(Reason::UserExcluded, Detail::ProtectedExecutablePath);
                }
                if !is_canonical(&executable.path) {
                    add(Reason::MetricUnavailable, Detail::PathNotCanonical);
                }
            }
            None => add(Reason::MetricUnavailable, Detail::ExecutableUnknown),
        }
        if self.protected_paths.unresolved {
            add(Reason::MetricUnavailable, Detail::HomeDirectoryUnknown);
        }
        if self.guard.protect_foreground {
            match candidate.foreground {
                ForegroundStatus::Foreground => {
                    add(Reason::UserExcluded, Detail::ForegroundProtected);
                }
                ForegroundStatus::Unknown => {
                    add(Reason::MetricUnavailable, Detail::ForegroundUnknown);
                }
                ForegroundStatus::Background => {}
            }
        }
        if process.uid != self.context.principal {
            add(Reason::TargetNotEligible, Detail::OtherUser);
        }
        if !matches!(process.association, ProcessAssociation::Unattributed) {
            add(Reason::TargetNotEligible, Detail::SessionProcessInInstance);
        }
        let entry: Option<&IdleSessionEntry> = self
            .guard
            .idle_sessions
            .iter()
            .find(|entry| entry.agent == candidate.kind);
        let Some(entry) = entry else {
            add(Reason::TargetNotEligible, Detail::GroupNotEligible);
            return reasons;
        };
        if candidate.agent_process {
            add(Reason::TargetNotEligible, Detail::SessionAgentProcess);
        }
        let marked: bool = candidate.facts.markers.of(candidate.kind).is_some();
        match (candidate.facts.attribution, candidate.state) {
            (SessionAttribution::Unknown, _) | (_, SessionState::Unknown) => {
                add(Reason::MetricUnavailable, Detail::SessionUnknown);
            }
            (SessionAttribution::Attached, SessionState::Open)
                if marked && !candidate.facts.leftover =>
            {
                let idle: bool = candidate.facts.idle.as_ref().is_some_and(|evidence| {
                    evidence.kind == candidate.kind
                        && evidence.agent.pid != candidate.process.pid
                        && evidence
                            .duration()
                            .is_some_and(|elapsed| elapsed >= nanoseconds(entry.idle_period))
                });
                if !idle {
                    add(Reason::TargetNotEligible, Detail::SessionNotIdle);
                }
            }
            _ => add(Reason::TargetNotEligible, Detail::SessionNotIdle),
        }
        reasons
    }

    fn check_session(&self, candidate: &'a SessionProcessCandidate) -> Checked<'a> {
        let mut reasons: Vec<Explanation> = self.session_reasons(candidate);
        let mut add = |explanation: Explanation| push_reason(&mut reasons, explanation);
        if self.list_cut {
            add(Explanation::new(
                DecisionReason::MetricStale,
                ReasonDetail::ApplicationListCut,
            ));
        }
        let scope: Scope = Scope::process(candidate.process.generation_id.clone());
        let assessed = assess(
            &candidate.footprint,
            &metric::PROCESS_FOOTPRINT_BYTES,
            ScopeCheck::Exact(&scope),
            self.context.clock,
            self.max_age,
        );
        let footprint: Option<Bytes> = assessed.as_ref().ok().map(|usable| *usable.value);
        let problem: Option<EvidenceProblem> = assessed.err();
        if let Some(problem) = &problem {
            add(problem.explanation());
        }
        let name: String = candidate.name();
        let cooldown: Option<Explanation> = self
            .evaluation
            .next_state
            .cooldowns
            .iter()
            .filter(|entry| entry.application.eq_ignore_ascii_case(&name))
            .find_map(|entry| entry.cooldown.reason(self.context.clock));
        if let Some(explanation) = cooldown {
            add(explanation);
        }
        let decision: ApplicationDecision = ApplicationDecision {
            membership_snapshot: candidate.candidate_id.clone(),
            instance_id: None,
            kind: Some(ApplicationKind::SessionProcess),
            name: Some(name),
            process_count: 1,
            foreground: candidate.foreground,
            budget_id: None,
            footprint,
            evidence: evidence_report(&candidate.footprint, self.context.clock, problem),
            decision: decision_of(&reasons),
            reasons,
            rank: None,
            admission: Vec::new(),
            first_intervention: false,
        };
        Checked {
            decision,
            identity: None,
            session: Some(candidate),
            group_eligible: false,
            budget: None,
        }
    }

    fn admission(&self, checked: &Checked<'_>) -> Vec<AdmissionTrigger> {
        let mut admission: Vec<AdmissionTrigger> = Vec::new();
        if let (Some(budget), Some(identity)) = (checked.budget, checked.identity)
            && budget.state == TriggerState::Ready
            && budget.instance_id.as_ref() == Some(identity.instance_id)
        {
            admission.push(AdmissionTrigger::ApplicationBudget {
                budget_id: budget.budget_id.clone(),
            });
        }
        if (checked.group_eligible || checked.session.is_some())
            && self.evaluation.global.state == TriggerState::Ready
        {
            admission.push(AdmissionTrigger::GlobalPressure);
        }
        admission
    }
}

fn budget_violation(checked: &Checked<'_>) -> bool {
    match (checked.budget, checked.identity) {
        (Some(budget), Some(identity)) => {
            budget.stop_window.qualified
                && budget.instance_id.as_ref() == Some(identity.instance_id)
        }
        _ => false,
    }
}

fn rank_key<'a>(checked: &'a Checked<'_>) -> (bool, u8, bool, Reverse<Bytes>, &'a str) {
    let tier: u8 = match (checked.session, checked.identity) {
        (Some(_), _) => 1,
        (None, Some(identity)) if identity.kind == ApplicationKind::ManagedJob => 0,
        (None, _) => 2,
    };
    (
        checked.budget.is_none(),
        tier,
        !budget_violation(checked),
        Reverse(checked.decision.footprint.unwrap_or(Bytes::ZERO)),
        checked.session.map_or_else(
            || {
                checked
                    .identity
                    .map_or("", |identity| identity.instance_id.as_str())
            },
            |session| session.candidate_id.as_str(),
        ),
    )
}

pub fn plan_intervention(
    context: &EvaluationContext<'_>,
    evaluation: &MemoryEvaluation,
    snapshot: &MemorySnapshot,
) -> InterventionPlan {
    let (bounded, list_cut): (Cow<'_, MemorySnapshot>, bool) = snapshot.bounded();
    let snapshot: &MemorySnapshot = &bounded;
    let guard: &MemoryGuard = context.config.memory_guard();
    let protections = context.config.protections();
    let has_protected_paths: bool = !protections.protected_executable_paths.is_empty()
        || !guard.protected_executable_paths.is_empty();
    let checks: ApplicationChecks<'_> = ApplicationChecks {
        context,
        guard,
        evaluation,
        protected_paths: protected_path_set(context.config, context.home_directory),
        has_protected_paths,
        max_age: nanoseconds(context.config.agent().decision_sample_max_age),
        list_may_be_stale: snapshot.application_list_may_be_stale,
        list_cut,
    };

    let mut checked: Vec<Checked<'_>> = snapshot
        .applications
        .iter()
        .map(|candidate| checks.check(candidate))
        .chain(
            snapshot
                .session_processes
                .iter()
                .map(|candidate| checks.check_session(candidate)),
        )
        .collect();
    for entry in &mut checked {
        if entry.decision.decision == CandidateDecision::Eligible {
            entry.decision.admission = checks.admission(entry);
        }
    }
    checked.sort_by(|left, right| {
        let excluded = |entry: &Checked<'_>| entry.decision.decision != CandidateDecision::Eligible;
        excluded(left)
            .cmp(&excluded(right))
            .then_with(|| {
                if excluded(left) {
                    std::cmp::Ordering::Equal
                } else {
                    rank_key(left).cmp(&rank_key(right))
                }
            })
            .then_with(|| {
                left.decision
                    .membership_snapshot
                    .cmp(&right.decision.membership_snapshot)
            })
    });
    let mut rank: u32 = 0;
    for entry in &mut checked {
        if entry.decision.decision == CandidateDecision::Eligible {
            rank = rank.saturating_add(1);
            entry.decision.rank = Some(rank);
        }
    }

    let first: FirstIntervention = first_intervention(context, guard, evaluation, &mut checked);
    InterventionPlan {
        decisions: checked.into_iter().map(|entry| entry.decision).collect(),
        first,
    }
}

fn first_intervention(
    context: &EvaluationContext<'_>,
    guard: &MemoryGuard,
    evaluation: &MemoryEvaluation,
    checked: &mut [Checked<'_>],
) -> FirstIntervention {
    let eligible = |entry: &Checked<'_>| entry.decision.decision == CandidateDecision::Eligible;
    let target: Option<usize> = checked
        .iter()
        .position(|entry| eligible(entry) && !entry.decision.admission.is_empty())
        .or_else(|| checked.iter().position(eligible));

    let mut blocked_by: Vec<Explanation> =
        context.authority_reasons(guard.enabled, context.grants.request_application_exit);
    let mut admission_trigger: Option<AdmissionTrigger> = None;
    if let Some(entry) = target.and_then(|index| checked.get_mut(index)) {
        entry.decision.first_intervention = true;
        admission_trigger = entry.decision.admission.first().cloned();
        if admission_trigger.is_none() {
            let before: usize = blocked_by.len();
            if let Some(budget) = entry.budget {
                for reason in &budget.reasons {
                    push_reason(&mut blocked_by, *reason);
                }
            }
            if entry.group_eligible || entry.session.is_some() {
                for reason in &evaluation.global.reasons {
                    push_reason(&mut blocked_by, *reason);
                }
            }
            if blocked_by.len() == before {
                blocked_by.push(Explanation::new(
                    DecisionReason::TriggerNotSustained,
                    ReasonDetail::PredicateNotTrue,
                ));
            }
        }
    } else {
        for reason in &evaluation.global.reasons {
            push_reason(&mut blocked_by, *reason);
        }
        push_reason(
            &mut blocked_by,
            Explanation::new(
                DecisionReason::TargetNotEligible,
                ReasonDetail::NoEligibleCandidate,
            ),
        );
    }
    if evaluation.slots_remaining == 0 {
        push_reason(
            &mut blocked_by,
            Explanation::new(
                DecisionReason::BudgetExhausted,
                ReasonDetail::ApplicationSlotsExhausted,
            ),
        );
    }
    let entry: Option<&Checked<'_>> = target.and_then(|index| checked.get(index));
    FirstIntervention {
        admissible_now: blocked_by.is_empty(),
        blocked_by,
        target: entry.map(|entry| entry.decision.membership_snapshot.clone()),
        instance_id: entry.and_then(|entry| entry.decision.instance_id.clone()),
        admission_trigger,
        first_step: "request_application_exit",
        grace_period: nanoseconds(guard.grace_period),
        force_escalation: if !guard.allow_force_quit {
            ForceEscalation::NotAllowedByPolicy
        } else if context.grants.force_application_exit {
            ForceEscalation::Permitted
        } else {
            ForceEscalation::NotGranted
        },
        observe_after_action: nanoseconds(guard.observe_after_action),
        slots_remaining: evaluation.slots_remaining,
        slots_limit: guard.max_applications_per_incident.get(),
    }
}
