use std::cmp::Reverse;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::control::{
    CandidateDecision, Cooldown, EvaluationContext, MAX_CLEANUP_CANDIDATES, MAX_VOLUMES, PathSet,
    PolicyInputError, ProtectionFact, TriggerState, check_count, decision_of, is_canonical,
};
use super::evidence::{
    EvidenceProblem, EvidenceReport, ScopeCheck, Usable, assess, nanoseconds,
    report as evidence_report,
};
use super::reason::{DecisionReason, Explanation, ReasonDetail, push_reason};
use super::window::{QualificationWindow, WindowEvidence, WindowReport, WindowStep, advance};
use crate::config::{DiskGuard, VolumeSelector};
use crate::file::LosslessPath;
use crate::id::{CapacityDomainId, MountId, RuleId, TargetId, VolumeId};
use crate::observation::{Observation, Scope, metric};
use crate::quantity::{Bytes, EntryCount, Nanoseconds};
use crate::volume::{CapacityKey, VolumeIdentity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeEvidence {
    pub selector: VolumeSelector,
    pub identity: VolumeIdentity,
    pub available: Observation<Bytes>,
}

impl VolumeEvidence {
    fn usable(
        &self,
        context: &EvaluationContext<'_>,
        max_age: Nanoseconds,
    ) -> Result<Usable<'_, Bytes>, EvidenceProblem> {
        let scope = Scope::volume(self.identity.volume_id.clone());
        assess(
            &self.available,
            &metric::DISK_AVAILABLE_BYTES,
            ScopeCheck::Exact(&scope),
            context.clock,
            max_age,
        )
    }

    pub fn startup_capacity(
        volumes: &[Self],
        context: &EvaluationContext<'_>,
    ) -> Option<(CapacityLevel, Bytes)> {
        if volumes.len() > MAX_VOLUMES {
            return None;
        }
        let mut matches = volumes
            .iter()
            .filter(|volume| volume.selector.as_str() == "startup-data");
        let startup = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let age = nanoseconds(context.config.agent().decision_sample_max_age);
        let available = *startup.usable(context, age).ok()?.value;
        Some((
            CapacityLevel::of(context.config.disk_guard(), available),
            available,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleReadiness {
    Ready,
    NotReady,
    VersionUnapproved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerFact {
    RequestingUser,
    OtherUser,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "activity", rename_all = "snake_case")]
pub enum ActivityFact {
    Inactive { inactive_for: Nanoseconds },
    Active,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebuildCost {
    Low,
    Medium,
    High,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedDataClass {
    Archive,
    Backup,
    Database,
    ModelWeights,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupFacts {
    pub rule_readiness: RuleReadiness,
    pub hard_protection: ProtectionFact,
    pub protected_classes: Vec<ProtectedDataClass>,
    pub owner: OwnerFact,
    pub activity: ActivityFact,
    pub rebuild_cost: RebuildCost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupCandidate {
    pub target_id: TargetId,
    pub rule_id: RuleId,
    pub volume_id: VolumeId,
    pub path: LosslessPath,
    pub work_bytes: Option<Bytes>,
    pub item_count: Option<EntryCount>,
    pub estimated_reclaimable_bytes: Option<Bytes>,
    pub facts: CleanupFacts,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiskSnapshot {
    pub volumes: Vec<VolumeEvidence>,
    pub candidates: Vec<CleanupCandidate>,
    pub rule_allowances: Vec<RuleAllowance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleAllowance {
    pub rule_id: RuleId,
    pub remaining_bytes: Bytes,
    pub remaining_items: EntryCount,
}

impl DiskSnapshot {
    pub fn check(&self) -> Result<(), PolicyInputError> {
        check_count("volumes", self.volumes.len(), MAX_VOLUMES)?;
        check_count(
            "cleanup candidates",
            self.candidates.len(),
            MAX_CLEANUP_CANDIDATES,
        )?;
        check_count(
            "rule allowances",
            self.rule_allowances.len(),
            MAX_CLEANUP_CANDIDATES,
        )?;
        let mut targets: BTreeSet<(&str, &str)> = BTreeSet::new();
        for candidate in &self.candidates {
            if !targets.insert((candidate.volume_id.as_str(), candidate.target_id.as_str())) {
                return Err(PolicyInputError::DuplicateEntry {
                    list: "cleanup candidates",
                });
            }
        }
        let mut rules: BTreeSet<&str> = BTreeSet::new();
        for allowance in &self.rule_allowances {
            if !rules.insert(allowance.rule_id.as_str()) {
                return Err(PolicyInputError::DuplicateEntry {
                    list: "rule allowances",
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum CapacityDomainKey {
    Domain(CapacityDomainId),
    Volume(VolumeId),
}

impl From<CapacityKey<'_>> for CapacityDomainKey {
    fn from(key: CapacityKey<'_>) -> Self {
        match key {
            CapacityKey::Domain(id) => Self::Domain(id.clone()),
            CapacityKey::Volume(id) => Self::Volume(id.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct WorkUsage {
    pub consumed_bytes: Bytes,
    pub reserved_bytes: Bytes,
    pub consumed_items: EntryCount,
    pub reserved_items: EntryCount,
}

const fn remaining(ceiling: u64, consumed: u64, reserved: u64) -> u64 {
    ceiling.saturating_sub(consumed).saturating_sub(reserved)
}

impl WorkUsage {
    fn with_planned(mut self, (bytes, items): (Bytes, EntryCount)) -> Self {
        self.reserved_bytes = Bytes::new(self.reserved_bytes.get().saturating_add(bytes.get()));
        self.reserved_items =
            EntryCount::new(self.reserved_items.get().saturating_add(items.get()));
        self
    }

    fn bytes_left(&self, ceiling: Bytes) -> Bytes {
        Bytes::new(remaining(
            ceiling.get(),
            self.consumed_bytes.get(),
            self.reserved_bytes.get(),
        ))
    }

    fn items_left(&self, ceiling: EntryCount) -> EntryCount {
        EntryCount::new(remaining(
            ceiling.get(),
            self.consumed_items.get(),
            self.reserved_items.get(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiskIncident {
    pub domain: CapacityDomainKey,
    pub unrecovered: Vec<VolumeId>,
    pub usage: WorkUsage,
    pub current_pass: Option<WorkUsage>,
    pub passes_started: u32,
    pub cooldown: Option<Cooldown>,
    pub outstanding_operation: bool,
}

impl DiskIncident {
    fn open(domain: CapacityDomainKey) -> Self {
        Self {
            domain,
            unrecovered: Vec::new(),
            usage: WorkUsage::default(),
            current_pass: None,
            passes_started: 0,
            cooldown: None,
            outstanding_operation: false,
        }
    }

    fn passes_exhausted(&self, guard: &DiskGuard) -> bool {
        self.current_pass.is_none() && self.passes_started >= guard.max_passes_per_incident.get()
    }

    fn exhausted(&self, guard: &DiskGuard) -> bool {
        self.usage.bytes_left(guard.incident_limit) == Bytes::ZERO
            || self.usage.items_left(guard.incident_item_limit) == EntryCount::ZERO
            || self.passes_exhausted(guard)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiskVolumeState {
    pub selector: String,
    pub volume_id: Option<VolumeId>,
    pub entry_window: QualificationWindow,
    pub entry_is_continuation: bool,
    pub emergency_window: QualificationWindow,
    pub recovery_window: QualificationWindow,
}

impl DiskVolumeState {
    fn new(selector: &VolumeSelector) -> Self {
        Self {
            selector: selector.as_str().to_owned(),
            volume_id: None,
            entry_window: QualificationWindow::Idle,
            entry_is_continuation: false,
            emergency_window: QualificationWindow::Idle,
            recovery_window: QualificationWindow::Idle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct DiskGuardState {
    pub volumes: Vec<DiskVolumeState>,
    pub incidents: Vec<DiskIncident>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityLevel {
    AtRecoveryTarget,
    AboveWarning,
    Warning,
    Reclaim,
    Emergency,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeTrigger {
    pub selector: String,
    pub volume_id: Option<VolumeId>,
    pub mount_id: Option<MountId>,
    pub domain: Option<CapacityDomainKey>,
    pub domain_verified: bool,
    pub level: CapacityLevel,
    pub state: TriggerState,
    pub available: Option<Bytes>,
    pub evidence: EvidenceReport,
    pub entry_window: WindowReport,
    pub emergency_window: WindowReport,
    pub recovery_window: WindowReport,
    pub incident_open: bool,
    pub reasons: Vec<Explanation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainCapacity {
    pub domain: CapacityDomainKey,
    pub available: Bytes,
    pub selectors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CapacityOverview {
    pub domains: Vec<DomainCapacity>,
    pub not_summed: Vec<String>,
    pub unusable: Vec<String>,
    pub total_available: Option<Bytes>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskEvaluation {
    pub volumes: Vec<VolumeTrigger>,
    pub capacity: CapacityOverview,
    pub next_state: DiskGuardState,
}

struct Thresholds<'a> {
    guard: &'a DiskGuard,
    sustain: Nanoseconds,
    emergency_sustain: Nanoseconds,
    recovery_stable: Nanoseconds,
    max_age: Nanoseconds,
    max_gap: Nanoseconds,
}

impl CapacityLevel {
    fn of(guard: &DiskGuard, available: Bytes) -> Self {
        if available < guard.emergency_below {
            CapacityLevel::Emergency
        } else if available < guard.reclaim_below {
            CapacityLevel::Reclaim
        } else if available < guard.warn_below {
            CapacityLevel::Warning
        } else if available < guard.recover_above {
            CapacityLevel::AboveWarning
        } else {
            CapacityLevel::AtRecoveryTarget
        }
    }
}

pub(super) const fn state_reason(state: TriggerState) -> Option<Explanation> {
    let (reason, detail): (DecisionReason, ReasonDetail) = match state {
        TriggerState::Normal | TriggerState::Advisory => (
            DecisionReason::TriggerNotSustained,
            ReasonDetail::PredicateNotTrue,
        ),
        TriggerState::Qualifying => (
            DecisionReason::TriggerNotSustained,
            ReasonDetail::WindowNotQualified,
        ),
        TriggerState::Recovering => (
            DecisionReason::TriggerCleared,
            ReasonDetail::RecoveryInProgress,
        ),
        TriggerState::Held => (DecisionReason::TriggerCleared, ReasonDetail::EpisodeHeld),
        TriggerState::Acting => (
            DecisionReason::CooldownActive,
            ReasonDetail::OperationOutstanding,
        ),
        TriggerState::Ready
        | TriggerState::Cooldown
        | TriggerState::Exhausted
        | TriggerState::Blocked => return None,
    };
    Some(Explanation::new(reason, detail))
}

pub fn evaluate_disk_guard(
    context: &EvaluationContext<'_>,
    state: &DiskGuardState,
    snapshot: &DiskSnapshot,
) -> Result<DiskEvaluation, PolicyInputError> {
    snapshot.check()?;
    let guard: &DiskGuard = context.config.disk_guard();
    let agent = context.config.agent();
    let thresholds: Thresholds<'_> = Thresholds {
        guard,
        sustain: nanoseconds(guard.sustain_for),
        emergency_sustain: nanoseconds(guard.emergency_sustain_for),
        recovery_stable: nanoseconds(guard.recovery_stable_for),
        max_age: nanoseconds(agent.decision_sample_max_age),
        max_gap: nanoseconds(agent.max_qualifying_sample_gap),
    };

    let mut incidents: Vec<DiskIncident> = state.incidents.clone();
    let mut volumes: Vec<VolumeTrigger> = Vec::with_capacity(guard.volumes.len());
    let mut next_volumes: Vec<DiskVolumeState> = Vec::with_capacity(guard.volumes.len());
    for selector in &guard.volumes {
        let prior: DiskVolumeState = state
            .volumes
            .iter()
            .find(|volume| volume.selector == selector.as_str())
            .cloned()
            .unwrap_or_else(|| DiskVolumeState::new(selector));
        let matches: Vec<&VolumeEvidence> = snapshot
            .volumes
            .iter()
            .filter(|volume| volume.selector == *selector)
            .collect();
        let (trigger, next) =
            evaluate_volume(context, &thresholds, &prior, &matches, &mut incidents);
        volumes.push(trigger);
        next_volumes.push(next);
    }

    incidents.retain(|incident| incident.outstanding_operation || !incident.unrecovered.is_empty());
    for (trigger, next) in volumes.iter_mut().zip(&next_volumes) {
        let incident: Option<&DiskIncident> =
            incident_index(&incidents, next.volume_id.as_ref(), trigger.domain.as_ref())
                .and_then(|index| incidents.get(index));
        trigger.incident_open = incident.is_some();
        apply_incident(context, guard, trigger, incident);
    }

    Ok(DiskEvaluation {
        capacity: capacity_overview(&volumes),
        volumes,
        next_state: DiskGuardState {
            volumes: next_volumes,
            incidents,
        },
    })
}

fn apply_incident(
    context: &EvaluationContext<'_>,
    guard: &DiskGuard,
    trigger: &mut VolumeTrigger,
    incident: Option<&DiskIncident>,
) {
    if trigger.state == TriggerState::Ready
        && let Some(incident) = incident
    {
        let cooldown: Option<Explanation> = incident
            .cooldown
            .as_ref()
            .and_then(|cooldown| cooldown.reason(context.clock));
        if incident.outstanding_operation {
            trigger.state = TriggerState::Acting;
        } else if incident.exhausted(guard) {
            trigger.state = TriggerState::Exhausted;
            let detail: ReasonDetail = if incident.passes_exhausted(guard) {
                ReasonDetail::PassCountExhausted
            } else {
                ReasonDetail::ExceedsIncidentLimit
            };
            push_reason(
                &mut trigger.reasons,
                Explanation::new(DecisionReason::BudgetExhausted, detail),
            );
        } else if let Some(reason) = cooldown {
            trigger.state = TriggerState::Cooldown;
            push_reason(&mut trigger.reasons, reason);
        }
    }
    if let Some(reason) = state_reason(trigger.state) {
        push_reason(&mut trigger.reasons, reason);
    }
    if trigger.state == TriggerState::Ready && !trigger.domain_verified {
        push_reason(
            &mut trigger.reasons,
            Explanation::new(
                DecisionReason::MetricUnavailable,
                ReasonDetail::CapacityDomainUnverified,
            ),
        );
    }
}

fn incident_index(
    incidents: &[DiskIncident],
    volume: Option<&VolumeId>,
    domain: Option<&CapacityDomainKey>,
) -> Option<usize> {
    volume
        .and_then(|volume| {
            incidents
                .iter()
                .position(|incident| incident.unrecovered.contains(volume))
        })
        .or_else(|| {
            domain.and_then(|domain| {
                incidents
                    .iter()
                    .position(|incident| incident.domain == *domain)
            })
        })
}

fn blocked_volume(
    thresholds: &Thresholds<'_>,
    prior: &DiskVolumeState,
    evidence: Option<&VolumeEvidence>,
    report: EvidenceReport,
    problem: &EvidenceProblem,
) -> (VolumeTrigger, DiskVolumeState) {
    let unusable = || WindowEvidence::Unusable(problem.clone());
    let entry: WindowStep = advance(
        &prior.entry_window,
        unusable(),
        thresholds.sustain,
        thresholds.max_gap,
    );
    let emergency: WindowStep = advance(
        &prior.emergency_window,
        unusable(),
        thresholds.emergency_sustain,
        thresholds.max_gap,
    );
    let recovery: WindowStep = advance(
        &prior.recovery_window,
        unusable(),
        thresholds.recovery_stable,
        thresholds.max_gap,
    );
    let known: Option<CapacityDomainKey> = evidence
        .and_then(|volume| volume.identity.capacity_key())
        .map(CapacityDomainKey::from);
    let trigger: VolumeTrigger = VolumeTrigger {
        selector: prior.selector.clone(),
        volume_id: evidence.map(|volume| volume.identity.volume_id.clone()),
        mount_id: evidence.map(|volume| volume.identity.mount_id.clone()),
        domain_verified: known.is_some(),
        domain: known,
        level: CapacityLevel::Unknown,
        state: TriggerState::Blocked,
        available: None,
        evidence: report,
        entry_window: entry.report,
        emergency_window: emergency.report,
        recovery_window: recovery.report,
        incident_open: false,
        reasons: vec![problem.explanation()],
    };
    let next: DiskVolumeState = DiskVolumeState {
        selector: prior.selector.clone(),
        volume_id: trigger
            .volume_id
            .clone()
            .or_else(|| prior.volume_id.clone()),
        entry_window: entry.window,
        entry_is_continuation: prior.entry_is_continuation,
        emergency_window: emergency.window,
        recovery_window: recovery.window,
    };
    (trigger, next)
}

fn evaluate_volume(
    context: &EvaluationContext<'_>,
    thresholds: &Thresholds<'_>,
    prior: &DiskVolumeState,
    matches: &[&VolumeEvidence],
    incidents: &mut Vec<DiskIncident>,
) -> (VolumeTrigger, DiskVolumeState) {
    let evidence: &VolumeEvidence = match matches {
        [one] => one,
        other => {
            let problem: EvidenceProblem = if other.is_empty() {
                EvidenceProblem::SelectorUnresolved
            } else {
                EvidenceProblem::SelectorAmbiguous
            };
            let report: EvidenceReport =
                EvidenceReport::missing(metric::DISK_AVAILABLE_BYTES, problem.clone());
            return blocked_volume(thresholds, prior, None, report, &problem);
        }
    };
    let usable = match evidence.usable(context, thresholds.max_age) {
        Ok(usable) => usable,
        Err(problem) => {
            let report: EvidenceReport =
                evidence_report(&evidence.available, context.clock, Some(problem.clone()));
            return blocked_volume(thresholds, prior, Some(evidence), report, &problem);
        }
    };
    measured_volume(context, thresholds, prior, evidence, &usable, incidents)
}

fn latch_volume(
    incidents: &mut Vec<DiskIncident>,
    incident: Option<usize>,
    domain: &CapacityDomainKey,
    volume_id: &VolumeId,
) -> usize {
    let index: usize = incident.unwrap_or_else(|| {
        incidents.push(DiskIncident::open(domain.clone()));
        incidents.len().saturating_sub(1)
    });
    if let Some(open) = incidents.get_mut(index)
        && !open.unrecovered.contains(volume_id)
    {
        open.unrecovered.push(volume_id.clone());
    }
    index
}

fn measured_volume(
    context: &EvaluationContext<'_>,
    thresholds: &Thresholds<'_>,
    prior: &DiskVolumeState,
    evidence: &VolumeEvidence,
    usable: &Usable<'_, Bytes>,
    incidents: &mut Vec<DiskIncident>,
) -> (VolumeTrigger, DiskVolumeState) {
    let guard: &DiskGuard = thresholds.guard;
    let volume_id: &VolumeId = &evidence.identity.volume_id;
    let known: Option<CapacityDomainKey> = evidence
        .identity
        .capacity_key()
        .map(CapacityDomainKey::from);
    let available: Bytes = *usable.value;
    let subject: Vec<String> = vec![
        volume_id.as_str().to_owned(),
        evidence.identity.mount_id.as_str().to_owned(),
    ];
    let holds = |predicate: bool| {
        if predicate {
            WindowEvidence::Holds(usable.qualifying(context.clock, subject.clone()))
        } else {
            WindowEvidence::Contradicts
        }
    };

    let mut incident: Option<usize> = incident_index(incidents, Some(volume_id), known.as_ref());
    let continuation: bool = incident.is_some();
    let entry_threshold: Bytes = if continuation {
        guard.recover_above
    } else {
        guard.reclaim_below
    };
    let prior_entry: &QualificationWindow = if prior.entry_is_continuation && !continuation {
        &QualificationWindow::Idle
    } else {
        &prior.entry_window
    };
    let entry: WindowStep = advance(
        prior_entry,
        holds(available < entry_threshold),
        thresholds.sustain,
        thresholds.max_gap,
    );
    let emergency: WindowStep = advance(
        &prior.emergency_window,
        holds(available < guard.emergency_below),
        thresholds.emergency_sustain,
        thresholds.max_gap,
    );
    let triggered: bool = entry.report.qualified || emergency.report.qualified;

    if triggered && let Some(key) = &known {
        incident = Some(latch_volume(incidents, incident, key, volume_id));
    }
    let at_target: bool = available >= guard.recover_above;
    let recovery: WindowStep = advance(
        &prior.recovery_window,
        holds(incident.is_some() && at_target),
        thresholds.recovery_stable,
        thresholds.max_gap,
    );
    let open: Option<&mut DiskIncident> = incident.and_then(|index| incidents.get_mut(index));
    let mut latched: bool = false;
    if let Some(open) = open {
        if recovery.report.qualified {
            open.unrecovered.retain(|volume| volume != volume_id);
        }
        latched = open.unrecovered.contains(volume_id);
    }

    let state: TriggerState = if triggered {
        TriggerState::Ready
    } else if latched && at_target {
        TriggerState::Recovering
    } else if (incident.is_some() && !at_target) || available < guard.reclaim_below {
        TriggerState::Qualifying
    } else if available < guard.warn_below {
        TriggerState::Advisory
    } else {
        TriggerState::Normal
    };

    let trigger: VolumeTrigger = VolumeTrigger {
        selector: prior.selector.clone(),
        volume_id: Some(volume_id.clone()),
        mount_id: Some(evidence.identity.mount_id.clone()),
        domain_verified: known.is_some(),
        domain: known,
        level: CapacityLevel::of(guard, available),
        state,
        available: Some(available),
        evidence: evidence_report(&evidence.available, context.clock, None),
        entry_window: entry.report,
        emergency_window: emergency.report,
        recovery_window: recovery.report,
        incident_open: incident.is_some(),
        reasons: Vec::new(),
    };
    let next: DiskVolumeState = DiskVolumeState {
        selector: prior.selector.clone(),
        volume_id: Some(volume_id.clone()),
        entry_window: entry.window,
        entry_is_continuation: continuation,
        emergency_window: emergency.window,
        recovery_window: recovery.window,
    };
    (trigger, next)
}

fn capacity_overview(volumes: &[VolumeTrigger]) -> CapacityOverview {
    let mut overview: CapacityOverview = CapacityOverview::default();
    for volume in volumes {
        let Some(available) = volume.available else {
            overview.unusable.push(volume.selector.clone());
            continue;
        };
        let verified: Option<&CapacityDomainKey> =
            volume.domain.as_ref().filter(|_| volume.domain_verified);
        let Some(domain) = verified else {
            overview.not_summed.push(volume.selector.clone());
            continue;
        };
        if let Some(entry) = overview
            .domains
            .iter_mut()
            .find(|entry| entry.domain == *domain)
        {
            entry.available = entry.available.min(available);
            entry.selectors.push(volume.selector.clone());
        } else {
            overview.domains.push(DomainCapacity {
                domain: domain.clone(),
                available,
                selectors: vec![volume.selector.clone()],
            });
        }
    }
    overview.total_available = if overview.domains.is_empty() || !overview.unusable.is_empty() {
        None
    } else {
        overview
            .domains
            .iter()
            .try_fold(Bytes::ZERO, |sum, entry| sum.checked_add(entry.available))
    };
    overview
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanupDecision {
    pub target_id: TargetId,
    pub rule_id: RuleId,
    pub volume_id: VolumeId,
    pub decision: CandidateDecision,
    pub reasons: Vec<Explanation>,
    pub rank: Option<u32>,
    pub in_first_batch: bool,
    pub work_bytes: Option<Bytes>,
    pub item_count: Option<EntryCount>,
    pub estimated_reclaimable_bytes: Option<Bytes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiskAllowance {
    pub batch_limit: Bytes,
    pub pass_remaining: Bytes,
    pub incident_remaining: Bytes,
    pub batch_item_limit: EntryCount,
    pub pass_items_remaining: EntryCount,
    pub incident_items_remaining: EntryCount,
    pub passes_remaining: u32,
    pub pass_time_limit: Nanoseconds,
}

impl DiskAllowance {
    fn of(
        guard: &DiskGuard,
        incident: Option<&DiskIncident>,
        planned: (Bytes, EntryCount),
    ) -> Self {
        let usage: WorkUsage = match incident {
            Some(incident) => incident.usage,
            None => WorkUsage::default(),
        }
        .with_planned(planned);
        let started: u32 = incident.map_or(0, |incident| incident.passes_started);
        let in_progress: Option<WorkUsage> = incident.and_then(|incident| incident.current_pass);
        let new_passes: u32 = guard.max_passes_per_incident.get().saturating_sub(started);
        let passes_remaining: u32 = new_passes.saturating_add(u32::from(in_progress.is_some()));
        let pass: Option<WorkUsage> = in_progress
            .or((new_passes > 0).then(WorkUsage::default))
            .map(|pass| pass.with_planned(planned));
        Self {
            batch_limit: guard.batch_limit,
            pass_remaining: pass.map_or(Bytes::ZERO, |pass| pass.bytes_left(guard.pass_limit)),
            incident_remaining: usage.bytes_left(guard.incident_limit),
            batch_item_limit: guard.batch_item_limit,
            pass_items_remaining: pass.map_or(EntryCount::ZERO, |pass| {
                pass.items_left(guard.pass_item_limit)
            }),
            incident_items_remaining: usage.items_left(guard.incident_item_limit),
            passes_remaining,
            pass_time_limit: nanoseconds(guard.pass_time_limit),
        }
    }

    fn exceeded(&self, work: Bytes, items: EntryCount) -> Option<ReasonDetail> {
        let pass_full: bool =
            self.pass_remaining == Bytes::ZERO || self.pass_items_remaining == EntryCount::ZERO;
        let incident_full: bool = self.incident_remaining == Bytes::ZERO
            || self.incident_items_remaining == EntryCount::ZERO;
        if work > self.batch_limit || items > self.batch_item_limit {
            Some(ReasonDetail::ExceedsBatchLimit)
        } else if pass_full || work > self.pass_remaining || items > self.pass_items_remaining {
            if self.passes_remaining == 0 {
                Some(ReasonDetail::PassCountExhausted)
            } else {
                Some(ReasonDetail::ExceedsPassLimit)
            }
        } else if incident_full
            || work > self.incident_remaining
            || items > self.incident_items_remaining
        {
            Some(ReasonDetail::ExceedsIncidentLimit)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirstBatch {
    pub selector: String,
    pub volume_id: Option<VolumeId>,
    pub admissible_now: bool,
    pub blocked_by: Vec<Explanation>,
    pub targets: Vec<TargetId>,
    pub work_bytes: Bytes,
    pub item_count: EntryCount,
    pub estimated_reclaimable_bytes: Option<Bytes>,
    pub allowance: DiskAllowance,
    pub rules_without_ceiling: Vec<RuleId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct CleanupPlan {
    pub decisions: Vec<CleanupDecision>,
    pub first_batches: Vec<FirstBatch>,
}

struct CleanupChecks<'a> {
    guard: &'a DiskGuard,
    global_paths: PathSet,
    disk_paths: PathSet,
}

impl CleanupChecks<'_> {
    fn class_protected(&self, class: ProtectedDataClass) -> bool {
        let exclusions = &self.guard.exclusions;
        match class {
            ProtectedDataClass::Archive => exclusions.protect_archives,
            ProtectedDataClass::Backup => exclusions.protect_backups,
            ProtectedDataClass::Database => exclusions.protect_databases,
            ProtectedDataClass::ModelWeights => exclusions.protect_model_weights,
        }
    }

    fn reasons(&self, candidate: &CleanupCandidate, volume_selected: bool) -> Vec<Explanation> {
        use DecisionReason as Reason;
        use ReasonDetail as Detail;
        let facts: &CleanupFacts = &candidate.facts;
        let mut reasons: Vec<Explanation> = Vec::new();
        let mut add = |reason: Reason, detail: Detail| {
            push_reason(&mut reasons, Explanation::new(reason, detail));
        };

        if facts.hard_protection == ProtectionFact::Protected {
            add(Reason::HardProtected, Detail::ProductProtection);
        }
        if facts
            .protected_classes
            .iter()
            .any(|class| self.class_protected(*class))
        {
            add(Reason::HardProtected, Detail::ProtectedDataClass);
        }
        if !self.guard.approved_rules.contains(&candidate.rule_id) {
            add(Reason::ActionNotGranted, Detail::RuleNotApproved);
        }
        match facts.rule_readiness {
            RuleReadiness::Ready => {}
            RuleReadiness::NotReady => add(Reason::RuleNotReady, Detail::RuleNotReady),
            RuleReadiness::VersionUnapproved => {
                add(Reason::RuleVersionUnapproved, Detail::RuleVersionUnapproved);
            }
        }
        if self.global_paths.overlaps(&candidate.path) || self.disk_paths.overlaps(&candidate.path)
        {
            add(Reason::UserExcluded, Detail::ExcludedPath);
        }
        match facts.owner {
            OwnerFact::RequestingUser | OwnerFact::Unknown => {}
            OwnerFact::OtherUser => add(Reason::TargetNotEligible, Detail::OtherUser),
        }
        if !volume_selected {
            add(Reason::TargetNotEligible, Detail::VolumeNotSelected);
        }
        if facts.activity == ActivityFact::Active {
            add(Reason::TargetNotEligible, Detail::TargetActive);
        }
        if self.global_paths.unresolved || self.disk_paths.unresolved {
            add(Reason::MetricUnavailable, Detail::HomeDirectoryUnknown);
        }
        if !is_canonical(&candidate.path) {
            add(Reason::MetricUnavailable, Detail::PathNotCanonical);
        }
        if facts.hard_protection == ProtectionFact::Unknown {
            add(Reason::MetricUnavailable, Detail::ProtectionUnknown);
        }
        if facts.owner == OwnerFact::Unknown {
            add(Reason::MetricUnavailable, Detail::OwnerUnknown);
        }
        if facts.activity == ActivityFact::Unknown {
            add(Reason::MetricUnavailable, Detail::ActivityUnknown);
        }
        if candidate.work_bytes.is_none() || candidate.item_count.is_none() {
            add(Reason::MetricUnavailable, Detail::WorkChargeUnknown);
        }
        if candidate.item_count == Some(EntryCount::ZERO) {
            add(Reason::TargetNotEligible, Detail::NoItems);
        }
        reasons
    }
}

fn rank_key<'a>(
    guard: &DiskGuard,
    candidate: &'a CleanupCandidate,
) -> (usize, RebuildCost, Reverse<Nanoseconds>, &'a str) {
    let priority: usize = guard
        .approved_rules
        .iter()
        .position(|rule| *rule == candidate.rule_id)
        .unwrap_or(usize::MAX);
    let inactive_for: Nanoseconds = match candidate.facts.activity {
        ActivityFact::Inactive { inactive_for } => inactive_for,
        ActivityFact::Active | ActivityFact::Unknown => Nanoseconds::ZERO,
    };
    (
        priority,
        candidate.facts.rebuild_cost,
        Reverse(inactive_for),
        candidate.target_id.as_str(),
    )
}

fn decision_for(candidate: &CleanupCandidate, reasons: Vec<Explanation>) -> CleanupDecision {
    CleanupDecision {
        target_id: candidate.target_id.clone(),
        rule_id: candidate.rule_id.clone(),
        volume_id: candidate.volume_id.clone(),
        decision: decision_of(&reasons),
        reasons,
        rank: None,
        in_first_batch: false,
        work_bytes: candidate.work_bytes,
        item_count: candidate.item_count,
        estimated_reclaimable_bytes: candidate.estimated_reclaimable_bytes,
    }
}

type Pool = (Option<usize>, Option<CapacityDomainKey>);

fn cleanup_checks<'a>(context: &EvaluationContext<'a>) -> CleanupChecks<'a> {
    let guard = context.config.disk_guard();
    CleanupChecks {
        guard,
        global_paths: PathSet::resolve(
            context.config.protections().excluded_paths.iter(),
            context.home_directory,
        ),
        disk_paths: PathSet::resolve(guard.exclusions.paths.iter(), context.home_directory),
    }
}

pub fn plan_scheduled_eviction(
    context: &EvaluationContext<'_>,
    evaluation: &DiskEvaluation,
    snapshot: &DiskSnapshot,
) -> Option<FirstBatch> {
    let guard = context.config.disk_guard();
    let schedule = guard.schedule.as_ref()?;
    let checks = cleanup_checks(context);
    if !context
        .authority_reasons(guard.enabled, context.grants.evict_regenerable_data)
        .is_empty()
        || !evaluation.next_state.incidents.is_empty()
        || evaluation.volumes.iter().any(|trigger| {
            !trigger.domain_verified
                || !trigger.evidence.usable
                || !matches!(trigger.state, TriggerState::Normal | TriggerState::Advisory)
        })
    {
        return None;
    }
    let mut allowance = DiskAllowance::of(guard, None, (Bytes::ZERO, EntryCount::ZERO));
    allowance.batch_limit = allowance.batch_limit.min(schedule.byte_limit);
    for trigger in &evaluation.volumes {
        let volume_id = trigger.volume_id.as_ref()?;
        let mut eligible = Vec::new();
        for candidate in &snapshot.candidates {
            let ActivityFact::Inactive { inactive_for } = candidate.facts.activity else {
                continue;
            };
            let Some((bytes, items)) = candidate.work_bytes.zip(candidate.item_count) else {
                continue;
            };
            let within_rule = snapshot.rule_allowances.iter().any(|rule| {
                rule.rule_id == candidate.rule_id
                    && bytes <= rule.remaining_bytes
                    && items <= rule.remaining_items
            });
            if candidate.volume_id == *volume_id
                && schedule.approved_rules.contains(&candidate.rule_id)
                && inactive_for >= schedule.quiet_period
                && allowance.exceeded(bytes, items).is_none()
                && within_rule
                && checks.reasons(candidate, true).is_empty()
            {
                eligible.push(candidate);
            }
        }
        eligible.sort_by_key(|candidate| rank_key(guard, candidate));
        let Some(first) = eligible.first().copied() else {
            continue;
        };
        eligible.retain(|candidate| candidate.rule_id == first.rule_id);
        let batch = fill_batch(
            trigger,
            BatchSource::Schedule {
                unit_limit: usize::try_from(schedule.unit_limit.get()).unwrap_or(usize::MAX),
            },
            &[],
            allowance,
            &eligible,
            &mut snapshot.rule_allowances.clone(),
            &mut Vec::new(),
        );
        if batch.admissible_now {
            return Some(batch);
        }
    }
    None
}

pub fn plan_cleanup(
    context: &EvaluationContext<'_>,
    evaluation: &DiskEvaluation,
    snapshot: &DiskSnapshot,
) -> CleanupPlan {
    let guard: &DiskGuard = context.config.disk_guard();
    let checks = cleanup_checks(context);
    let authority: Vec<Explanation> =
        context.authority_reasons(guard.enabled, context.grants.evict_regenerable_data);

    let mut plan: CleanupPlan = CleanupPlan::default();
    let mut rule_left: Vec<RuleAllowance> = snapshot.rule_allowances.clone();
    let mut placed: Vec<bool> = vec![false; snapshot.candidates.len()];
    let incidents: &[DiskIncident] = &evaluation.next_state.incidents;
    let mut planned: Vec<(Pool, (Bytes, EntryCount))> = Vec::new();
    for trigger in &evaluation.volumes {
        let index: Option<usize> = incident_index(
            incidents,
            trigger.volume_id.as_ref(),
            trigger.domain.as_ref(),
        );
        let incident: Option<&DiskIncident> = index.and_then(|index| incidents.get(index));
        let pool: Pool = (index, trigger.domain.clone().filter(|_| index.is_none()));
        let shared: bool = pool.0.is_some() || pool.1.is_some();
        let before: (Bytes, EntryCount) = planned
            .iter()
            .find(|(key, _)| shared && *key == pool)
            .map_or((Bytes::ZERO, EntryCount::ZERO), |(_, charge)| *charge);
        let allowance: DiskAllowance = DiskAllowance::of(guard, incident, before);
        let mut eligible: Vec<&CleanupCandidate> = Vec::new();
        for (index, candidate) in snapshot.candidates.iter().enumerate() {
            if placed[index] || trigger.volume_id.as_ref() != Some(&candidate.volume_id) {
                continue;
            }
            placed[index] = true;
            let reasons: Vec<Explanation> = checks.reasons(candidate, true);
            if reasons.is_empty() {
                eligible.push(candidate);
            } else {
                plan.decisions.push(decision_for(candidate, reasons));
            }
        }
        eligible.sort_by(|left, right| rank_key(guard, left).cmp(&rank_key(guard, right)));
        let batch: FirstBatch = fill_batch(
            trigger,
            BatchSource::Pressure,
            &authority,
            allowance,
            &eligible,
            &mut rule_left,
            &mut plan.decisions,
        );
        if shared {
            let charge: (Bytes, EntryCount) = (
                Bytes::new(before.0.get().saturating_add(batch.work_bytes.get())),
                EntryCount::new(before.1.get().saturating_add(batch.item_count.get())),
            );
            match planned.iter_mut().find(|(key, _)| *key == pool) {
                Some((_, total)) => *total = charge,
                None => planned.push((pool, charge)),
            }
        }
        plan.first_batches.push(batch);
    }
    for (index, candidate) in snapshot.candidates.iter().enumerate() {
        if !placed[index] {
            let reasons: Vec<Explanation> = checks.reasons(candidate, false);
            plan.decisions.push(decision_for(candidate, reasons));
        }
    }
    let ranked: usize = plan
        .decisions
        .iter()
        .filter(|decision| decision.rank.is_some())
        .count();
    plan.decisions
        .sort_by_key(|decision| decision.rank.is_none());
    plan.decisions[ranked..].sort_by(|left, right| left.target_id.cmp(&right.target_id));
    plan
}

fn exceeds_rule(rules: &[RuleAllowance], rule_id: &RuleId, work: Bytes, items: EntryCount) -> bool {
    rules
        .iter()
        .find(|rule| rule.rule_id == *rule_id)
        .is_some_and(|rule| work > rule.remaining_bytes || items > rule.remaining_items)
}

fn charge_rule(
    rules: &mut [RuleAllowance],
    candidate: &CleanupCandidate,
    (work, items): (Bytes, EntryCount),
    batch: &mut FirstBatch,
) {
    match rules
        .iter_mut()
        .find(|rule| rule.rule_id == candidate.rule_id)
    {
        Some(rule) => {
            rule.remaining_bytes = rule
                .remaining_bytes
                .checked_sub(work)
                .unwrap_or(Bytes::ZERO);
            rule.remaining_items = rule
                .remaining_items
                .checked_sub(items)
                .unwrap_or(EntryCount::ZERO);
        }
        None => {
            if !batch.rules_without_ceiling.contains(&candidate.rule_id) {
                batch.rules_without_ceiling.push(candidate.rule_id.clone());
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchSource {
    Pressure,
    Schedule { unit_limit: usize },
}

fn finish_batch(
    source: BatchSource,
    batch: &mut FirstBatch,
    trigger: &VolumeTrigger,
    authority: &[Explanation],
    budget_block: Option<Explanation>,
) {
    for reason in authority {
        push_reason(&mut batch.blocked_by, *reason);
    }
    if (source == BatchSource::Pressure && trigger.state != TriggerState::Ready)
        || !trigger.domain_verified
    {
        for reason in &trigger.reasons {
            push_reason(&mut batch.blocked_by, *reason);
        }
    }
    if batch.targets.is_empty() {
        if let Some(reason) = budget_block {
            push_reason(&mut batch.blocked_by, reason);
        }
        push_reason(
            &mut batch.blocked_by,
            Explanation::new(
                DecisionReason::TargetNotEligible,
                ReasonDetail::NoEligibleCandidate,
            ),
        );
    }
    if !batch.rules_without_ceiling.is_empty() {
        push_reason(
            &mut batch.blocked_by,
            Explanation::new(
                DecisionReason::MetricUnavailable,
                ReasonDetail::RuleCeilingNotEvaluated,
            ),
        );
    }
    batch.admissible_now = batch.blocked_by.is_empty();
}

fn fill_batch(
    trigger: &VolumeTrigger,
    source: BatchSource,
    authority: &[Explanation],
    allowance: DiskAllowance,
    ranked: &[&CleanupCandidate],
    rule_left: &mut [RuleAllowance],
    decisions: &mut Vec<CleanupDecision>,
) -> FirstBatch {
    let mut batch: FirstBatch = FirstBatch {
        selector: trigger.selector.clone(),
        volume_id: trigger.volume_id.clone(),
        admissible_now: false,
        blocked_by: Vec::new(),
        targets: Vec::new(),
        work_bytes: Bytes::ZERO,
        item_count: EntryCount::ZERO,
        estimated_reclaimable_bytes: Some(Bytes::ZERO),
        allowance,
        rules_without_ceiling: Vec::new(),
    };
    let mut bytes_left: Bytes = allowance
        .batch_limit
        .min(allowance.pass_remaining)
        .min(allowance.incident_remaining);
    let mut items_left: EntryCount = allowance
        .batch_item_limit
        .min(allowance.pass_items_remaining)
        .min(allowance.incident_items_remaining);
    let mut rank: u32 = 0;
    let mut budget_block: Option<Explanation> = None;
    let mut oversized = None;
    for candidate in ranked {
        if let BatchSource::Schedule { unit_limit } = source
            && batch.targets.len() >= unit_limit
        {
            break;
        }
        rank = rank.saturating_add(1);
        let mut decision: CleanupDecision = decision_for(candidate, Vec::new());
        decision.rank = Some(rank);
        let (Some(work), Some(items)) = (candidate.work_bytes, candidate.item_count) else {
            decisions.push(decision);
            continue;
        };
        if let Some(detail) = allowance.exceeded(work, items) {
            let (block, reason) = if detail == ReasonDetail::ExceedsBatchLimit {
                (&mut oversized, DecisionReason::TargetNotEligible)
            } else {
                (&mut budget_block, DecisionReason::BudgetExhausted)
            };
            let reason = Explanation::new(reason, detail);
            block.get_or_insert(reason);
            decision.reasons = vec![reason];
            decision.decision = CandidateDecision::Skipped;
        } else if bytes_left == Bytes::ZERO || items_left == EntryCount::ZERO {
            decision.reasons = vec![Explanation::new(
                DecisionReason::BudgetExhausted,
                ReasonDetail::BatchFull,
            )];
            decision.decision = CandidateDecision::Skipped;
        } else if exceeds_rule(rule_left, &candidate.rule_id, work, items) {
            let reason: Explanation = Explanation::new(
                DecisionReason::BudgetExhausted,
                ReasonDetail::ExceedsRuleLimit,
            );
            budget_block.get_or_insert(reason);
            decision.reasons = vec![reason];
            decision.decision = CandidateDecision::Skipped;
        } else if let (Some(bytes_after), Some(items_after), Some(work_sum), Some(item_sum)) = (
            bytes_left.checked_sub(work),
            items_left.checked_sub(items),
            batch.work_bytes.checked_add(work),
            batch.item_count.checked_add(items),
        ) {
            bytes_left = bytes_after;
            items_left = items_after;
            charge_rule(rule_left, candidate, (work, items), &mut batch);
            batch.work_bytes = work_sum;
            batch.item_count = item_sum;
            batch.targets.push(candidate.target_id.clone());
            batch.estimated_reclaimable_bytes = batch
                .estimated_reclaimable_bytes
                .zip(candidate.estimated_reclaimable_bytes)
                .and_then(|(sum, estimate)| sum.checked_add(estimate));
            decision.in_first_batch = true;
        } else {
            decision.reasons = vec![Explanation::new(
                DecisionReason::BudgetExhausted,
                ReasonDetail::BatchFull,
            )];
            decision.decision = CandidateDecision::Skipped;
        }
        decisions.push(decision);
    }

    finish_batch(
        source,
        &mut batch,
        trigger,
        authority,
        budget_block.or(oversized),
    );
    batch
}
