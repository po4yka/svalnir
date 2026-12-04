use serde::{Deserialize, Serialize};

use super::control::{
    AssumedGrants, ControllerSummary, EvaluationContext, MAX_REVISION_LABEL_BYTES, PolicyId,
    PolicyInputError, TriggerState, controller_summary,
};
use super::disk::{
    CapacityOverview, CleanupDecision, CleanupPlan, DiskEvaluation, DiskGuardState, DiskSnapshot,
    FirstBatch, VolumeTrigger, evaluate_disk_guard, plan_cleanup,
};
use super::evidence::EvaluationClock;
use super::memory::{
    ApplicationDecision, BudgetTrigger, FirstIntervention, GlobalPressureTrigger, InterventionPlan,
    MemoryEvaluation, MemoryGuardState, MemorySnapshot, evaluate_memory_guard, plan_intervention,
};
use crate::time::WallTime;

pub const SIMULATION_STATEMENT: &str = "This report is a statement about this snapshot only. \
     It reserves no budget, requests no permission, and does not authorize a later operation. \
     A later operation can find different files, processes, capacity, and pressure.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionSource {
    Effective,
    Proposed,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct RevisionLabel {
    source: RevisionSource,
    label: String,
}

impl RevisionLabel {
    pub fn new(source: RevisionSource, label: impl Into<String>) -> Result<Self, PolicyInputError> {
        let label: String = label.into();
        if label.is_empty()
            || label.len() > MAX_REVISION_LABEL_BYTES
            || label.chars().any(char::is_control)
        {
            return Err(PolicyInputError::InvalidRevisionLabel);
        }
        Ok(Self { source, label })
    }

    pub const fn source(&self) -> RevisionSource {
        self.source
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct PolicyState {
    pub disk: DiskGuardState,
    pub memory: MemoryGuardState,
}

#[derive(Debug, Clone, Copy)]
pub struct SimulationInput<'a> {
    pub policy: PolicyId,
    pub revision: &'a RevisionLabel,
    pub context: EvaluationContext<'a>,
    pub snapshot_time: WallTime,
    pub state: &'a PolicyState,
    pub disk: &'a DiskSnapshot,
    pub memory: &'a MemorySnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotStamp {
    pub captured_at: WallTime,
    pub clock: EvaluationClock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerReport {
    DiskCapacity(VolumeTrigger),
    GlobalPressure(GlobalPressureTrigger),
    ApplicationBudget(BudgetTrigger),
}

impl TriggerReport {
    pub const fn state(&self) -> TriggerState {
        match self {
            Self::DiskCapacity(trigger) => trigger.state,
            Self::GlobalPressure(trigger) => trigger.state,
            Self::ApplicationBudget(trigger) => trigger.state,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "a report has one kind of candidate, and a box adds an allocation for each one"
)]
pub enum CandidateReport {
    Cleanup(CleanupDecision),
    Application(ApplicationDecision),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FirstAction {
    CleanupBatch(FirstBatch),
    ApplicationExit(FirstIntervention),
}

impl FirstAction {
    pub const fn admissible_now(&self) -> bool {
        match self {
            Self::CleanupBatch(batch) => batch.admissible_now,
            Self::ApplicationExit(intervention) => intervention.admissible_now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimulationReport {
    pub policy: PolicyId,
    pub revision: RevisionLabel,
    pub schema_version: u32,
    pub template_revision: u32,
    pub profile: &'static str,
    pub enabled: bool,
    pub snapshot: SnapshotStamp,
    pub assumed_grants: AssumedGrants,
    pub summary: ControllerSummary,
    pub triggers: Vec<TriggerReport>,
    pub candidates: Vec<CandidateReport>,
    pub first_actions: Vec<FirstAction>,
    pub capacity: Option<CapacityOverview>,
    pub statement: &'static str,
}

pub fn simulate(input: &SimulationInput<'_>) -> Result<SimulationReport, PolicyInputError> {
    let context: &EvaluationContext<'_> = &input.context;
    let config = context.config;
    let (enabled, granted): (bool, bool) = match input.policy {
        PolicyId::DiskGuard => (
            config.disk_guard().enabled,
            context.grants.evict_regenerable_data,
        ),
        PolicyId::MemoryGuard => (
            config.memory_guard().enabled,
            context.grants.request_application_exit,
        ),
    };
    let mut capacity: Option<CapacityOverview> = None;
    let (triggers, candidates, first_actions): (
        Vec<TriggerReport>,
        Vec<CandidateReport>,
        Vec<FirstAction>,
    ) = match input.policy {
        PolicyId::DiskGuard => {
            let evaluation: DiskEvaluation =
                evaluate_disk_guard(context, &input.state.disk, input.disk)?;
            let plan: CleanupPlan = plan_cleanup(context, &evaluation, input.disk);
            capacity = Some(evaluation.capacity);
            (
                evaluation
                    .volumes
                    .into_iter()
                    .map(TriggerReport::DiskCapacity)
                    .collect(),
                plan.decisions
                    .into_iter()
                    .map(CandidateReport::Cleanup)
                    .collect(),
                plan.first_batches
                    .into_iter()
                    .map(FirstAction::CleanupBatch)
                    .collect(),
            )
        }
        PolicyId::MemoryGuard => {
            let evaluation: MemoryEvaluation =
                evaluate_memory_guard(context, &input.state.memory, input.memory)?;
            let plan: InterventionPlan = plan_intervention(context, &evaluation, input.memory);
            let mut triggers: Vec<TriggerReport> =
                vec![TriggerReport::GlobalPressure(evaluation.global)];
            triggers.extend(
                evaluation
                    .budgets
                    .into_iter()
                    .map(TriggerReport::ApplicationBudget),
            );
            (
                triggers,
                plan.decisions
                    .into_iter()
                    .map(CandidateReport::Application)
                    .collect(),
                vec![FirstAction::ApplicationExit(plan.first)],
            )
        }
    };
    let states: Vec<TriggerState> = triggers.iter().map(TriggerReport::state).collect();
    let permitted: bool = context.authority_reasons(enabled, granted).is_empty();
    Ok(SimulationReport {
        policy: input.policy,
        revision: input.revision.clone(),
        schema_version: config.schema_version(),
        template_revision: config.template_revision(),
        profile: config.agent().profile.as_str(),
        enabled,
        snapshot: SnapshotStamp {
            captured_at: input.snapshot_time,
            clock: context.clock.clone(),
        },
        assumed_grants: context.grants,
        summary: controller_summary(&states, permitted),
        triggers,
        candidates,
        first_actions,
        capacity,
        statement: SIMULATION_STATEMENT,
    })
}
