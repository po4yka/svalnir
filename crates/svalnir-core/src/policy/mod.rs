mod control;
mod describe;
mod disk;
mod evidence;
mod file_protection;
mod memory;
mod protection;
mod reason;
mod simulate;
#[cfg(test)]
mod tests;
mod window;

pub use control::{
    AssumedGrants, CandidateDecision, ControllerSummary, Cooldown, CooldownCause, CooldownStatus,
    EvaluationContext, GrantBasis, MAX_APPLICATION_CANDIDATES, MAX_CANDIDATE_PROCESSES,
    MAX_CLEANUP_CANDIDATES, MAX_COOLDOWNS, MAX_CORROBORATING, MAX_REVISION_LABEL_BYTES,
    MAX_VOLUMES, PolicyId, PolicyInputError, ProtectionFact, TriggerState, controller_summary,
};
pub use describe::{
    AgentTimingView, AppBudgetView, DESCRIPTION_NOTE, DiskGuardView, MemoryGuardView,
    PolicyDescription, PolicyListEntry, PolicySettings, ProtectionsView, list_policies,
    show_policy,
};
pub use disk::{
    ActivityFact, CapacityDomainKey, CapacityLevel, CapacityOverview, CleanupCandidate,
    CleanupDecision, CleanupFacts, CleanupPlan, DiskAllowance, DiskEvaluation, DiskGuardState,
    DiskIncident, DiskSnapshot, DiskVolumeState, DomainCapacity, FirstBatch, OwnerFact,
    ProtectedDataClass, RebuildCost, RuleAllowance, RuleReadiness, VolumeEvidence, VolumeTrigger,
    WorkUsage, evaluate_disk_guard, plan_cleanup, plan_scheduled_eviction,
};
pub use evidence::{
    CORROBORATING_MEMORY_METRICS, CorroboratingEvidence, EvaluationClock, EvidenceProblem,
    EvidenceReport,
};
pub use file_protection::{
    FileProtectionContext, VIRTUAL_MEMORY_DIRECTORIES, file_hard_protection, paths_overlap,
};
pub use memory::{
    AdmissionTrigger, ApplicationCandidate, ApplicationCooldown, ApplicationDecision,
    ApplicationKind, BudgetState, BudgetTrigger, ConfiguredProtectionMatch, ConfiguredProtections,
    FirstIntervention, FootprintLevel, ForceEscalation, ForegroundStatus, GlobalPressureTrigger,
    InterventionPlan, InventoryEvidence, MemoryEvaluation, MemoryGuardState, MemoryIncident,
    MemorySnapshot, SessionProcessCandidate, configured_protections, evaluate_memory_guard,
    plan_intervention,
};
pub use protection::{
    CONTROL_PLANE_BUNDLE_IDENTIFIER, CONTROL_PLANE_EXECUTABLES, ControlPlaneProcess,
    HardProtectionEntry, HardProtectionExplanation, LOCAL_DIRECTORY, LeftoverLimit,
    ProtectionContext, ProtectionMember, ProtectionUnknownCause, SESSION_BUNDLE_IDENTIFIERS,
    SYSTEM_DIRECTORIES, explain_hard_protection, explain_process_target_protection,
    hard_protection, process_target_protection,
};
pub use reason::{DecisionReason, Explanation, ReasonDetail};
pub use simulate::{
    CandidateReport, FirstAction, PolicyState, RevisionLabel, RevisionSource, SIMULATION_STATEMENT,
    SimulationInput, SimulationReport, SnapshotStamp, TriggerReport, simulate,
};
pub use window::{
    ContinuityGeneration, OpenWindow, QualificationWindow, QualifyingSample, ResetCause,
    WindowBinding, WindowEvidence, WindowReport, WindowStep, WindowTransition, advance,
};
