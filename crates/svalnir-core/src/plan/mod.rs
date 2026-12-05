mod apply;
mod cleanup;
mod context;
mod explain;
mod mode;
mod owner;
mod paths;
mod protections;
mod reason;
mod stop;
#[cfg(test)]
mod tests;
mod uninstall;
mod worktree;

pub use crate::action::MAX_LEFTOVER_TARGETS;
pub use apply::{
    ApplyRefusal, ApprovalMismatch, BoundRevisions, CurrentRevisions, ExpiryCause, RevisionChange,
    bound_revisions, check_apply, check_approval, check_expiry, check_revisions,
};
pub use cleanup::{
    BatchError, CleanupEntry, CleanupLimits, CleanupRequest, DuplicateSelection,
    MAX_SELECTED_ENTRIES, ModeSelection, RuleEvidence, SelectionPreset, build_cleanup_plan,
    build_duplicate_plan, split_batches,
};
pub use context::{
    AutomaticSeal, PlanBatch, PlanBuildError, PlanContext, PlanOutcome, PlanPreview, SizeEstimate,
    TargetPreview, manual_plan_lifetime,
};
pub use explain::{
    Consequence, ESTIMATE_STATEMENT, ExpiryView, MemberView, PlanExplanation, PlanSummary,
    TargetExplanation, Totals, explain,
};
pub use mode::{CleanupMode, PlanMode, StopKind, mode_of};
pub use owner::{OwnerPlanRequest, build_owner_plan};
pub use protections::{
    ExcludedPaths, ProcessProtection, executable_protections, process_protection,
};
pub use reason::{Omission, OmissionReason};
pub use stop::{
    IdleSessionStopRequest, LeftoverStopRequest, LeftoverTarget, SessionEndRequest,
    SessionEndTarget, StopLimits, StopRequest, StopStepIds, StopStrategy,
    build_idle_session_stop_plan, build_leftover_stop_plan, build_session_end_plan,
    build_stop_plan,
};
pub use uninstall::{UninstallPlanRequest, UninstallTarget, build_uninstall_plan};
pub use worktree::{WorktreePlanRequest, WorktreeTarget, build_worktree_plan};
