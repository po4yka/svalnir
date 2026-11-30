//! The builder of the plan that moves one linked Git worktree to the Trash
//! (`docs/CLEANUP_RULES.md` section 12, `git.linked-worktree`, "Removal
//! mode"; `docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`).
//!
//! The caller inspected the worktree and bound its targets. This builder
//! makes the targets and the steps in the fixed sequence (the directory,
//! then the record) and seals the worktree binding with them. It reads no
//! file and runs no Git command.

use super::context::{
    PlanBatch, PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate,
    TargetPreview,
};
use super::mode::{CleanupMode, PlanMode};
use crate::action::{
    ActionClass, Escalation, FileBinding, Plan, PlanLimits, PlanTarget, PlannedStep, TargetBinding,
    WorkCharge, WorktreeBinding,
};
use crate::file::LosslessPath;
use crate::id::{StepId, TargetId};
use crate::quantity::Nanoseconds;

/// One target of a worktree plan: its identities and its file binding.
#[derive(Debug, Clone)]
pub struct WorktreeTarget {
    /// The identity of the target.
    pub target_id: TargetId,
    /// The identity of its one step.
    pub step_id: StepId,
    /// The binding: the directory of the worktree below the directory that
    /// contains it, or the record below `.git/worktrees`.
    pub binding: FileBinding,
}

/// The inputs of [`build_worktree_plan`].
#[derive(Debug, Clone)]
pub struct WorktreePlanRequest<'a> {
    /// The sealed evidence of the worktree.
    pub worktree: &'a WorktreeBinding,
    /// The target of the directory, for a worktree whose directory is
    /// present.
    pub directory: Option<WorktreeTarget>,
    /// The target of the record.
    pub record: WorktreeTarget,
    /// The time that the execution can use after admission.
    pub execution_deadline: Nanoseconds,
    /// The time for which the outcome of one step is observed.
    pub verification_window: Nanoseconds,
}

/// The absolute path of a file binding: its root path and its entry.
fn bound_path(binding: &FileBinding) -> Option<LosslessPath> {
    let mut bytes: Vec<u8> = binding.root_path.as_bytes().to_vec();
    bytes.push(b'/');
    bytes.extend_from_slice(binding.relative_entry.as_bytes());
    LosslessPath::from_bytes(bytes).ok()
}

/// Builds the manual `MoveToTrash` plan of one linked worktree, with the
/// targets in the fixed sequence and the worktree binding sealed.
///
/// A move to the Trash is not reclaimed capacity, so each target has no
/// estimate of reclaimable bytes.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] when a value of the plan does not agree:
/// the check of the foundation refuses a binding that is not one of a plan
/// ([`PlanBuildError::Plan`]).
pub fn build_worktree_plan(
    context: &PlanContext<'_>,
    request: &WorktreePlanRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    if request.execution_deadline == Nanoseconds::ZERO
        || request.verification_window == Nanoseconds::ZERO
        || request.verification_window > request.execution_deadline
    {
        return Err(PlanBuildError::Limits);
    }
    let sequence: Vec<&WorktreeTarget> = request
        .directory
        .iter()
        .chain(std::iter::once(&request.record))
        .collect();
    let mut total: WorkCharge = WorkCharge::ZERO;
    let mut targets: Vec<PlanTarget> = Vec::new();
    let mut steps: Vec<PlannedStep> = Vec::new();
    let mut previews: Vec<TargetPreview> = Vec::new();
    for target in &sequence {
        total = total
            .checked_add(target.binding.charge)
            .ok_or(PlanBuildError::Limits)?;
        targets.push(PlanTarget {
            target_id: target.target_id.clone(),
            binding: TargetBinding::File(target.binding.clone()),
        });
        steps.push(PlannedStep {
            step_id: target.step_id.clone(),
            action_class: ActionClass::MoveToTrash,
            target_id: target.target_id.clone(),
        });
        previews.push(TargetPreview {
            target_id: target.target_id.clone(),
            path: bound_path(&target.binding),
            estimate: SizeEstimate::default(),
        });
    }
    let parts: PlanParts = PlanParts {
        targets,
        steps: steps.clone(),
        limits: PlanLimits {
            work: Some(total),
            execution_deadline: request.execution_deadline,
            grace: None,
            verification_window: request.verification_window,
            escalation: Escalation::None,
        },
    };
    let plan: Plan = context.seal_with_worktree(parts, request.worktree.clone())?;
    Ok(PlanOutcome {
        mode: PlanMode::Cleanup(CleanupMode::Trash),
        plan: Some(plan),
        preview: PlanPreview {
            targets: previews,
            batches: vec![PlanBatch {
                steps: steps.into_iter().map(|step| step.step_id).collect(),
                charge: total,
            }],
            omitted: Vec::new(),
            preset: None,
        },
    })
}
