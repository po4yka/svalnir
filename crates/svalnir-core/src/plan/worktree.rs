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

#[derive(Debug, Clone)]
pub struct WorktreeTarget {
    pub target_id: TargetId,
    pub step_id: StepId,
    pub binding: FileBinding,
}

#[derive(Debug, Clone)]
pub struct WorktreePlanRequest<'a> {
    pub worktree: &'a WorktreeBinding,
    pub directory: Option<WorktreeTarget>,
    pub record: WorktreeTarget,
    pub execution_deadline: Nanoseconds,
    pub verification_window: Nanoseconds,
}

fn bound_path(binding: &FileBinding) -> Option<LosslessPath> {
    let mut bytes: Vec<u8> = binding.root_path.as_bytes().to_vec();
    bytes.push(b'/');
    bytes.extend_from_slice(binding.relative_entry.as_bytes());
    LosslessPath::from_bytes(bytes).ok()
}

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
