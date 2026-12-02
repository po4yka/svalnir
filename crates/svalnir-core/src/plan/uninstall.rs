//! The builder of the uninstall plan of one application
//! (`docs/ACTION_CONTRACTS.md` section 7, "Uninstall plan of one
//! application"; backlog task `APP-05`).
//!
//! The caller read the application inventory, refused each application and
//! entry that the specification refuses, and bound the targets. This
//! builder makes the targets and the steps in the given sequence (the
//! bundle first) and seals the uninstall binding with them. It reads no
//! file.

use super::context::{
    PlanBatch, PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate,
    TargetPreview,
};
use super::mode::{CleanupMode, PlanMode};
use crate::action::{
    ActionClass, Escalation, FileBinding, Plan, PlanLimits, PlanTarget, PlannedStep, TargetBinding,
    UninstallBinding, WorkCharge,
};
use crate::file::LosslessPath;
use crate::id::{StepId, TargetId};
use crate::quantity::Nanoseconds;

/// One target of an uninstall plan.
#[derive(Debug, Clone)]
pub struct UninstallTarget {
    /// The identity of the target.
    pub target_id: TargetId,
    /// The identity of its one step.
    pub step_id: StepId,
    /// The binding: the entry below the directory that contains it.
    pub binding: FileBinding,
    /// The measured sizes, for display. A move to the Trash reclaims
    /// nothing, so the reclaim estimate is `None`.
    pub estimate: SizeEstimate,
}

/// The inputs of [`build_uninstall_plan`].
#[derive(Debug, Clone)]
pub struct UninstallPlanRequest<'a> {
    /// The sealed evidence of the application.
    pub uninstall: &'a UninstallBinding,
    /// The targets: the bundle first, then the selected data entries.
    pub targets: Vec<UninstallTarget>,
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

/// Builds the manual `MoveToTrash` plan of one application, with the
/// targets in the given sequence and the uninstall binding sealed.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] when a value of the plan does not agree:
/// no target, limits that do not agree, or a binding that the check of the
/// foundation refuses ([`PlanBuildError::Plan`]).
pub fn build_uninstall_plan(
    context: &PlanContext<'_>,
    request: &UninstallPlanRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    if request.execution_deadline == Nanoseconds::ZERO
        || request.verification_window == Nanoseconds::ZERO
        || request.verification_window > request.execution_deadline
        || request.targets.is_empty()
    {
        return Err(PlanBuildError::Limits);
    }
    let mut total: WorkCharge = WorkCharge::ZERO;
    let mut targets: Vec<PlanTarget> = Vec::new();
    let mut steps: Vec<PlannedStep> = Vec::new();
    let mut previews: Vec<TargetPreview> = Vec::new();
    for target in &request.targets {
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
            estimate: SizeEstimate {
                estimated_reclaimable_bytes: None,
                ..target.estimate
            },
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
    let plan: Plan = context.seal_with_uninstall(parts, request.uninstall.clone())?;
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
