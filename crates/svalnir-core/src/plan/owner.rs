use super::context::{
    PlanBatch, PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate,
    TargetPreview,
};
use super::mode::PlanMode;
use super::paths::PathSet;
use super::reason::{Omission, OmissionReason, push_reason};
use crate::action::{
    ActionClass, Escalation, ExecutorRole, OwnerOperationBinding, Plan, PlanLimits, PlanTarget,
    PlannedStep, TargetBinding, WorkCharge,
};
use crate::id::{StepId, TargetId};
use crate::policy::ProtectionFact;
use crate::quantity::Nanoseconds;
use crate::rule::{Rule, RuleMode, RuleRefusal};

#[derive(Debug, Clone)]
pub struct OwnerPlanRequest<'a> {
    pub target_id: TargetId,
    pub step_id: StepId,
    pub binding: &'a OwnerOperationBinding,
    pub rule: Result<&'a Rule, RuleRefusal>,
    pub protection: ProtectionFact,
    pub verification_window: Nanoseconds,
}

fn omissions(
    context: &PlanContext<'_>,
    request: &OwnerPlanRequest<'_>,
    rule: &Rule,
) -> Vec<OmissionReason> {
    let binding: &OwnerOperationBinding = request.binding;
    let mut reasons: Vec<OmissionReason> = Vec::new();
    match request.protection {
        ProtectionFact::NotProtected => {}
        ProtectionFact::Protected => push_reason(&mut reasons, OmissionReason::HardProtected),
        ProtectionFact::Unknown => push_reason(&mut reasons, OmissionReason::ProtectionUnknown),
    }
    let excluded: PathSet = PathSet::resolve(
        context.protections.excluded_paths.iter(),
        context.home_directory,
    );
    if excluded.unresolved {
        push_reason(&mut reasons, OmissionReason::HomeDirectoryUnknown);
    }
    if excluded.overlaps(&binding.root_path) {
        push_reason(&mut reasons, OmissionReason::ExcludedPath);
    }
    if binding.owner != context.principal.uid {
        push_reason(&mut reasons, OmissionReason::OtherUser);
    }
    if !rule
        .layouts
        .iter()
        .any(|support| support.layout == binding.layout)
    {
        push_reason(&mut reasons, OmissionReason::LayoutNotSupported);
    } else if rule
        .permits(&binding.layout, &RuleMode::ManualEviction)
        .is_err()
    {
        push_reason(&mut reasons, OmissionReason::ModeNotValidated);
    }
    if binding.charge.items.get() == 0 {
        push_reason(&mut reasons, OmissionReason::NoItems);
    }
    if !binding.charge.fits_in(&rule.budget.per_pass) {
        push_reason(&mut reasons, OmissionReason::ExceedsPlanLimit);
    }
    reasons
}

pub fn build_owner_plan(
    context: &PlanContext<'_>,
    request: &OwnerPlanRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    let rule: &Rule = request.rule.map_err(PlanBuildError::Rule)?;
    let binding: &OwnerOperationBinding = request.binding;
    if rule.reference != binding.rule {
        return Err(PlanBuildError::Rule(RuleRefusal::UnknownRevision));
    }
    if !matches!(rule.executor, ExecutorRole::User) {
        return Err(PlanBuildError::UnsupportedExecutor);
    }
    context.validity()?;
    context.canonical_authority()?;
    let execution_deadline: Nanoseconds = binding
        .command_deadline
        .checked_add(request.verification_window)
        .ok_or(PlanBuildError::Limits)?;
    if request.verification_window == Nanoseconds::ZERO
        || binding.command_deadline >= context.lifetime
    {
        return Err(PlanBuildError::Limits);
    }
    let estimate: SizeEstimate = SizeEstimate {
        logical_bytes: None,
        allocated_bytes: Some(binding.measured.allocated_bytes),
        estimated_reclaimable_bytes: None,
    };
    let reasons: Vec<OmissionReason> = omissions(context, request, rule);
    let mode: PlanMode = PlanMode::Owner(binding.operation);
    if !reasons.is_empty() {
        return Ok(PlanOutcome {
            mode,
            plan: None,
            preview: PlanPreview {
                targets: Vec::new(),
                batches: Vec::new(),
                omitted: vec![Omission {
                    target_id: request.target_id.clone(),
                    path: Some(binding.root_path.clone()),
                    reasons,
                    charge: Some(binding.charge),
                    estimate,
                }],
                preset: None,
            },
        });
    }
    let charge: WorkCharge = binding.charge;
    let plan: Plan = context.seal(PlanParts {
        targets: vec![PlanTarget {
            target_id: request.target_id.clone(),
            binding: TargetBinding::OwnerOperation(Box::new(binding.clone())),
        }],
        steps: vec![PlannedStep {
            step_id: request.step_id.clone(),
            action_class: ActionClass::RunOwnerOperation,
            target_id: request.target_id.clone(),
        }],
        limits: PlanLimits {
            work: Some(charge),
            execution_deadline,
            grace: None,
            verification_window: request.verification_window,
            escalation: Escalation::None,
        },
    })?;
    Ok(PlanOutcome {
        mode,
        plan: Some(plan),
        preview: PlanPreview {
            targets: vec![TargetPreview {
                target_id: request.target_id.clone(),
                path: Some(binding.root_path.clone()),
                estimate,
            }],
            batches: vec![PlanBatch {
                steps: vec![request.step_id.clone()],
                charge,
            }],
            omitted: Vec::new(),
            preset: None,
        },
    })
}
