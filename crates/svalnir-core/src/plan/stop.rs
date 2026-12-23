use super::context::{
    AutomaticSeal, PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate,
    TargetPreview,
};
use super::mode::{PlanMode, StopKind};
use super::protections::{ProcessProtection, process_protection};
use super::reason::{Omission, OmissionReason, push_reason};
use std::collections::BTreeSet;

use crate::action::{
    ActionClass, ApplicationBinding, CandidateBindingError, MAX_LEFTOVER_TARGETS, Plan, PlanError,
    PlanLimits, PlanTarget, PlannedStep, ProcessBinding, TargetBinding, TriggerClass,
};
use crate::id::{StepId, TargetId};
use crate::policy::{
    ApplicationCandidate, LeftoverLimit, ProtectionContext, ProtectionFact, hard_protection,
    process_target_protection,
};
use crate::process::{ProcessAssociation, ProcessIdentity};
use crate::quantity::Nanoseconds;
use crate::session::SessionFacts;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopStrategy {
    Graceful,
    ForceAfterGrace { grace: Nanoseconds },
    ImmediateForce,
}

impl StopStrategy {
    pub const fn kind(&self) -> StopKind {
        match self {
            Self::Graceful => StopKind::Graceful,
            Self::ForceAfterGrace { .. } => StopKind::ForceAfterGrace,
            Self::ImmediateForce => StopKind::ImmediateForce,
        }
    }

    pub const fn grace(&self) -> Option<Nanoseconds> {
        match self {
            Self::ForceAfterGrace { grace } => Some(*grace),
            Self::Graceful | Self::ImmediateForce => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StopLimits {
    pub execution_deadline: Nanoseconds,
    pub verification_window: Nanoseconds,
    pub max_grace: Nanoseconds,
    pub max_verification_window: Nanoseconds,
    pub max_execution_deadline: Nanoseconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StopStepIds {
    pub graceful: StepId,
    pub force: StepId,
}

#[derive(Debug, Clone)]
pub struct StopRequest<'a> {
    pub target_id: TargetId,
    pub candidate: &'a ApplicationCandidate,
    pub protection: &'a ProtectionContext<'a>,
    pub strategy: StopStrategy,
    pub steps: StopStepIds,
    pub limits: StopLimits,
}

fn check_limits(request: &StopRequest<'_>, lifetime: Nanoseconds) -> Result<(), PlanBuildError> {
    check_durations(request.strategy, &request.limits, lifetime)
}

fn check_durations(
    strategy: StopStrategy,
    limits: &StopLimits,
    lifetime: Nanoseconds,
) -> Result<(), PlanBuildError> {
    let zero: Nanoseconds = Nanoseconds::ZERO;
    let window: Nanoseconds = limits.verification_window;
    if limits.execution_deadline == zero
        || window == zero
        || limits.execution_deadline > limits.max_execution_deadline
        || window > limits.max_verification_window
    {
        return Err(PlanBuildError::Limits);
    }
    let needed: Option<Nanoseconds> = match strategy {
        StopStrategy::Graceful | StopStrategy::ImmediateForce => Some(window),
        StopStrategy::ForceAfterGrace { grace } => {
            if grace == zero || grace > limits.max_grace || grace >= lifetime {
                return Err(PlanBuildError::Limits);
            }
            grace
                .checked_add(window)
                .and_then(|sum| sum.checked_add(window))
        }
    };
    match needed {
        Some(needed) if needed <= limits.execution_deadline => Ok(()),
        _ => Err(PlanBuildError::Limits),
    }
}

fn target_reasons(
    context: &PlanContext<'_>,
    request: &StopRequest<'_>,
    binding: &Result<TargetBinding, CandidateBindingError>,
) -> Vec<OmissionReason> {
    use OmissionReason as Reason;
    let candidate: &ApplicationCandidate = request.candidate;
    let protections = context.protections;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |reason: Reason| push_reason(&mut reasons, reason);

    let recorded: ProtectionFact = candidate.hard_protection;
    let current: ProtectionFact = hard_protection(&candidate.processes, request.protection);
    let is_protected: bool = recorded == ProtectionFact::Protected
        || current == ProtectionFact::Protected
        || matches!(binding, Err(CandidateBindingError::Protected));
    if is_protected {
        add(Reason::HardProtected);
    }
    let user: ProcessProtection =
        process_protection(protections, context.home_directory, &candidate.processes);
    if user.bundle_id {
        add(Reason::ProtectedBundleId);
    }
    if user.executable_path {
        add(Reason::ProtectedExecutablePath);
    }
    if candidate
        .processes
        .iter()
        .any(|process| process.uid != context.principal.uid)
    {
        add(Reason::OtherUser);
    }

    let other_boot: bool = candidate
        .processes
        .iter()
        .any(|process| process.boot_id != context.clock.boot_id);
    if matches!(binding, Err(CandidateBindingError::Membership)) || other_boot {
        add(Reason::MembershipNotVerified);
    }
    let individual = matches!(candidate.processes.as_slice(), [member]
        if crate::process::individual_membership(&member.generation_id)
            .is_ok_and(|membership| membership == candidate.membership_snapshot));
    if request.strategy != StopStrategy::ImmediateForce
        && !individual
        && !candidate.processes.is_empty()
        && candidate.processes.iter().all(|member| {
            matches!(
                member.association,
                ProcessAssociation::Application {
                    attribution: crate::process::AttributionMethod::ResponsibleProcess,
                    ..
                }
            )
        })
    {
        add(Reason::ApplicationRequestUnavailable);
    }
    if user.home_unresolved {
        add(Reason::HomeDirectoryUnknown);
    }
    if user.path_not_canonical {
        add(Reason::PathNotCanonical);
    }
    let is_unknown: bool = recorded == ProtectionFact::Unknown
        || current == ProtectionFact::Unknown
        || matches!(binding, Err(CandidateBindingError::ProtectionUnknown));
    if is_unknown {
        add(Reason::ProtectionUnknown);
    }
    if user.executable_unknown {
        add(Reason::ExecutableUnknown);
    }
    reasons
}

fn binding_of(candidate: &ApplicationCandidate) -> Result<TargetBinding, CandidateBindingError> {
    let [process] = candidate.processes.as_slice() else {
        return ApplicationBinding::from_candidate(candidate).map(TargetBinding::Application);
    };
    if !matches!(process.association, ProcessAssociation::Unattributed) {
        return ApplicationBinding::from_candidate(candidate).map(TargetBinding::Application);
    }
    match candidate.hard_protection {
        ProtectionFact::NotProtected => Ok(TargetBinding::Process(ProcessBinding {
            process: process.clone(),
            session: None,
        })),
        ProtectionFact::Protected => Err(CandidateBindingError::Protected),
        ProtectionFact::Unknown => Err(CandidateBindingError::ProtectionUnknown),
    }
}

pub fn build_stop_plan(
    context: &PlanContext<'_>,
    request: &StopRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    context.validity()?;
    context.canonical_authority()?;
    check_limits(request, context.lifetime)?;
    if request.steps.graceful == request.steps.force {
        return Err(PlanBuildError::DuplicateIdentity);
    }
    if request.protection.principal != context.principal.uid {
        return Err(PlanBuildError::Principal);
    }
    let kind: StopKind = request.strategy.kind();
    let mode: PlanMode = PlanMode::Stop(kind);

    let binding: Result<TargetBinding, CandidateBindingError> = binding_of(request.candidate);
    let reasons: Vec<OmissionReason> = target_reasons(context, request, &binding);
    let mut binding: TargetBinding = match binding {
        Ok(binding) if reasons.is_empty() => binding,
        _ => {
            let reasons: Vec<OmissionReason> = if reasons.is_empty() {
                vec![OmissionReason::MembershipNotVerified]
            } else {
                reasons
            };
            return Ok(PlanOutcome {
                mode,
                plan: None,
                preview: PlanPreview {
                    targets: Vec::new(),
                    batches: Vec::new(),
                    omitted: vec![Omission {
                        target_id: request.target_id.clone(),
                        path: None,
                        reasons,
                        charge: None,
                        estimate: SizeEstimate::default(),
                    }],
                    preset: None,
                },
            });
        }
    };
    if let TargetBinding::Application(application) = &mut binding {
        application
            .members
            .sort_by(|left, right| left.generation_id.cmp(&right.generation_id));
    }

    let step = |step_id: &StepId, action_class: ActionClass| PlannedStep {
        step_id: step_id.clone(),
        action_class,
        target_id: request.target_id.clone(),
    };
    let graceful: PlannedStep = step(&request.steps.graceful, ActionClass::RequestApplicationExit);
    let force: PlannedStep = step(&request.steps.force, ActionClass::ForceApplicationExit);
    let steps: Vec<PlannedStep> = match kind {
        StopKind::Graceful => vec![graceful],
        StopKind::ForceAfterGrace => vec![graceful, force],
        StopKind::ImmediateForce => vec![force],
    };
    let plan: Plan = context.seal(PlanParts {
        targets: vec![PlanTarget {
            target_id: request.target_id.clone(),
            binding,
        }],
        steps,
        limits: PlanLimits {
            work: None,
            execution_deadline: request.limits.execution_deadline,
            grace: request.strategy.grace(),
            verification_window: request.limits.verification_window,
            escalation: kind.escalation(),
        },
    })?;
    Ok(PlanOutcome {
        mode,
        plan: Some(plan),
        preview: PlanPreview {
            targets: vec![TargetPreview {
                target_id: request.target_id.clone(),
                path: None,
                estimate: SizeEstimate::default(),
            }],
            batches: Vec::new(),
            omitted: Vec::new(),
            preset: None,
        },
    })
}

#[derive(Debug, Clone)]
pub struct LeftoverTarget<'a> {
    pub target_id: TargetId,
    pub process: &'a ProcessIdentity,
    pub facts: SessionFacts,
    pub steps: StopStepIds,
}

#[derive(Debug, Clone)]
pub struct LeftoverStopRequest<'a> {
    pub targets: Vec<LeftoverTarget<'a>>,
    pub protection: &'a ProtectionContext<'a>,
    pub strategy: StopStrategy,
    pub limits: StopLimits,
}

fn leftover_reasons(
    context: &PlanContext<'_>,
    protection: &ProtectionContext<'_>,
    process: &ProcessIdentity,
    facts: Option<&SessionFacts>,
) -> Vec<OmissionReason> {
    use OmissionReason as Reason;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |reason: Reason| push_reason(&mut reasons, reason);
    let limit: Option<LeftoverLimit> = LeftoverLimit::for_target(&TriggerClass::Manual, facts);
    match process_target_protection(process, protection, limit) {
        ProtectionFact::NotProtected => {}
        ProtectionFact::Protected => add(Reason::HardProtected),
        ProtectionFact::Unknown => add(Reason::ProtectionUnknown),
    }
    let user: ProcessProtection = process_protection(
        context.protections,
        context.home_directory,
        std::slice::from_ref(process),
    );
    if user.bundle_id {
        add(Reason::ProtectedBundleId);
    }
    if user.executable_path {
        add(Reason::ProtectedExecutablePath);
    }
    if process.uid != context.principal.uid {
        add(Reason::OtherUser);
    }
    if !matches!(process.association, ProcessAssociation::Unattributed)
        || process.boot_id != context.clock.boot_id
    {
        add(Reason::MembershipNotVerified);
    }
    if user.home_unresolved {
        add(Reason::HomeDirectoryUnknown);
    }
    if user.path_not_canonical {
        add(Reason::PathNotCanonical);
    }
    if user.executable_unknown {
        add(Reason::ExecutableUnknown);
    }
    reasons
}

fn check_distinct_identities<'t>(
    targets: impl Iterator<Item = (&'t TargetId, &'t StopStepIds)>,
) -> Result<(), PlanBuildError> {
    let mut identities: BTreeSet<&str> = BTreeSet::new();
    for (target_id, steps) in targets {
        let fresh: bool = [
            target_id.as_str(),
            steps.graceful.as_str(),
            steps.force.as_str(),
        ]
        .into_iter()
        .all(|identity| identities.insert(identity));
        if !fresh {
            return Err(PlanBuildError::DuplicateIdentity);
        }
    }
    Ok(())
}

struct ProcessTargetInput<'t> {
    target_id: &'t TargetId,
    process: &'t ProcessIdentity,
    facts: Option<&'t SessionFacts>,
    steps: &'t StopStepIds,
}

fn build_process_targets_plan(
    context: &PlanContext<'_>,
    protection: &ProtectionContext<'_>,
    strategy: StopStrategy,
    limits: &StopLimits,
    inputs: &[ProcessTargetInput<'_>],
    leftovers_only: bool,
    automatic: Option<&AutomaticSeal>,
) -> Result<PlanOutcome, PlanBuildError> {
    context.validity()?;
    context.canonical_authority()?;
    let count: usize = inputs.len();
    if count > MAX_LEFTOVER_TARGETS {
        return Err(PlanBuildError::TooManyEntries {
            count,
            limit: MAX_LEFTOVER_TARGETS,
        });
    }
    check_durations(strategy, limits, context.lifetime)?;
    if limits.execution_deadline >= context.lifetime {
        return Err(PlanBuildError::Limits);
    }
    if protection.principal != context.principal.uid {
        return Err(PlanBuildError::Principal);
    }
    if leftovers_only
        && inputs
            .iter()
            .any(|input| !input.facts.is_some_and(SessionFacts::is_leftover))
    {
        return Err(PlanBuildError::Plan(PlanError::Binding));
    }
    check_distinct_identities(inputs.iter().map(|input| (input.target_id, input.steps)))?;
    let kind: StopKind = strategy.kind();
    let mode: PlanMode = PlanMode::Stop(kind);
    let mut targets: Vec<PlanTarget> = Vec::new();
    let mut steps: Vec<PlannedStep> = Vec::new();
    let mut previews: Vec<TargetPreview> = Vec::new();
    let mut omitted: Vec<Omission> = Vec::new();
    for input in inputs {
        let reasons: Vec<OmissionReason> =
            leftover_reasons(context, protection, input.process, input.facts);
        if !reasons.is_empty() {
            omitted.push(Omission {
                target_id: input.target_id.clone(),
                path: None,
                reasons,
                charge: None,
                estimate: SizeEstimate::default(),
            });
            continue;
        }
        let step = |step_id: &StepId, action_class: ActionClass| PlannedStep {
            step_id: step_id.clone(),
            action_class,
            target_id: input.target_id.clone(),
        };
        let graceful: PlannedStep =
            step(&input.steps.graceful, ActionClass::RequestApplicationExit);
        let force: PlannedStep = step(&input.steps.force, ActionClass::ForceApplicationExit);
        match kind {
            StopKind::Graceful => steps.push(graceful),
            StopKind::ForceAfterGrace => steps.extend([graceful, force]),
            StopKind::ImmediateForce => steps.push(force),
        }
        targets.push(PlanTarget {
            target_id: input.target_id.clone(),
            binding: TargetBinding::Process(ProcessBinding {
                process: input.process.clone(),
                session: input.facts.cloned(),
            }),
        });
        previews.push(TargetPreview {
            target_id: input.target_id.clone(),
            path: None,
            estimate: SizeEstimate::default(),
        });
    }
    let plan: Option<Plan> = if targets.is_empty() {
        None
    } else {
        Some(context.seal_automatic(
            PlanParts {
                targets,
                steps,
                limits: PlanLimits {
                    work: None,
                    execution_deadline: limits.execution_deadline,
                    grace: strategy.grace(),
                    verification_window: limits.verification_window,
                    escalation: kind.escalation(),
                },
            },
            automatic,
        )?)
    };
    Ok(PlanOutcome {
        mode,
        plan,
        preview: PlanPreview {
            targets: previews,
            batches: Vec::new(),
            omitted,
            preset: None,
        },
    })
}

pub fn build_leftover_stop_plan(
    context: &PlanContext<'_>,
    request: &LeftoverStopRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    let inputs: Vec<ProcessTargetInput<'_>> = request
        .targets
        .iter()
        .map(|target| ProcessTargetInput {
            target_id: &target.target_id,
            process: target.process,
            facts: Some(&target.facts),
            steps: &target.steps,
        })
        .collect();
    build_process_targets_plan(
        context,
        request.protection,
        request.strategy,
        &request.limits,
        &inputs,
        true,
        None,
    )
}

#[derive(Debug, Clone)]
pub struct SessionEndTarget<'a> {
    pub target_id: TargetId,
    pub process: &'a ProcessIdentity,
    pub steps: StopStepIds,
}

#[derive(Debug, Clone)]
pub struct SessionEndRequest<'a> {
    pub targets: Vec<SessionEndTarget<'a>>,
    pub protection: &'a ProtectionContext<'a>,
    pub strategy: StopStrategy,
    pub limits: StopLimits,
}

pub fn build_session_end_plan(
    context: &PlanContext<'_>,
    request: &SessionEndRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    let inputs: Vec<ProcessTargetInput<'_>> = request
        .targets
        .iter()
        .map(|target| ProcessTargetInput {
            target_id: &target.target_id,
            process: target.process,
            facts: None,
            steps: &target.steps,
        })
        .collect();
    build_process_targets_plan(
        context,
        request.protection,
        request.strategy,
        &request.limits,
        &inputs,
        false,
        None,
    )
}

#[derive(Debug, Clone)]
pub struct IdleSessionStopRequest<'a> {
    pub target: LeftoverTarget<'a>,
    pub protection: &'a ProtectionContext<'a>,
    pub strategy: StopStrategy,
    pub limits: StopLimits,
    pub automatic: AutomaticSeal,
}

pub fn build_idle_session_stop_plan(
    context: &PlanContext<'_>,
    request: &IdleSessionStopRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    let facts: &SessionFacts = &request.target.facts;
    if facts.markers.is_empty()
        || facts.leftover
        || facts.attribution != crate::session::SessionAttribution::Attached
    {
        return Err(PlanBuildError::Plan(PlanError::Binding));
    }
    let input: ProcessTargetInput<'_> = ProcessTargetInput {
        target_id: &request.target.target_id,
        process: request.target.process,
        facts: Some(facts),
        steps: &request.target.steps,
    };
    build_process_targets_plan(
        context,
        request.protection,
        request.strategy,
        &request.limits,
        std::slice::from_ref(&input),
        false,
        Some(&request.automatic),
    )
}
