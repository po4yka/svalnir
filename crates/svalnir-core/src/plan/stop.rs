//! The builders of a manual application stop plan and of a manual stop of
//! the leftovers of closed coding-agent sessions.
//!
//! Owning specifications: `docs/ACTION_CONTRACTS.md` section 8 for the
//! target, the hard protections, and the strategies, and
//! `docs/INTERFACES.md` sections 5 and 6 for `processes stop`.

use super::context::{
    PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate, TargetPreview,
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

/// The strategy of a manual application stop.
///
/// The strategy selects the steps of the plan. It does not remove a
/// protection: `--force` is [`StopStrategy::ImmediateForce`], and the
/// builder applies the same protections to each strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopStrategy {
    /// A graceful request only. The application can decline it.
    Graceful,
    /// A graceful request, and one force step if the target is running
    /// after the grace period (`--force-after-timeout`).
    ForceAfterGrace {
        /// The grace period between the graceful request and the force
        /// step.
        grace: Nanoseconds,
    },
    /// One force step with no graceful request (`--force`).
    ImmediateForce,
}

impl StopStrategy {
    /// The strategy without its durations.
    pub const fn kind(&self) -> StopKind {
        match self {
            Self::Graceful => StopKind::Graceful,
            Self::ForceAfterGrace { .. } => StopKind::ForceAfterGrace,
            Self::ImmediateForce => StopKind::ImmediateForce,
        }
    }

    /// The grace period. Only `ForceAfterGrace` has one.
    pub const fn grace(&self) -> Option<Nanoseconds> {
        match self {
            Self::ForceAfterGrace { grace } => Some(*grace),
            Self::Graceful | Self::ImmediateForce => None,
        }
    }
}

/// The durations of a stop plan and their bounds. A duration that is
/// larger than its bound gives an error: the builder does not make it
/// smaller without notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StopLimits {
    /// The time that the execution can use after admission.
    pub execution_deadline: Nanoseconds,
    /// The time for which the outcome of one step is observed.
    pub verification_window: Nanoseconds,
    /// The largest grace period.
    pub max_grace: Nanoseconds,
    /// The largest verification window.
    pub max_verification_window: Nanoseconds,
    /// The largest execution deadline.
    pub max_execution_deadline: Nanoseconds,
}

/// The identities of the steps of a stop plan. The caller makes the two;
/// the plan uses the ones that its strategy has.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StopStepIds {
    /// The identity of the graceful step.
    pub graceful: StepId,
    /// The identity of the force step.
    pub force: StepId,
}

/// A request for a manual application stop plan.
#[derive(Debug, Clone)]
pub struct StopRequest<'a> {
    /// The identity of the target (`--target ID`).
    pub target_id: TargetId,
    /// The membership snapshot of one application or job instance, with
    /// the identity evidence of each member and the hard protection that
    /// the caller recorded.
    pub candidate: &'a ApplicationCandidate,
    /// The facts of the control plane, for the catalog of hard
    /// protections. The builder asks the catalog again.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy.
    pub strategy: StopStrategy,
    /// The identities of the steps.
    pub steps: StopStepIds,
    /// The durations and their bounds.
    pub limits: StopLimits,
}

/// Checks the durations: each one is positive and not larger than its
/// bound, the steps fit in the execution deadline, and a grace period ends
/// before the plan expires.
fn check_limits(request: &StopRequest<'_>, lifetime: Nanoseconds) -> Result<(), PlanBuildError> {
    check_durations(request.strategy, &request.limits, lifetime)
}

/// The check of [`check_limits`] for a strategy and its durations.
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
    // The time that the steps need: one verification window for each step,
    // and the grace period between the two steps.
    let needed: Option<Nanoseconds> = match strategy {
        StopStrategy::Graceful | StopStrategy::ImmediateForce => Some(window),
        StopStrategy::ForceAfterGrace { grace } => {
            // A plan that expires before the end of the grace period can
            // never do its force step (`docs/POLICY_SPEC.md` section 3). A
            // wait for a graceful exit does not extend the expiry.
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

/// The reasons that the protections and the identity evidence of the
/// target give: hard protections first, then the user protections of
/// `[protections]`, then the facts that are not known.
///
/// The automatic settings of the memory guard (its foreground protection,
/// its eligible groups, its own protected lists, and `allow_force_quit`)
/// do not apply to a manual request.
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

    // The fact that the caller recorded and the fact that the catalog gives
    // now. Only `NotProtected` in the two permits a target.
    let recorded: ProtectionFact = candidate.hard_protection;
    let current: ProtectionFact = hard_protection(&candidate.processes, request.protection);
    let is_protected: bool = recorded == ProtectionFact::Protected
        || current == ProtectionFact::Protected
        || matches!(binding, Err(CandidateBindingError::Protected));
    if is_protected {
        add(Reason::HardProtected);
    }
    // A protection applies to a claimed identifier, verified or not.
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

    // An identity of a different boot is not evidence of a process of this
    // boot: the process ID and the start time can name another process.
    let other_boot: bool = candidate
        .processes
        .iter()
        .any(|process| process.boot_id != context.clock.boot_id);
    if matches!(binding, Err(CandidateBindingError::Membership)) || other_boot {
        add(Reason::MembershipNotVerified);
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

/// The binding of the candidate of a stop request.
///
/// A candidate of exactly one process for which no application or job
/// evidence was found ([`ProcessAssociation::Unattributed`]) is the target
/// of one process ([`TargetBinding::Process`]). Each other candidate is
/// the membership snapshot of one instance
/// ([`ApplicationBinding::from_candidate`]): two processes with no
/// membership are not one target, because nothing shows that they belong
/// together. A process with an association kind or an attribution method
/// that this build does not recognize is not such a process: a different
/// build can know it as a member of an instance, and the member rules of
/// that instance then apply to it. It gets no target.
fn binding_of(candidate: &ApplicationCandidate) -> Result<TargetBinding, CandidateBindingError> {
    let [process] = candidate.processes.as_slice() else {
        return ApplicationBinding::from_candidate(candidate).map(TargetBinding::Application);
    };
    if !matches!(process.association, ProcessAssociation::Unattributed) {
        return ApplicationBinding::from_candidate(candidate).map(TargetBinding::Application);
    }
    // The same rule as for an instance: only `NotProtected` gives a target.
    match candidate.hard_protection {
        ProtectionFact::NotProtected => Ok(TargetBinding::Process(ProcessBinding {
            process: process.clone(),
            session: None,
        })),
        ProtectionFact::Protected => Err(CandidateBindingError::Protected),
        ProtectionFact::Unknown => Err(CandidateBindingError::ProtectionUnknown),
    }
}

/// Builds the plan of a manual stop of one application or job instance, or
/// of one process that has no verified membership.
///
/// The target of an instance is the membership snapshot of the candidate:
/// the same processes and the same membership identity
/// ([`ApplicationBinding::from_candidate`]). Descendants, executables with
/// a similar name, and process groups are not members. The members have
/// the sequence of their generation identities, so the result does not
/// depend on the sequence of the input.
///
/// A candidate of exactly one process with no application or job
/// evidence ([`ProcessAssociation::Unattributed`]), for example a process
/// that a shell started, is the target of that one process
/// ([`TargetBinding::Process`]). It has no member list. Its
/// executor step signals the process directly, after the revalidation of
/// its identity evidence (`docs/ACTION_CONTRACTS.md` sections 3 and 8).
///
/// The target is in the plan only when each of these is true, for each
/// strategy:
///
/// - The hard protection that the candidate recorded and the fact that the
///   catalog gives now ([`hard_protection`]) are the two `NotProtected`.
///   The catalog gives `Unknown` for a process with no executable
///   evidence, so a target of one process always has that evidence.
/// - No process claims a bundle identifier of
///   `[protections].protected_bundle_ids`, and no executable is at or
///   below a path of `[protections].protected_executable_paths`. With such
///   a path in the configuration, each process has executable evidence.
/// - Each process is a process of the principal and has an identity of
///   the boot of the clock of the plan. The processes are the verified
///   members of one instance, or the candidate is one process with no
///   application or job evidence.
/// - Each executable path is absolute and canonical, and the home
///   directory resolves each `~/` path of the configuration.
///
/// In each other case the result has no plan, and `preview.omitted` has
/// the target with each reason. That result is not an error. Two or more
/// processes of which one has no verified membership give the reason
/// `MembershipNotVerified`.
///
/// The steps are one graceful step, one graceful step and then one force
/// step, or one force step, as the strategy says.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] when a duration is zero, is larger than
/// its bound, or does not fit in the execution deadline, when the grace
/// period is not shorter than the lifetime of the plan, when the two step
/// identities are equal, when the protection context is for a different
/// principal, when the lifetime is zero or overflows, when the authority
/// names a privilege grant or one grant two times, or when the check of
/// the foundation rejects the content.
pub fn build_stop_plan(
    context: &PlanContext<'_>,
    request: &StopRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    // An error of the lifetime or of the authority is an error also when
    // the target is left out.
    context.validity()?;
    context.canonical_authority()?;
    check_limits(request, context.lifetime)?;
    if request.steps.graceful == request.steps.force {
        return Err(PlanBuildError::DuplicateIdentity);
    }
    // The owner rule of the catalog compares with this principal.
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
            // A binding error always gives a reason. This fallback keeps a
            // target with no binding out if a later change breaks that
            // rule.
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

/// One leftover of a closed coding-agent session for a stop plan.
#[derive(Debug, Clone)]
pub struct LeftoverTarget<'a> {
    /// The identity of the target.
    pub target_id: TargetId,
    /// The process: its identity evidence from the inventory.
    pub process: &'a ProcessIdentity,
    /// The session facts of the process, which the plan seals. They are
    /// the facts of a leftover ([`SessionFacts::is_leftover`]).
    pub facts: SessionFacts,
    /// The identities of the steps of the target.
    pub steps: StopStepIds,
}

/// A request for the plan of a manual stop of the leftovers of closed
/// coding-agent sessions: one plan with one process target for each
/// leftover, under one approval.
#[derive(Debug, Clone)]
pub struct LeftoverStopRequest<'a> {
    /// The leftovers, at most [`MAX_LEFTOVER_TARGETS`].
    pub targets: Vec<LeftoverTarget<'a>>,
    /// The facts of the control plane, for the catalog of hard
    /// protections.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy of each target.
    pub strategy: StopStrategy,
    /// The durations and their bounds. The execution deadline covers the
    /// steps of each target, which the coordinator runs one after another.
    pub limits: StopLimits,
}

/// The reasons that the protections and the identity evidence give for one
/// leftover: the hard protections with the limit of the rule "System
/// executable" for a manual plan ([`LeftoverLimit`]), the user protections
/// of `[protections]`, and the facts that are not known.
fn leftover_reasons(
    context: &PlanContext<'_>,
    protection: &ProtectionContext<'_>,
    process: &ProcessIdentity,
    facts: Option<&SessionFacts>,
) -> Vec<OmissionReason> {
    use OmissionReason as Reason;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |reason: Reason| push_reason(&mut reasons, reason);
    // A manual plan: the trigger of the plan that the context seals. Only
    // the sealed facts of a leftover give the limit of the rule "System
    // executable"; a process with no facts has each rule of the catalog.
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
    // A process with an application or job association is a target only
    // through its instance, and an identity of another boot is not
    // evidence of a process of this boot.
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

/// Checks that no two identities of the targets and their steps are equal.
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

/// One process target of a multi-target stop plan.
struct ProcessTargetInput<'t> {
    target_id: &'t TargetId,
    process: &'t ProcessIdentity,
    facts: Option<&'t SessionFacts>,
    steps: &'t StopStepIds,
}

/// Builds a stop plan with one process target for each input that no
/// protection leaves out, after the checks of the count and of the
/// durations.
fn build_process_targets_plan(
    context: &PlanContext<'_>,
    protection: &ProtectionContext<'_>,
    strategy: StopStrategy,
    limits: &StopLimits,
    inputs: &[ProcessTargetInput<'_>],
    leftovers_only: bool,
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
    // The coordinator runs the steps of the targets one after another and
    // dispatches no step after the plan expired, so the execution deadline
    // of all the targets ends before the plan expires.
    if limits.execution_deadline >= context.lifetime {
        return Err(PlanBuildError::Limits);
    }
    if protection.principal != context.principal.uid {
        return Err(PlanBuildError::Principal);
    }
    // A plan of leftovers binds only the facts of a leftover.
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
        Some(context.seal(PlanParts {
            targets,
            steps,
            limits: PlanLimits {
                work: None,
                execution_deadline: limits.execution_deadline,
                grace: strategy.grace(),
                verification_window: limits.verification_window,
                escalation: kind.escalation(),
            },
        })?)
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

/// Builds the plan of a manual stop of the leftovers of closed
/// coding-agent sessions: one plan with one process target
/// ([`TargetBinding::Process`]) for each leftover that no protection leaves
/// out, each with its sealed session facts ([`ProcessBinding::session`]),
/// under one approval.
///
/// A leftover is left out, with its reasons in `preview.omitted`, when:
///
/// - The catalog of hard protections does not give `NotProtected` for it,
///   with the limit of the rule "System executable" for the sealed facts of
///   a leftover in a manual plan ([`LeftoverLimit`]). Each other rule of
///   the catalog applies.
/// - A process claims a bundle identifier of
///   `[protections].protected_bundle_ids`, or an executable is at or below a
///   path of `[protections].protected_executable_paths`.
/// - The process is of another user or of another boot, or it has an
///   application or job association: such a process is a target only
///   through its instance.
///
/// With no target left, the result has no plan. The steps of each target
/// are those of the strategy, in the sequence of the targets.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] as [`build_stop_plan`] does, and also
/// [`PlanBuildError::TooManyEntries`] for more than
/// [`MAX_LEFTOVER_TARGETS`] targets, [`PlanBuildError::Limits`] for an
/// execution deadline that does not end before the plan expires, [`PlanBuildError::DuplicateIdentity`]
/// for two equal identities, and [`PlanBuildError::Plan`] with
/// [`PlanError::Binding`] for facts that are not those of a leftover.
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
    )
}

/// One process of an open coding-agent session for the plan of a hand end
/// of the session: the agent process generation or one of its attached
/// processes.
#[derive(Debug, Clone)]
pub struct SessionEndTarget<'a> {
    /// The identity of the target.
    pub target_id: TargetId,
    /// The process: its identity evidence from the inventory.
    pub process: &'a ProcessIdentity,
    /// The identities of the steps of the target.
    pub steps: StopStepIds,
}

/// A request for the plan of a hand end of one open coding-agent session:
/// one plan with one process target for the agent process generation and
/// for each attached process, under one approval.
#[derive(Debug, Clone)]
pub struct SessionEndRequest<'a> {
    /// The processes, the agent first, at most [`MAX_LEFTOVER_TARGETS`].
    pub targets: Vec<SessionEndTarget<'a>>,
    /// The facts of the control plane, for the catalog of hard
    /// protections.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy of each target.
    pub strategy: StopStrategy,
    /// The durations and their bounds. The execution deadline covers the
    /// steps of each target, which the coordinator runs one after another.
    pub limits: StopLimits,
}

/// Builds the plan of a hand end of one open coding-agent session
/// (`docs/INTERFACES.md` section 4, `processes stop --end-session`): one
/// plan with one process target ([`TargetBinding::Process`]) for each
/// process that no protection leaves out, with no sealed session facts, so
/// each rule of the catalog of hard protections applies with no limit. The
/// executor checks the identity evidence of each process again before its
/// signal.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] as [`build_leftover_stop_plan`] does, except
/// the check of the facts of a leftover.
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
    )
}
