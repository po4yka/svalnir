use std::fmt;

use serde::Serialize;
use thiserror::Error;

use super::guard::{GuardStanding, guard_standing};
use super::pause::{ControlClock, measurement_floor, pause_status};
use super::rearm::IncidentBudget;
use super::state::{ActiveRevision, AuthorityState, InstanceInhibition, policy_id};
use crate::action::{
    ActionClass, ActionError, ActionStage, DispatchState, ErrorCode, ErrorCodeError, ErrorFamily,
    Escalation, FileBinding, OwnerOperationBound, OwnerOperationKind, Plan, PlanApproval,
    PlannedStep, RecordingMode, TargetBinding, TriggerClass, critical_exception_applies,
};
use crate::authority::{ActionGrant, ActionGrantRef};
use crate::digest::ContentDigest;
use crate::id::{BootId, ClockDomainId, PlanId, PolicyRevisionId, StepId};
use crate::policy::PolicyId;
use crate::process::Uid;
use crate::rule::{
    DeletionMethod, HardLinkPolicy, Rule, RuleMode, RuleRef, RuleRefusal, RuleRegistry,
};
use crate::time::MonotonicNanos;

#[derive(Clone, Copy)]
pub struct AuthorizationContext<'a> {
    pub state: &'a AuthorityState,
    pub inhibition: &'a InstanceInhibition,
    pub registry: &'a dyn RuleRegistry,
    pub clock: ControlClock<'a>,
}

impl fmt::Debug for AuthorizationContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationContext")
            .field("state", self.state)
            .field("inhibition", self.inhibition)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceStamp {
    pub acquired_at: MonotonicNanos,
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
}

#[derive(Debug, Clone)]
pub struct ActionRequest<'a> {
    pub principal: Uid,
    pub plan: &'a Plan,
    pub step_id: &'a StepId,
    pub stage: ActionStage,
    pub approval: Option<&'a PlanApproval>,
    pub recording: &'a RecordingMode,
    pub incident: Option<&'a IncidentBudget>,
    pub evidence: Option<&'a EvidenceStamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    StepNotInPlan,
    UnsupportedValue,
    LayoutMissing,
    IncidentMismatch,
    IncidentRecordMissing,
    WrongPrincipal,
    NoActivePolicyRevision,
    PolicyRevisionMismatch,
    ManualApprovalMissing,
    ManualApprovalMismatch,
    GuardGrantInManualPlan,
    AutomationPaused,
    GuardInhibited,
    GuardNotRequested,
    ObserveProfile,
    GuardDisabled,
    ActionGrantMissing,
    ActionGrantRevoked,
    ActionGrantExpired,
    AcceptanceRequired,
    ActionGrantMismatch,
    ActionClassNotGranted,
    RuleNotGranted,
    EscalationNotGranted,
    TriggerEvidenceMissing,
    TriggerEvidenceStale,
    MeasurementBeforeResume,
    RuleNotRegistered,
    LayoutNotSupported,
    RuleModeNotValidated,
    HardLinkPolicyMismatch,
    PlanExpired,
    VolatileExceptionNotApplicable,
    VolatileExceptionNotConfigured,
    VolatileExceptionNotGranted,
    VolatileExceptionNotRecorded,
}

impl RefusalReason {
    pub const ALL: [Self; 36] = [
        Self::StepNotInPlan,
        Self::UnsupportedValue,
        Self::LayoutMissing,
        Self::IncidentMismatch,
        Self::IncidentRecordMissing,
        Self::WrongPrincipal,
        Self::NoActivePolicyRevision,
        Self::PolicyRevisionMismatch,
        Self::ManualApprovalMissing,
        Self::ManualApprovalMismatch,
        Self::GuardGrantInManualPlan,
        Self::AutomationPaused,
        Self::GuardInhibited,
        Self::GuardNotRequested,
        Self::ObserveProfile,
        Self::GuardDisabled,
        Self::ActionGrantMissing,
        Self::ActionGrantRevoked,
        Self::ActionGrantExpired,
        Self::AcceptanceRequired,
        Self::ActionGrantMismatch,
        Self::ActionClassNotGranted,
        Self::RuleNotGranted,
        Self::EscalationNotGranted,
        Self::TriggerEvidenceMissing,
        Self::TriggerEvidenceStale,
        Self::MeasurementBeforeResume,
        Self::RuleNotRegistered,
        Self::LayoutNotSupported,
        Self::RuleModeNotValidated,
        Self::HardLinkPolicyMismatch,
        Self::PlanExpired,
        Self::VolatileExceptionNotApplicable,
        Self::VolatileExceptionNotConfigured,
        Self::VolatileExceptionNotGranted,
        Self::VolatileExceptionNotRecorded,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::StepNotInPlan => "step_not_in_plan",
            Self::UnsupportedValue => "unsupported_value",
            Self::LayoutMissing => "layout_missing",
            Self::IncidentMismatch => "incident_mismatch",
            Self::IncidentRecordMissing => "incident_record_missing",
            Self::WrongPrincipal => "wrong_principal",
            Self::NoActivePolicyRevision => "no_active_policy_revision",
            Self::PolicyRevisionMismatch => "policy_revision_mismatch",
            Self::ManualApprovalMissing => "manual_approval_missing",
            Self::ManualApprovalMismatch => "manual_approval_mismatch",
            Self::GuardGrantInManualPlan => "guard_grant_in_manual_plan",
            Self::AutomationPaused => "automation_paused",
            Self::GuardInhibited => "guard_inhibited",
            Self::GuardNotRequested => "guard_not_requested",
            Self::ObserveProfile => "observe_profile",
            Self::GuardDisabled => "guard_disabled",
            Self::ActionGrantMissing => "action_grant_missing",
            Self::ActionGrantRevoked => "action_grant_revoked",
            Self::ActionGrantExpired => "action_grant_expired",
            Self::AcceptanceRequired => "acceptance_required",
            Self::ActionGrantMismatch => "action_grant_mismatch",
            Self::ActionClassNotGranted => "action_class_not_granted",
            Self::RuleNotGranted => "rule_not_granted",
            Self::EscalationNotGranted => "escalation_not_granted",
            Self::TriggerEvidenceMissing => "trigger_evidence_missing",
            Self::TriggerEvidenceStale => "trigger_evidence_stale",
            Self::MeasurementBeforeResume => "measurement_before_resume",
            Self::RuleNotRegistered => "rule_not_registered",
            Self::LayoutNotSupported => "layout_not_supported",
            Self::RuleModeNotValidated => "rule_mode_not_validated",
            Self::HardLinkPolicyMismatch => "hard_link_policy_mismatch",
            Self::PlanExpired => "plan_expired",
            Self::VolatileExceptionNotApplicable => "volatile_exception_not_applicable",
            Self::VolatileExceptionNotConfigured => "volatile_exception_not_configured",
            Self::VolatileExceptionNotGranted => "volatile_exception_not_granted",
            Self::VolatileExceptionNotRecorded => "volatile_exception_not_recorded",
        }
    }

    pub const fn family(self) -> ErrorFamily {
        match self {
            Self::StepNotInPlan
            | Self::UnsupportedValue
            | Self::LayoutMissing
            | Self::IncidentMismatch
            | Self::IncidentRecordMissing => ErrorFamily::Request,
            Self::WrongPrincipal
            | Self::NoActivePolicyRevision
            | Self::PolicyRevisionMismatch
            | Self::ManualApprovalMissing
            | Self::ManualApprovalMismatch
            | Self::GuardGrantInManualPlan
            | Self::AutomationPaused
            | Self::GuardInhibited
            | Self::GuardNotRequested
            | Self::ObserveProfile
            | Self::GuardDisabled
            | Self::ActionGrantMissing
            | Self::ActionGrantRevoked
            | Self::ActionGrantExpired
            | Self::AcceptanceRequired
            | Self::ActionGrantMismatch
            | Self::ActionClassNotGranted
            | Self::RuleNotGranted
            | Self::EscalationNotGranted => ErrorFamily::Authority,
            Self::TriggerEvidenceMissing
            | Self::TriggerEvidenceStale
            | Self::MeasurementBeforeResume => ErrorFamily::Evidence,
            Self::RuleNotRegistered
            | Self::LayoutNotSupported
            | Self::RuleModeNotValidated
            | Self::HardLinkPolicyMismatch => ErrorFamily::Eligibility,
            Self::PlanExpired => ErrorFamily::Limits,
            Self::VolatileExceptionNotApplicable
            | Self::VolatileExceptionNotConfigured
            | Self::VolatileExceptionNotGranted
            | Self::VolatileExceptionNotRecorded => ErrorFamily::Recording,
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the step is not authorized: {reason}")]
pub struct Refusal {
    pub reason: RefusalReason,
    pub stage: ActionStage,
    pub plan_id: PlanId,
    pub step_id: StepId,
}

impl Refusal {
    pub const fn family(&self) -> ErrorFamily {
        self.reason.family()
    }

    pub fn action_error(&self) -> Result<ActionError, ErrorCodeError> {
        Ok(ActionError {
            code: ErrorCode::new(self.reason.code())?,
            family: self.reason.family(),
            stage: self.stage.clone(),
            dispatch: DispatchState::NotSubmitted,
            plan_id: Some(self.plan_id.clone()),
            operation_id: None,
            step_id: Some(self.step_id.clone()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum AuthorizationBasis {
    PlanApproval {
        plan_id: PlanId,
        digest: ContentDigest,
    },
    StandingGrant {
        #[serde(serialize_with = "policy_id::serialize")]
        policy: PolicyId,
        grant: ActionGrantRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Authorization {
    pub basis: AuthorizationBasis,
    pub policy_revision: PolicyRevisionId,
    pub action_class: ActionClass,
    pub recording: RecordingMode,
}

struct StepCheck<'a> {
    context: &'a AuthorizationContext<'a>,
    request: &'a ActionRequest<'a>,
    step: &'a PlannedStep,
    binding: &'a TargetBinding,
    active: &'a ActiveRevision,
}

pub(super) const fn standing_refusal(standing: GuardStanding) -> Option<RefusalReason> {
    match standing {
        GuardStanding::Active => None,
        GuardStanding::NoActiveRevision => Some(RefusalReason::NoActivePolicyRevision),
        GuardStanding::Inhibited => Some(RefusalReason::GuardInhibited),
        GuardStanding::NotRequested => Some(RefusalReason::GuardNotRequested),
        GuardStanding::ObserveProfile => Some(RefusalReason::ObserveProfile),
        GuardStanding::Disabled => Some(RefusalReason::GuardDisabled),
        GuardStanding::NoGrant => Some(RefusalReason::ActionGrantMissing),
        GuardStanding::GrantRevoked => Some(RefusalReason::ActionGrantRevoked),
        GuardStanding::GrantExpired => Some(RefusalReason::ActionGrantExpired),
        GuardStanding::AcceptanceRequired => Some(RefusalReason::AcceptanceRequired),
    }
}

fn rule_refusal(refusal: RuleRefusal) -> RefusalReason {
    match refusal {
        RuleRefusal::UnknownRule | RuleRefusal::UnknownRevision => RefusalReason::RuleNotRegistered,
        RuleRefusal::UnknownLayout => RefusalReason::LayoutNotSupported,
        RuleRefusal::ModeNotValidated => RefusalReason::RuleModeNotValidated,
    }
}

impl StepCheck<'_> {
    fn check_rule_mode(&self, rule: &RuleRef, mode: &RuleMode) -> Result<(), RefusalReason> {
        let (layout, hard_links): (&str, Option<&HardLinkPolicy>) = match self.binding {
            TargetBinding::File(FileBinding {
                layout: Some(layout),
                hard_links,
                ..
            }) => (layout.as_str(), Some(hard_links)),
            TargetBinding::OwnerOperation(owner) => (owner.layout.as_str(), None),
            _ => return Err(RefusalReason::LayoutMissing),
        };
        let resolved: &Rule = self
            .context
            .registry
            .resolve(rule, layout, mode)
            .map_err(rule_refusal)?;
        match hard_links {
            None if resolved.deletion_method != DeletionMethod::ProducerOperation => {
                return Err(RefusalReason::RuleModeNotValidated);
            }
            Some(bound)
                if matches!(mode, RuleMode::ManualEviction | RuleMode::AutomaticEviction)
                    && *bound != resolved.hard_link_policy(layout) =>
            {
                return Err(RefusalReason::HardLinkPolicyMismatch);
            }
            None | Some(_) => {}
        }
        Ok(())
    }

    fn manual(&self) -> Result<AuthorizationBasis, RefusalReason> {
        let plan: &Plan = self.request.plan;
        if !plan.authority.action_grants.is_empty() {
            return Err(RefusalReason::GuardGrantInManualPlan);
        }
        let approval: &PlanApproval = self
            .request
            .approval
            .ok_or(RefusalReason::ManualApprovalMissing)?;
        if !plan.is_bound_by(approval) {
            return Err(RefusalReason::ManualApprovalMismatch);
        }
        if let TargetBinding::File(FileBinding { rule, .. }) = self.binding {
            let mode: Option<RuleMode> = match self.step.action_class {
                ActionClass::EvictRegenerableData => Some(RuleMode::ManualEviction),
                ActionClass::MoveToTrash => Some(RuleMode::ManualTrash),
                _ => None,
            };
            match (rule, mode) {
                (Some(rule), Some(mode)) => self.check_rule_mode(rule, &mode)?,
                (None, Some(RuleMode::ManualEviction)) => {
                    return Err(RefusalReason::RuleNotGranted);
                }
                (Some(_), None) => return Err(RefusalReason::RuleNotGranted),
                (None, _) => {}
            }
        }
        if let TargetBinding::OwnerOperation(owner) = self.binding {
            if self.step.action_class != ActionClass::RunOwnerOperation {
                return Err(RefusalReason::RuleNotGranted);
            }
            self.check_rule_mode(&owner.rule, &RuleMode::ManualEviction)?;
        }
        Ok(AuthorizationBasis::PlanApproval {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
        })
    }

    fn standing_grant(&self, policy: PolicyId) -> Result<&ActionGrant, RefusalReason> {
        let state: &AuthorityState = self.context.state;
        let standing: GuardStanding = guard_standing(
            state,
            self.context.inhibition,
            policy,
            self.context.clock.wall,
        );
        if let Some(reason) = standing_refusal(standing) {
            return Err(reason);
        }
        let grant: &ActionGrant = state
            .guard(policy)
            .and_then(|guard| guard.grant.as_ref())
            .ok_or(RefusalReason::ActionGrantMissing)?;
        let named = &self.request.plan.authority.action_grants;
        if named.is_empty() || !named.iter().all(|reference| grant.matches(reference)) {
            return Err(RefusalReason::ActionGrantMismatch);
        }
        Ok(grant)
    }

    fn check_scope(&self, grant: &ActionGrant) -> Result<(), RefusalReason> {
        let now = self.context.clock.wall;
        if !grant.covers_class(&self.step.action_class, now) {
            return Err(RefusalReason::ActionClassNotGranted);
        }
        match self.binding {
            TargetBinding::File(file) => {
                let rule: &RuleRef = file.rule.as_ref().ok_or(RefusalReason::RuleNotGranted)?;
                let approved: bool = self.active.scope.rules(PolicyId::DiskGuard).contains(rule);
                if !approved || !grant.covers_rule(&self.step.action_class, rule, now) {
                    return Err(RefusalReason::RuleNotGranted);
                }
                let plan = self.request.plan;
                if plan.trigger.class == TriggerClass::ScheduledEviction {
                    let schedule = self
                        .active
                        .scope
                        .disk
                        .schedule
                        .as_ref()
                        .ok_or(RefusalReason::RuleNotGranted)?;
                    if !schedule.approved_rules.contains(&rule.id)
                        || plan
                            .limits
                            .work
                            .is_none_or(|charge| charge.work_bytes > schedule.byte_limit)
                        || u64::try_from(plan.targets.len())
                            .map_or(true, |units| units > schedule.unit_limit.get())
                    {
                        return Err(RefusalReason::RuleNotGranted);
                    }
                }
                self.check_rule_mode(rule, &RuleMode::AutomaticEviction)
            }
            TargetBinding::OwnerOperation(owner) => {
                let rule: &RuleRef = &owner.rule;
                let approved: bool = self.active.scope.rules(PolicyId::DiskGuard).contains(rule);
                if !approved || !grant.covers_rule(&self.step.action_class, rule, now) {
                    return Err(RefusalReason::RuleNotGranted);
                }
                let bounded: bool = matches!(owner.operation, OwnerOperationKind::Prune)
                    && matches!(owner.bound, OwnerOperationBound::WithinScope)
                    && !owner.clear_opt_in;
                if !bounded {
                    return Err(RefusalReason::UnsupportedValue);
                }
                self.check_rule_mode(rule, &RuleMode::AutomaticEviction)
            }
            TargetBinding::Process(_) => Err(RefusalReason::UnsupportedValue),
            TargetBinding::Application(_) => {
                let escalation: &Escalation = &self.request.plan.limits.escalation;
                let force_without_strategy: bool = self.step.action_class
                    == ActionClass::ForceApplicationExit
                    && matches!(escalation, Escalation::None);
                if !force_without_strategy && grant.permits_escalation(escalation, now) {
                    Ok(())
                } else {
                    Err(RefusalReason::EscalationNotGranted)
                }
            }
        }
    }

    fn check_evidence(&self) -> Result<(), RefusalReason> {
        let clock = self.context.clock.clock;
        let evidence: &EvidenceStamp = self
            .request
            .evidence
            .ok_or(RefusalReason::TriggerEvidenceMissing)?;
        if evidence.clock_domain != clock.clock_domain
            || evidence.boot_id != clock.boot_id
            || evidence.acquired_at > clock.now
        {
            return Err(RefusalReason::TriggerEvidenceStale);
        }
        let floor: Option<MonotonicNanos> = measurement_floor(
            self.context.state,
            self.context.inhibition,
            &self.context.clock,
        );
        if floor.is_some_and(|floor| evidence.acquired_at < floor) {
            return Err(RefusalReason::MeasurementBeforeResume);
        }
        Ok(())
    }

    fn check_volatile(&self, grant: &ActionGrant) -> Result<(), RefusalReason> {
        if !self.active.scope.memory.allow_volatile_journal_on_critical {
            return Err(RefusalReason::VolatileExceptionNotConfigured);
        }
        if !grant.allow_volatile_journal_on_critical {
            return Err(RefusalReason::VolatileExceptionNotGranted);
        }
        let recorded: bool = self
            .request
            .incident
            .is_some_and(|incident| incident.volatile_exception_at_open);
        if recorded {
            Ok(())
        } else {
            Err(RefusalReason::VolatileExceptionNotRecorded)
        }
    }

    fn automatic(&self, policy: PolicyId) -> Result<AuthorizationBasis, RefusalReason> {
        let context: &AuthorizationContext<'_> = self.context;
        let trigger = &self.request.plan.trigger;
        let incident: &IncidentBudget = self
            .request
            .incident
            .ok_or(RefusalReason::IncidentRecordMissing)?;
        if incident.policy != policy
            || Some(&incident.incident_id) != trigger.incident_id.as_ref()
            || Some(incident.generation) != trigger.budget_generation
        {
            return Err(RefusalReason::IncidentMismatch);
        }
        let paused: bool = [
            context.state.pause.as_ref(),
            context.inhibition.pause.as_ref(),
        ]
        .into_iter()
        .any(|pause| pause_status(pause, &context.clock).is_paused());
        if paused {
            return Err(RefusalReason::AutomationPaused);
        }
        let grant: &ActionGrant = self.standing_grant(policy)?;
        self.check_scope(grant)?;
        if !matches!(self.request.stage, ActionStage::Execution) {
            self.check_evidence()?;
        }
        if matches!(
            self.request.recording,
            RecordingMode::VolatileCriticalException
        ) {
            self.check_volatile(grant)?;
        }
        Ok(AuthorizationBasis::StandingGrant {
            policy,
            grant: grant.reference(),
        })
    }
}

fn decide(
    context: &AuthorizationContext<'_>,
    request: &ActionRequest<'_>,
) -> Result<Authorization, RefusalReason> {
    let plan: &Plan = request.plan;
    let step: &PlannedStep = plan
        .steps
        .iter()
        .find(|step| &step.step_id == request.step_id)
        .ok_or(RefusalReason::StepNotInPlan)?;
    let binding: &TargetBinding = plan
        .targets
        .iter()
        .find(|target| target.target_id == step.target_id)
        .map(|target| &target.binding)
        .ok_or(RefusalReason::StepNotInPlan)?;
    let class: &ActionClass = &step.action_class;
    let trigger: &TriggerClass = &plan.trigger.class;
    let recognized: bool = class.is_recognized()
        && trigger.is_recognized()
        && request.recording.is_recognized()
        && plan.limits.escalation.is_recognized();
    if !recognized {
        return Err(RefusalReason::UnsupportedValue);
    }
    if request.principal != context.state.principal || plan.principal.uid != request.principal {
        return Err(RefusalReason::WrongPrincipal);
    }
    let active: &ActiveRevision = context
        .state
        .active
        .as_ref()
        .ok_or(RefusalReason::NoActivePolicyRevision)?;
    if plan.authority.policy_revision != active.revision.revision_id {
        return Err(RefusalReason::PolicyRevisionMismatch);
    }
    let running: bool = matches!(request.stage, ActionStage::Execution);
    if !running && plan.is_expired(context.clock.clock) {
        return Err(RefusalReason::PlanExpired);
    }
    if !class.accepts_trigger(trigger) {
        return Err(RefusalReason::UnsupportedValue);
    }
    if matches!(request.recording, RecordingMode::VolatileCriticalException)
        && !critical_exception_applies(class, trigger)
    {
        return Err(RefusalReason::VolatileExceptionNotApplicable);
    }
    let checked: StepCheck<'_> = StepCheck {
        context,
        request,
        step,
        binding,
        active,
    };
    let basis: AuthorizationBasis = match trigger {
        TriggerClass::Manual => checked.manual()?,
        TriggerClass::DiskPressure | TriggerClass::ScheduledEviction => {
            checked.automatic(PolicyId::DiskGuard)?
        }
        TriggerClass::GlobalCriticalMemory | TriggerClass::ApplicationBudget => {
            checked.automatic(PolicyId::MemoryGuard)?
        }
        TriggerClass::Unrecognized(_) => return Err(RefusalReason::UnsupportedValue),
    };
    Ok(Authorization {
        basis,
        policy_revision: active.revision.revision_id.clone(),
        action_class: class.clone(),
        recording: request.recording.clone(),
    })
}

pub fn authorize(
    context: &AuthorizationContext<'_>,
    request: &ActionRequest<'_>,
) -> Result<Authorization, Refusal> {
    decide(context, request).map_err(|reason| Refusal {
        reason,
        stage: request.stage.clone(),
        plan_id: request.plan.plan_id.clone(),
        step_id: request.step_id.clone(),
    })
}
