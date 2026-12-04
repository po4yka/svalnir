use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::budget::{LeaseResource, ResourceLease, WorkCharge};
use super::checked::{Check, Checked};
use super::class::ActionClass;
use super::journal::critical_exception_applies;
use super::owner::check_owner_binding;
use super::plan::{
    ClientRole, Escalation, ExecutorRole, PLAN_SCHEMA_VERSION, PlanError, PlanTarget, Principal,
    TargetBinding, Trigger, check_application_binding, check_file_binding, check_process_binding,
    check_trigger_identities, step_agrees_with_escalation,
};
use crate::authority::AuthorityBinding;
use crate::digest::ContentDigest;
use crate::encoding::wire_enum;
use crate::id::{
    AdapterId, BootId, ClockDomainId, ExecutorEpochId, IncidentId, OperationId, PlanId, StepId,
};
use crate::quantity::Nanoseconds;
use crate::time::MonotonicNanos;

wire_enum! {
    RecordingMode {
        Durable => "durable",
        VolatileCriticalException => "volatile_critical_exception",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Correlation {
    pub plan_id: PlanId,
    pub plan_digest: ContentDigest,
    pub operation_id: OperationId,
    pub step_id: StepId,
    pub parent_operation_id: Option<OperationId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBinding {
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
    pub executor_epoch: ExecutorEpochId,
    pub observed_at: MonotonicNanos,
    pub valid_until: MonotonicNanos,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reservation {
    Work { charge: WorkCharge },
    ApplicationSlot { incident_id: Option<IncidentId> },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepLimits {
    pub reservation: Reservation,
    pub deadline: MonotonicNanos,
    pub grace: Option<Nanoseconds>,
    pub verification_window: Nanoseconds,
    pub escalation: Escalation,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeContent {
    pub schema_version: u32,
    pub action_class: ActionClass,
    pub adapter: AdapterId,
    pub correlation: Correlation,
    pub principal: Principal,
    pub executor: ExecutorRole,
    pub authority: AuthorityBinding,
    pub trigger: Trigger,
    pub target: PlanTarget,
    pub evidence: EvidenceBinding,
    pub limits: StepLimits,
    pub leases: Vec<ResourceLease>,
    pub recording: RecordingMode,
}

pub type RequestEnvelope = Checked<EnvelopeContent>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EnvelopeError {
    #[error("the schema version of the envelope is not supported")]
    SchemaVersion,
    #[error("the envelope has a value that this build does not recognize")]
    Unrecognized,
    #[error("the trigger does not agree with the action class")]
    Trigger,
    #[error("the action class does not agree with the force strategy")]
    Escalation,
    #[error("the target or the reservation does not agree with the action class")]
    Target,
    #[error("the privilege grant does not agree with the executor")]
    Authority,
    #[error("the validity of the evidence is empty")]
    Evidence,
    #[error("the leases do not agree with the operation")]
    Lease,
    #[error("volatile recording is not permitted for the request")]
    Recording,
}

impl Check for EnvelopeContent {
    type Error = EnvelopeError;

    fn check(&self) -> Result<(), EnvelopeError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(EnvelopeError::SchemaVersion);
        }
        let recognized: bool = self.action_class.is_recognized()
            && self.trigger.class.is_recognized()
            && self.principal.role.is_recognized()
            && self.executor.is_recognized()
            && self.limits.escalation.is_recognized()
            && self.recording.is_recognized();
        if !recognized {
            return Err(EnvelopeError::Unrecognized);
        }
        check_trigger_identities(&self.trigger).map_err(|_| EnvelopeError::Trigger)?;
        if !self.action_class.accepts_trigger(&self.trigger.class) {
            return Err(EnvelopeError::Trigger);
        }
        if self.trigger.class.is_automatic() {
            if !matches!(self.principal.role, ClientRole::Agent) {
                return Err(EnvelopeError::Trigger);
            }
            if self.authority.action_grants.is_empty() {
                return Err(EnvelopeError::Authority);
            }
        }
        if !step_agrees_with_escalation(
            &self.action_class,
            &self.limits.escalation,
            self.limits.grace,
        ) {
            return Err(EnvelopeError::Escalation);
        }
        self.check_target()?;
        let is_helper: bool = matches!(self.executor, ExecutorRole::Helper);
        if self.authority.privilege_grant.is_some() != is_helper {
            return Err(EnvelopeError::Authority);
        }
        if self.evidence.observed_at >= self.evidence.valid_until {
            return Err(EnvelopeError::Evidence);
        }
        let lease_agrees = |lease: &ResourceLease| {
            lease.owner == self.correlation.operation_id
                && lease.executor_epoch == self.evidence.executor_epoch
        };
        if self.leases.is_empty() || !self.leases.iter().all(lease_agrees) {
            return Err(EnvelopeError::Lease);
        }
        if !self.holds_target_domain() {
            return Err(EnvelopeError::Lease);
        }
        if matches!(self.recording, RecordingMode::VolatileCriticalException)
            && !critical_exception_applies(&self.action_class, &self.trigger.class)
        {
            return Err(EnvelopeError::Recording);
        }
        Ok(())
    }
}

impl EnvelopeContent {
    fn check_target(&self) -> Result<(), EnvelopeError> {
        let uid = self.principal.uid;
        let binding_error = |error: PlanError| match error {
            PlanError::Unrecognized => EnvelopeError::Unrecognized,
            _ => EnvelopeError::Target,
        };
        let target_agrees: bool = match (&self.target.binding, &self.limits.reservation) {
            (TargetBinding::File(file), Reservation::Work { charge }) => {
                check_file_binding(&self.action_class, file, uid, &self.executor)
                    .map_err(binding_error)?;
                charge == &file.charge
            }
            (
                TargetBinding::Application(application),
                Reservation::ApplicationSlot { incident_id },
            ) => {
                check_application_binding(application, uid, &self.executor)
                    .map_err(binding_error)?;
                self.action_class.is_application_intervention()
                    && incident_id == &self.trigger.incident_id
            }
            (TargetBinding::Process(process), Reservation::ApplicationSlot { incident_id }) => {
                check_process_binding(process, uid, &self.executor, &self.trigger.class).map_err(
                    |error| match error {
                        PlanError::Trigger => EnvelopeError::Trigger,
                        other => binding_error(other),
                    },
                )?;
                self.action_class.is_application_intervention()
                    && incident_id == &self.trigger.incident_id
            }
            (TargetBinding::OwnerOperation(owner), Reservation::Work { charge }) => {
                check_owner_binding(
                    owner,
                    uid,
                    &self.executor,
                    self.trigger.class.is_automatic(),
                    owner.command_deadline,
                )
                .map_err(|error| match error {
                    PlanError::Trigger => EnvelopeError::Trigger,
                    other => binding_error(other),
                })?;
                matches!(self.action_class, ActionClass::RunOwnerOperation)
                    && charge == &owner.charge
            }
            _ => false,
        };
        if !target_agrees {
            return Err(EnvelopeError::Target);
        }
        Ok(())
    }

    fn holds_target_domain(&self) -> bool {
        let holds =
            |resource: &LeaseResource| self.leases.iter().any(|lease| &lease.resource == resource);
        match &self.target.binding {
            TargetBinding::File(file) => holds(&LeaseResource::CleanupRoot(file.root_id.clone())),
            TargetBinding::OwnerOperation(owner) => {
                holds(&LeaseResource::CleanupRoot(owner.root_id.clone()))
            }
            TargetBinding::Application(application) => application.members.iter().all(|member| {
                holds(&LeaseResource::ProcessGeneration(
                    member.generation_id.clone(),
                ))
            }),
            TargetBinding::Process(binding) => holds(&LeaseResource::ProcessGeneration(
                binding.process.generation_id.clone(),
            )),
        }
    }
}
