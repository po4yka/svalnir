//! The dispatch of the steps of the active operation.
//!
//! For each step, in this sequence: the boundary check, the intent, the
//! dispatch consumption with its budget charge, the final check, the
//! executor call, and the record of the outcome. A step changes only
//! through the functions of [`Operation`], so each state is one that the
//! state machine of `docs/ACTION_CONTRACTS.md` section 6 permits.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use svalnir_core::action::{
    ActionClass, ActionError, ActionStage, Attribution, CapacityEffect, Checked, Correlation,
    DispatchConsumption, DispatchReceipt, DispatchState, Durability, EffectEvidence,
    EnvelopeContent, ErrorFamily, Escalation, EvidenceBinding, NativeResult, Operation,
    OperationState, PLAN_SCHEMA_VERSION, PlanTarget, PlannedStep, RequestEnvelope, Reservation,
    ResourceEffect, StepLimits, StepState, StopReason, TargetBinding, TargetEffect, TargetResult,
    TargetResultRecord, ToolEstimateEffect, VolatileJournal, VolatileJournalError, WorkCharge,
};
use svalnir_core::grant::{ActionRequest, RefusalReason};
use svalnir_core::id::{OperationId, StepId, TargetId, VolumeId};
use svalnir_core::process::ProcessIdentity;
use svalnir_core::quantity::ByteDelta;
use svalnir_core::state::PressureState;
use svalnir_core::time::MonotonicNanos;

use super::board::{Phase, StopAcknowledgement, StopView, WorkTotals};
use super::core::{
    Active, Coordinator, GracefulOutcome, MAX_MEASURED_VOLUMES, Observing, OwnerRunning,
};
use super::error::{action_error, action_error_with, code};
use super::ledger::Benefit;
use super::ports::{CoordinatorJournal, ForegroundCheck, TimeReading, TriggerStanding};
use crate::executor::fs::{
    AdmittedStep, ExecutionFault, FsTargetOutcome, ProcessedWork, StepOutcome, Stop,
};
use crate::executor::owner::{
    AdmittedOwnerStep, OwnerFault, OwnerOutcome, OwnerPoll, OwnerRun, OwnerStepOutcome,
    code as owner_code,
};
use crate::executor::process::{
    ExecutorError, GracefulRecord, NextStep, StepInput, StepReport, StepRun, StopRequest,
};
use crate::fault::fault_point;
use crate::journal::DescendantChange;
use crate::rules::ProducerActivity;
use crate::rules::in_use::UnitUse;
use crate::rules::projects::{UNIT_ABSENT, UnitRecheck};
use crate::rules::worktrees::WorktreeStage;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::rule::RuleRef;

/// The result of one unit of work on the active operation.
#[derive(Debug)]
pub(super) enum Advance {
    /// The operation has more work that can start now.
    Continue(Box<Active>),
    /// The operation waits until a time.
    Wait(Box<Active>, MonotonicNanos),
    /// The operation left the active place: it is settled, or it is
    /// parked for reconciliation.
    Finished,
}

/// A defect: a record that the contract types rejected. The operation is
/// parked, and a restart reconciles it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fault;

/// What follows one step.
#[derive(Debug)]
enum StepEnd {
    /// The step has its result. The next step follows.
    Next,
    /// The operation stops. Each step with no result is skipped.
    Stop(StopReason, Option<ActionError>),
    /// The step waits until a time.
    Wait(MonotonicNanos),
}

/// A filesystem step that an executor can do.
enum Admitted<'a> {
    File(AdmittedStep<'a>),
    Owner(AdmittedOwnerStep<'a>),
}

/// The interval of the readings of the worker of an owner step.
const OWNER_POLL: Nanoseconds = Nanoseconds::new(100_000_000);

/// The longest interval between two readings of the stop conditions of a
/// running owner command.
const OWNER_CHECK_INTERVAL: Nanoseconds = Nanoseconds::new(1_000_000_000);

/// Whether a refusal of the authorization stops a running owner command.
/// Only the authority stops it: a refusal for the trigger evidence or the
/// plan expiry does not (`docs/ACTION_CONTRACTS.md` section 7). The stage
/// `execution` gives neither of them; the check stays for a defect.
pub(super) fn stops_running_command(reason: RefusalReason) -> bool {
    !matches!(
        reason,
        RefusalReason::PlanExpired
            | RefusalReason::TriggerEvidenceMissing
            | RefusalReason::TriggerEvidenceStale
            | RefusalReason::MeasurementBeforeResume
    )
}

/// A change of one step.
#[derive(Debug, Clone)]
enum Change {
    Advance(StepState, DispatchState),
    Settle(Vec<TargetResult>),
}

fn with_durability(
    results: Vec<TargetResult>,
    durability: &Durability,
) -> Result<Vec<TargetResult>, Fault> {
    results
        .into_iter()
        .map(|result| {
            Checked::new(TargetResultRecord {
                durability: durability.clone(),
                ..result.into_inner()
            })
            .map_err(|_| Fault)
        })
        .collect()
}

fn apply(
    operation: &mut Operation,
    step_id: &StepId,
    change: &Change,
    durability: &Durability,
) -> Result<(), Fault> {
    match change {
        Change::Advance(state, dispatch) => operation
            .advance_step(step_id, state.clone(), dispatch.clone(), durability.clone())
            .map_err(|_| Fault),
        Change::Settle(results) => operation
            .settle_step(
                step_id,
                with_durability(results.clone(), durability)?,
                durability.clone(),
            )
            .map_err(|_| Fault),
    }
}

/// A result for a target that got no call.
pub(super) fn skipped(
    target_id: &TargetId,
    reason: StopReason,
    failure: Option<ActionError>,
) -> Result<TargetResult, Fault> {
    Checked::new(TargetResultRecord {
        target_id: target_id.clone(),
        member: None,
        dispatch: DispatchState::NotSubmitted,
        effect: TargetEffect::Skipped,
        evidence: EffectEvidence::none(),
        attribution: Attribution::NotApplicable,
        durability: Durability::Durable,
        stop_reason: reason,
        failure,
    })
    .map_err(|_| Fault)
}

/// A result for a target whose effect is not known after a call that
/// was, or possibly was, submitted.
pub(super) fn unknown_outcome(
    target_id: &TargetId,
    dispatch: DispatchState,
    failure: ActionError,
) -> Result<TargetResult, Fault> {
    Checked::new(TargetResultRecord {
        target_id: target_id.clone(),
        member: None,
        dispatch,
        effect: TargetEffect::UnknownOutcome,
        evidence: EffectEvidence {
            native: NativeResult::Unavailable,
            ..EffectEvidence::none()
        },
        attribution: Attribution::Possible,
        durability: Durability::Durable,
        stop_reason: StopReason::Failed,
        failure: Some(failure),
    })
    .map_err(|_| Fault)
}

/// The result `UnknownOutcome` for a result whose submission is not
/// certain. The member, the evidence, and the durability stay; a result
/// with a different submission state, or that is `UnknownOutcome`, stays
/// as it is.
fn uncertain_as_unknown(
    active: &Active,
    step: &PlannedStep,
    result: TargetResult,
) -> Result<TargetResult, Fault> {
    if !matches!(result.dispatch, DispatchState::SubmissionUncertain)
        || matches!(result.effect, TargetEffect::UnknownOutcome)
    {
        return Ok(result);
    }
    let record: TargetResultRecord = result.into_inner();
    let failure: ActionError = record.failure.clone().unwrap_or_else(|| {
        action_error_with(
            code::EFFECT_NOT_ESTABLISHED,
            ErrorFamily::Outcome,
            ActionStage::Verification,
            DispatchState::SubmissionUncertain,
            Some(&active.plan.plan_id),
            Some(active.operation.operation_id()),
            Some(&step.step_id),
        )
    });
    Checked::new(TargetResultRecord {
        effect: TargetEffect::UnknownOutcome,
        attribution: Attribution::Possible,
        stop_reason: StopReason::Failed,
        failure: Some(failure.clone()),
        ..record.clone()
    })
    .or_else(|_| {
        // The evidence does not agree with an unknown effect: the result
        // keeps the target and the member only.
        Checked::new(TargetResultRecord {
            evidence: EffectEvidence {
                native: NativeResult::Unavailable,
                ..EffectEvidence::none()
            },
            effect: TargetEffect::UnknownOutcome,
            attribution: Attribution::Possible,
            stop_reason: StopReason::Failed,
            failure: Some(failure),
            ..record
        })
    })
    .map_err(|_| Fault)
}

/// A result for a force step that is not necessary: each member is in
/// its final condition after the graceful step.
fn already_exited(target_id: &TargetId) -> Result<TargetResult, Fault> {
    Checked::new(TargetResultRecord {
        target_id: target_id.clone(),
        member: None,
        dispatch: DispatchState::NotSubmitted,
        effect: TargetEffect::AlreadyExited,
        evidence: EffectEvidence::none(),
        attribution: Attribution::NotApplicable,
        durability: Durability::Durable,
        stop_reason: StopReason::Completed,
        failure: None,
    })
    .map_err(|_| Fault)
}

/// The record of a result with no submitted call, for a step whose
/// dispatch was consumed. Such a step can only go to `NoAction`, so a
/// result with the stop reason `FAILED` gets `TARGET_SKIPPED` and keeps
/// its error: the final check did not permit the target, and no call was
/// issued.
fn without_failed_stop(result: TargetResult) -> Result<TargetResult, Fault> {
    if matches!(result.dispatch, DispatchState::NotSubmitted)
        && matches!(result.stop_reason, StopReason::Failed)
    {
        return Checked::new(TargetResultRecord {
            stop_reason: StopReason::TargetSkipped,
            ..result.into_inner()
        })
        .map_err(|_| Fault);
    }
    Ok(result)
}

/// The stop reason of a refused authorization at a dispatch boundary.
fn stop_reason_of(reason: RefusalReason) -> StopReason {
    match reason {
        RefusalReason::AutomationPaused => StopReason::Paused,
        RefusalReason::PlanExpired => StopReason::DeadlineExpired,
        RefusalReason::NoActivePolicyRevision
        | RefusalReason::PolicyRevisionMismatch
        | RefusalReason::GuardInhibited
        | RefusalReason::GuardNotRequested
        | RefusalReason::ObserveProfile
        | RefusalReason::GuardDisabled
        | RefusalReason::AcceptanceRequired
        | RefusalReason::ActionGrantMismatch
        | RefusalReason::RuleNotRegistered
        | RefusalReason::LayoutNotSupported
        | RefusalReason::RuleModeNotValidated => StopReason::PolicyChanged,
        RefusalReason::TriggerEvidenceMissing
        | RefusalReason::TriggerEvidenceStale
        | RefusalReason::MeasurementBeforeResume => StopReason::TriggerCleared,
        // A revoked, expired, or missing grant, and each other reason.
        _ => StopReason::AuthorityMissing,
    }
}

/// The stop of the filesystem executor for a stop reason of the final
/// check.
fn stop_signal_of(reason: &StopReason) -> Stop {
    match reason {
        StopReason::Paused => Stop::Paused,
        StopReason::PolicyChanged => Stop::PolicyChanged,
        StopReason::TriggerCleared => Stop::TriggerCleared,
        StopReason::DeadlineExpired => Stop::DeadlineExpired,
        StopReason::AuthorityMissing => Stop::AuthorityMissing,
        _ => Stop::Canceled,
    }
}

fn stop_request_of(reason: &StopReason) -> StopRequest {
    match reason {
        StopReason::Paused => StopRequest::Paused,
        StopReason::PolicyChanged => StopRequest::PolicyChanged,
        StopReason::TriggerCleared => StopRequest::TriggerCleared,
        StopReason::DeadlineExpired => StopRequest::DeadlineExpired,
        StopReason::AuthorityMissing => StopRequest::AuthorityMissing,
        _ => StopRequest::Canceled,
    }
}

/// Adds the work of one target to the totals of an operation. A sum that
/// does not fit makes the totals inexact.
fn add_work(totals: &mut WorkTotals, work: &ProcessedWork) {
    let mut exact: bool = work.exact;
    let entries = [
        (&mut totals.removed_entries, work.removed_entries),
        (&mut totals.trashed_entries, work.trashed_entries),
    ];
    for (sum, part) in entries {
        match sum.checked_add(part) {
            Some(next) => *sum = next,
            None => exact = false,
        }
    }
    let sizes = [
        (
            &mut totals.removed_logical_bytes,
            work.removed_logical_bytes,
        ),
        (
            &mut totals.removed_allocated_bytes,
            work.removed_allocated_bytes,
        ),
    ];
    for (sum, part) in sizes {
        match sum.checked_add(part) {
            Some(next) => *sum = next,
            None => exact = false,
        }
    }
    totals.exact &= exact;
}

/// The charge, the rule, and the path of the use check of a step of a
/// filesystem class: the entry of a file target, or the scope root of an
/// owner operation. `None` for a target of a process intervention.
fn filesystem_scope(binding: &TargetBinding) -> Option<(WorkCharge, Option<RuleRef>, PathBuf)> {
    match binding {
        TargetBinding::File(file) => Some((
            file.charge,
            file.rule.clone(),
            file.root_path
                .to_path_buf()
                .join(file.relative_entry.to_path_buf()),
        )),
        TargetBinding::OwnerOperation(owner) => Some((
            owner.charge,
            Some(owner.rule.clone()),
            owner.root_path.to_path_buf(),
        )),
        TargetBinding::Application(_) | TargetBinding::Process(_) => None,
    }
}

fn coding_agent_directory_refusal(
    plan: &svalnir_core::action::Plan,
    path: &Path,
) -> Option<&'static str> {
    let mut own_marker = None;
    if let Some(worktree) = &plan.worktree {
        if worktree.record.to_path_buf() == path {
            return None;
        }
        own_marker = worktree
            .directory
            .as_ref()
            .filter(|directory| directory.path.to_path_buf() == path)
            .map(|directory| directory.dot_git);
    }
    match crate::rules::nested_git::check_trash_directory(path, own_marker) {
        Ok(()) => None,
        Err(Ok(_)) => Some("coding_agent_repository_target"),
        Err(Err(_)) => Some("coding_agent_check_incomplete"),
    }
}

fn is_force(step: &PlannedStep) -> bool {
    matches!(step.action_class, ActionClass::ForceApplicationExit)
}

impl<J: CoordinatorJournal> Coordinator<J> {
    /// Applies a change of one step and records it.
    ///
    /// A durable operation writes the record to the journal first. When
    /// the write fails, the step keeps the change in memory with the
    /// durability `persistence_failed`, and a later boundary writes it
    /// again. A volatile operation writes to the volatile record.
    fn record(
        &mut self,
        active: &mut Active,
        step_id: &StepId,
        change: &Change,
    ) -> Result<(), Fault> {
        let operation_id: OperationId = active.operation.operation_id().clone();
        if active.volatile {
            apply(
                &mut active.operation,
                step_id,
                change,
                &Durability::Volatile,
            )?;
            if let Some(step) = active.operation.step(step_id) {
                // The volatile record is degraded history already. A step
                // that it does not take stays in memory.
                let _kept: Result<(), VolatileJournalError> =
                    self.volatile.record_step(&operation_id, step);
            }
            return Ok(());
        }
        if !active.unsaved.contains(step_id) {
            let mut next: Operation = active.operation.clone();
            apply(&mut next, step_id, change, &Durability::Durable)?;
            fault_point!(BeforeStepResult if matches!(change, Change::Settle(_)));
            let saved: bool = next
                .step(step_id)
                .is_some_and(|step| self.journal.record_step(&operation_id, step).is_ok());
            if saved {
                active.operation = next;
                return Ok(());
            }
        }
        apply(
            &mut active.operation,
            step_id,
            change,
            &Durability::PersistenceFailed,
        )?;
        active.unsaved.insert(step_id.clone());
        active.degraded = true;
        Ok(())
    }

    /// Writes the step records that an earlier write did not save.
    /// Returns true when the journal has each record.
    fn flush(&mut self, active: &mut Active) -> bool {
        let operation_id: OperationId = active.operation.operation_id().clone();
        let pending: Vec<StepId> = active.unsaved.iter().cloned().collect();
        for step_id in pending {
            let saved: bool = active
                .operation
                .step(&step_id)
                .is_some_and(|step| self.journal.record_step(&operation_id, step).is_ok());
            if !saved {
                return false;
            }
            active.unsaved.remove(&step_id);
        }
        true
    }

    fn envelope(&self, active: &Active, step: &PlannedStep) -> Result<RequestEnvelope, Fault> {
        let plan = &active.plan;
        let target: PlanTarget = plan.target(&step.target_id).cloned().ok_or(Fault)?;
        let (adapter, reservation) = match &target.binding {
            TargetBinding::File(file) => (
                self.config.filesystem_adapter.clone(),
                Reservation::Work {
                    charge: file.charge,
                },
            ),
            TargetBinding::OwnerOperation(owner) => (
                self.config.owner_adapter.clone(),
                Reservation::Work {
                    charge: owner.charge,
                },
            ),
            // A process target is manual, so its slot has no incident.
            TargetBinding::Application(_) | TargetBinding::Process(_) => (
                self.config.process_adapter.clone(),
                Reservation::ApplicationSlot {
                    incident_id: plan.trigger.incident_id.clone(),
                },
            ),
        };
        Checked::new(EnvelopeContent {
            schema_version: PLAN_SCHEMA_VERSION,
            action_class: step.action_class.clone(),
            adapter,
            correlation: Correlation {
                plan_id: plan.plan_id.clone(),
                plan_digest: plan.digest().clone(),
                operation_id: active.operation.operation_id().clone(),
                step_id: step.step_id.clone(),
                parent_operation_id: None,
            },
            principal: plan.principal.clone(),
            executor: plan.executor.clone(),
            authority: plan.authority.clone(),
            trigger: plan.trigger.clone(),
            target,
            evidence: EvidenceBinding {
                clock_domain: plan.validity.clock_domain.clone(),
                boot_id: plan.validity.boot_id.clone(),
                executor_epoch: self.epoch.clone(),
                observed_at: plan.validity.created_at,
                valid_until: plan.validity.expires_at,
            },
            limits: StepLimits {
                reservation,
                deadline: active.deadline,
                grace: plan.limits.grace,
                verification_window: plan.limits.verification_window,
                escalation: plan.limits.escalation.clone(),
            },
            leases: active.leases.clone(),
            recording: active.recording(),
        })
        .map_err(|_| Fault)
    }

    /// The check of a dispatch boundary: the stop request, the deadline,
    /// the plan expiry, the leases, the trigger, and the authorization.
    /// `Some` is the reason to dispatch no further step.
    fn boundary(
        &self,
        active: &Active,
        step: &PlannedStep,
        stage: &ActionStage,
        time: &TimeReading,
    ) -> Option<StopReason> {
        let operation_id: &OperationId = active.operation.operation_id();
        if let Some(stop) = &active.stop {
            return Some(stop.reason.clone());
        }
        if self.board.stop_requested(operation_id) {
            return Some(StopReason::Canceled);
        }
        let now: MonotonicNanos = time.clock.now;
        if now >= active.deadline
            || active.plan.is_expired(&time.clock)
            || !self.ledger.holds(&active.leases, operation_id, now)
        {
            return Some(StopReason::DeadlineExpired);
        }
        let mut incident = None;
        let mut evidence = None;
        if active.is_automatic() {
            match self.authority.trigger(&active.plan, time) {
                TriggerStanding::Holds(stamp) => evidence = Some(stamp),
                TriggerStanding::Cleared | TriggerStanding::Unknown => {
                    return Some(StopReason::TriggerCleared);
                }
            }
            incident = active
                .plan
                .trigger
                .incident_id
                .as_ref()
                .and_then(|incident_id| self.authority.incident(incident_id));
        }
        let recording = active.recording();
        let request = ActionRequest {
            principal: active.principal.uid,
            plan: &active.plan,
            step_id: &step.step_id,
            stage: stage.clone(),
            approval: Some(&active.approval),
            recording: &recording,
            incident: incident.as_ref(),
            evidence: evidence.as_ref(),
        };
        self.authority
            .authorize(&request, time)
            .err()
            .map(|refusal| stop_reason_of(refusal.reason))
    }

    /// The final check immediately before a call: the boundary check and
    /// the durable stop fence, which a different process can write.
    ///
    /// The check reads the time again. The measurements, the intent, and
    /// the dispatch consumption are between the first check of the step
    /// and this one, and a storage transaction can take long: a deadline,
    /// a plan expiry, a lease, or a grant can end in that interval. With
    /// no time, no call is issued.
    fn final_check(&self, active: &Active, step: &PlannedStep) -> Option<StopReason> {
        let Some(time) = self.clock.now() else {
            return Some(StopReason::DeadlineExpired);
        };
        let time: &TimeReading = &time;
        if let Some(reason) = self.boundary(active, step, &ActionStage::Dispatch, time) {
            return Some(reason);
        }
        if active.volatile {
            return None;
        }
        // A fence that cannot be read permits no dispatch.
        match self.journal.has_stop_fence(active.operation.operation_id()) {
            Ok(false) => None,
            Ok(true) | Err(_) => Some(StopReason::Canceled),
        }
    }

    fn step_error(
        active: &Active,
        step: &PlannedStep,
        text: &str,
        family: ErrorFamily,
        stage: ActionStage,
    ) -> ActionError {
        action_error(
            text,
            family,
            stage,
            Some(&active.plan.plan_id),
            Some(active.operation.operation_id()),
            Some(&step.step_id),
        )
    }

    /// Records the intent and consumes the dispatch of a step. `Ok(Ok)`
    /// is the receipt of a consumption by this call. `Ok(Err)` ends the
    /// step with no call.
    fn consume(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        envelope: &RequestEnvelope,
    ) -> Result<Result<DispatchReceipt, StepEnd>, Fault> {
        let step_id: &StepId = &step.step_id;
        let operation_id: OperationId = active.operation.operation_id().clone();
        if active.volatile {
            let Ok(receipt) = self.volatile.record_intent_and_consumption(envelope) else {
                let error = Self::step_error(
                    active,
                    step,
                    code::VOLATILE_RECORD_REFUSED,
                    ErrorFamily::Recording,
                    ActionStage::Intent,
                );
                return Ok(Err(StepEnd::Stop(StopReason::Failed, Some(error))));
            };
            return match receipt.consumption {
                DispatchConsumption::Consumed => {
                    active
                        .operation
                        .advance_step(
                            step_id,
                            StepState::DispatchConsumed,
                            DispatchState::NotSubmitted,
                            Durability::Volatile,
                        )
                        .map_err(|_| Fault)?;
                    fault_point!(AfterVolatileConsume);
                    Ok(Ok(receipt))
                }
                DispatchConsumption::Fenced => {
                    if active.stop.is_none() {
                        active.stop = Some(StopView {
                            reason: StopReason::Canceled,
                            acknowledgement: StopAcknowledgement::CurrentInstance,
                        });
                    }
                    Ok(Err(StepEnd::Stop(StopReason::Canceled, None)))
                }
                // A different caller consumed the step.
                DispatchConsumption::AlreadyConsumed => Err(Fault),
            };
        }
        // Fail closed: with no durable intent the step does not run.
        fault_point!(BeforeIntent);
        if self.journal.commit_intent(envelope).is_err() {
            let error = Self::step_error(
                active,
                step,
                code::INTENT_NOT_RECORDED,
                ErrorFamily::Recording,
                ActionStage::Intent,
            );
            return Ok(Err(StepEnd::Stop(StopReason::Failed, Some(error))));
        }
        active
            .operation
            .advance_step(
                step_id,
                StepState::IntentCommitted,
                DispatchState::NotSubmitted,
                Durability::Durable,
            )
            .map_err(|_| Fault)?;
        fault_point!(AfterIntent);
        let Ok(receipt) = self.journal.consume_dispatch(&operation_id, step_id) else {
            let error = Self::step_error(
                active,
                step,
                code::DISPATCH_NOT_RECORDED,
                ErrorFamily::Recording,
                ActionStage::Dispatch,
            );
            return Ok(Err(StepEnd::Stop(StopReason::Failed, Some(error))));
        };
        match receipt.consumption {
            DispatchConsumption::Consumed => {
                active
                    .operation
                    .advance_step(
                        step_id,
                        StepState::DispatchConsumed,
                        DispatchState::NotSubmitted,
                        receipt.durability.clone(),
                    )
                    .map_err(|_| Fault)?;
                fault_point!(AfterConsume);
                Ok(Ok(receipt))
            }
            DispatchConsumption::Fenced => {
                active.stop = Some(StopView {
                    reason: StopReason::Canceled,
                    acknowledgement: StopAcknowledgement::DurableFence,
                });
                Ok(Err(StepEnd::Stop(StopReason::Canceled, None)))
            }
            // A different caller consumed the step. This caller issues no
            // call, and it does not know the effect of the other one.
            DispatchConsumption::AlreadyConsumed => Err(Fault),
        }
    }

    /// Ends a consumed step with no call: the charge goes back to the
    /// reservation, and the step gets a skipped result.
    fn end_without_call(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        charge: Option<WorkCharge>,
        charged: bool,
        reason: StopReason,
        failure: Option<ActionError>,
    ) -> Result<(), Fault> {
        if charged {
            self.ledger
                .refund(&mut active.hold, charge)
                .map_err(|_| Fault)?;
        }
        let result: TargetResult = skipped(&step.target_id, reason, failure)?;
        self.record(active, &step.step_id, &Change::Settle(vec![result]))
    }

    /// Charges the budget of a step whose dispatch was consumed. `None`
    /// means that no allowance has room: the step then ended with a
    /// skipped result and no call.
    fn charge_consumed(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        charge: Option<WorkCharge>,
    ) -> Result<Option<bool>, Fault> {
        if let Ok(charged) = self.ledger.charge(&mut active.hold, charge) {
            return Ok(Some(charged));
        }
        let error = Self::step_error(
            active,
            step,
            code::BUDGET_EXHAUSTED,
            ErrorFamily::Limits,
            ActionStage::Dispatch,
        );
        self.end_without_call(
            active,
            step,
            charge,
            false,
            StopReason::TargetSkipped,
            Some(error),
        )?;
        Ok(None)
    }

    /// The target result of a filesystem call, with its work added to the
    /// totals of the operation.
    fn filesystem_result(
        active: &mut Active,
        step: &PlannedStep,
        outcome: StepOutcome,
    ) -> Result<TargetResult, Fault> {
        match outcome {
            Ok(FsTargetOutcome { result, work, .. }) => {
                add_work(&mut active.work, &work);
                Ok(result)
            }
            Err(fault) if matches!(fault.dispatch, DispatchState::NotSubmitted) => skipped(
                &step.target_id,
                StopReason::TargetSkipped,
                Some(Self::step_error(
                    active,
                    step,
                    code::EXECUTOR_FAULT,
                    ErrorFamily::Outcome,
                    ActionStage::Execution,
                )),
            ),
            Err(fault) => {
                // The calls of the target ran before the fault: their
                // work is in the totals of the operation.
                add_work(&mut active.work, &fault.work);
                Self::faulted(active, step, *fault)
            }
        }
    }

    /// The result of a target whose executor call was, or possibly was,
    /// submitted and gave no consistent record.
    fn faulted(
        active: &Active,
        step: &PlannedStep,
        fault: ExecutionFault,
    ) -> Result<TargetResult, Fault> {
        unknown_outcome(
            &step.target_id,
            fault.dispatch.clone(),
            action_error_with(
                code::EXECUTOR_FAULT,
                ErrorFamily::Outcome,
                ActionStage::Execution,
                fault.dispatch,
                Some(&active.plan.plan_id),
                Some(active.operation.operation_id()),
                Some(&step.step_id),
            ),
        )
    }

    /// The checks of the rule for a file target, immediately before its
    /// step, after the use check: for example the layout and the protected
    /// children of a unit of a project directory. `None` permits the step.
    fn rule_recheck(
        &self,
        rule: &RuleRef,
        file: &svalnir_core::action::FileBinding,
        trigger: &svalnir_core::action::TriggerClass,
    ) -> Option<(&'static str, ErrorFamily)> {
        let root: PathBuf = file.root_path.to_path_buf();
        let path: PathBuf = root.join(file.relative_entry.to_path_buf());
        match self.authority.unit_recheck(
            rule,
            file.layout.as_deref(),
            &root,
            &path,
            &file.repositories,
            trigger,
        ) {
            UnitRecheck::Passed => None,
            UnitRecheck::Refused(code) => Some((code, ErrorFamily::Eligibility)),
            UnitRecheck::Unknown(code) => Some((code, ErrorFamily::Evidence)),
            UnitRecheck::Absent => Some((UNIT_ABSENT, ErrorFamily::Evidence)),
        }
    }

    /// The checks of the scope root of an owner step immediately before
    /// its start: the marker of the producer and the guards of the rule
    /// ([`crate::rules::producers::scope_evidence`]). `Some` is the code
    /// and the family of the refusal.
    fn owner_recheck(
        &self,
        owner: &svalnir_core::action::OwnerOperationBinding,
    ) -> Option<(&'static str, ErrorFamily)> {
        let locations = self.authority.protected_locations();
        let Some(home) = locations.home_directory() else {
            return Some((code::OWNER_BINDING_MISMATCH, ErrorFamily::Evidence));
        };
        crate::rules::producers::scope_evidence(
            (&owner.rule, owner.operation),
            &owner.root_path.to_path_buf(),
            (home, &locations),
            owner.owner,
            &crate::rules::producers::BindingFacts {
                selection: owner.selection.as_deref(),
                root_owner: owner.root_owner,
                has_estimate: owner.tool_estimate.is_some(),
            },
        )
        .err()
        .map(|code| (code, ErrorFamily::Eligibility))
    }

    fn fresh_check_refused(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        (charge, charged): (Option<WorkCharge>, bool),
        rule: Option<&RuleRef>,
        (binding, use_path): (&TargetBinding, &Path),
    ) -> Result<bool, Fault> {
        if self.rule_check_refused(active, step, (charge, charged), rule, (binding, use_path))? {
            return Ok(true);
        }
        if step.action_class == ActionClass::DeleteSelectedFiles
            && self
                .authority
                .protected_locations()
                .home_directory()
                .is_some_and(|home| use_path.starts_with(home.join(".Trash")))
        {
            let reason = match self.authority.unit_use(use_path) {
                UnitUse::NotInUse => None,
                UnitUse::InUse { .. } => Some((code::UNIT_IN_USE, ErrorFamily::Eligibility)),
                UnitUse::Unknown { .. } => Some((code::UNIT_USE_UNKNOWN, ErrorFamily::Evidence)),
            };
            if let Some((code, family)) = reason {
                self.end_refused(active, step, (charge, charged), code, family)?;
                return Ok(true);
            }
        }
        if active.principal.role == svalnir_core::action::ClientRole::CodingAgent
            && step.action_class == ActionClass::MoveToTrash
            && let TargetBinding::File(file) = binding
            && file.object_type == svalnir_core::action::FileObjectType::Directory
            && let Some(code) = coding_agent_directory_refusal(&active.plan, use_path)
        {
            self.end_refused(
                active,
                step,
                (charge, charged),
                code,
                ErrorFamily::Eligibility,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// The fresh checks of a step with a rule, immediately before its call:
    /// the producer activity and the use check ([`Self::fresh_refusal`]),
    /// then, for a file target, the checks of the rule ([`Self::rule_recheck`]),
    /// for example the layout and the protected children of a unit of a
    /// project directory. Ends the step and returns `true` when a check
    /// refuses it.
    fn rule_check_refused(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        (charge, charged): (Option<WorkCharge>, bool),
        rule: Option<&RuleRef>,
        (binding, use_path): (&TargetBinding, &Path),
    ) -> Result<bool, Fault> {
        // The uninstall plan of one application has no rule; its own checks
        // run before each step (`docs/ACTION_CONTRACTS.md` section 7).
        if let (Some(uninstall), TargetBinding::File(file)) =
            (active.plan.uninstall.clone(), binding)
        {
            let Some((code, family)) = self.uninstall_refusal(active, file, &uninstall) else {
                return Ok(false);
            };
            self.end_refused(active, step, (charge, charged), code, family)?;
            return Ok(true);
        }
        let Some(rule) = rule else {
            return Ok(false);
        };
        let observed: bool = matches!(binding, TargetBinding::OwnerOperation(_))
            && crate::rules::producers::scope_is_observation(rule);
        if let Some((code, family)) = self.fresh_refusal(rule, use_path, observed) {
            let error = Self::step_error(active, step, code, family, ActionStage::Dispatch);
            self.end_without_call(
                active,
                step,
                charge,
                charged,
                StopReason::TargetSkipped,
                Some(error),
            )?;
            return Ok(true);
        }
        if let TargetBinding::OwnerOperation(owner) = binding {
            let Some((code, family)) = self.owner_recheck(owner) else {
                return Ok(false);
            };
            let error = Self::step_error(active, step, code, family, ActionStage::Dispatch);
            self.end_without_call(
                active,
                step,
                charge,
                charged,
                StopReason::TargetSkipped,
                Some(error),
            )?;
            return Ok(true);
        }
        let TargetBinding::File(file) = binding else {
            return Ok(false);
        };
        let refusal: Option<(&'static str, ErrorFamily)> = match active.plan.worktree.as_ref() {
            Some(worktree) => self.worktree_refusal(active, file, worktree),
            None => self.rule_recheck(rule, file, &active.plan.trigger.class),
        };
        let Some((code, family)) = refusal else {
            return Ok(false);
        };
        self.end_refused(active, step, (charge, charged), code, family)?;
        Ok(true)
    }

    /// The check of a step of a duplicate plan (`docs/ACTION_CONTRACTS.md`
    /// section 7, `MoveToTrash`, duplicate plan): the kept copy and the
    /// target must have the sealed objects, sizes, and content digest, and
    /// the target one link. A step with no sealed record is refused. The
    /// reads stop between two blocks when the final check gives a stop
    /// reason, and the check then fails. `None` permits the step.
    fn duplicate_refusal(
        &self,
        active: &Active,
        step: &PlannedStep,
        file: &svalnir_core::action::FileBinding,
        duplicates: &svalnir_core::action::DuplicateBinding,
    ) -> Option<(&'static str, ErrorFamily)> {
        let Some(sealed) = duplicates.target(&step.target_id) else {
            return Some((
                crate::duplicates::recheck::TARGET_CHANGED,
                ErrorFamily::Eligibility,
            ));
        };
        let path: PathBuf = file
            .root_path
            .to_path_buf()
            .join(file.relative_entry.to_path_buf());
        let halted = || self.final_check(active, step).is_some();
        match self
            .authority
            .duplicate_recheck(&path, file.object.as_ref(), sealed, &halted)
        {
            UnitRecheck::Passed => None,
            UnitRecheck::Refused(code) => Some((code, ErrorFamily::Eligibility)),
            UnitRecheck::Unknown(code) => Some((code, ErrorFamily::Evidence)),
            UnitRecheck::Absent => Some((UNIT_ABSENT, ErrorFamily::Evidence)),
        }
    }

    /// The check of a step of a duplicate plan before its Trash call
    /// ([`Self::duplicate_refusal`]). The target and its kept copy are read
    /// again in full; the reads can take long, so the final check runs again
    /// after them. `Some` ends the step: with the stop reason, or skipped
    /// with the refusal. `None` permits the call, also for a plan with no
    /// duplicate binding.
    fn duplicate_step_end(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        binding: &TargetBinding,
        (charge, charged): (Option<WorkCharge>, bool),
    ) -> Result<Option<StepEnd>, Fault> {
        let (Some(duplicates), TargetBinding::File(file)) =
            (active.plan.duplicates.as_ref(), binding)
        else {
            return Ok(None);
        };
        let refusal: Option<(&'static str, ErrorFamily)> =
            self.duplicate_refusal(active, step, file, duplicates);
        if let Some(reason) = self.final_check(active, step) {
            self.end_without_call(active, step, charge, charged, reason.clone(), None)?;
            return Ok(Some(StepEnd::Stop(reason, None)));
        }
        if let Some((code, family)) = refusal {
            self.end_refused(active, step, (charge, charged), code, family)?;
            return Ok(Some(StepEnd::Next));
        }
        Ok(None)
    }

    /// The checks of `git.linked-worktree` before a step of the plan of one
    /// linked worktree (`docs/ACTION_CONTRACTS.md` section 7,
    /// `MoveToTrash`). The step of the directory needs the inspection of
    /// the worktree again with the sealed binding. The step of the record
    /// needs the complete transfer of the directory first, then the sealed
    /// identity of the record and the sealed commit of its `HEAD`. A plan
    /// of a worktree with no directory has the two checks before its one
    /// step. `None` permits the step.
    fn worktree_refusal(
        &self,
        active: &Active,
        file: &svalnir_core::action::FileBinding,
        worktree: &svalnir_core::action::WorktreeBinding,
    ) -> Option<(&'static str, ErrorFamily)> {
        let path: PathBuf = file
            .root_path
            .to_path_buf()
            .join(file.relative_entry.to_path_buf());
        let directory: Option<PathBuf> = worktree
            .directory
            .as_ref()
            .map(|directory| directory.path.to_path_buf());
        let stage: WorktreeStage = match &directory {
            Some(directory) if directory == &path => WorktreeStage::Directory,
            Some(directory) => {
                // The target of the directory, by its bound path.
                let moved: bool = active.plan.targets.iter().any(|target| {
                    matches!(&target.binding, TargetBinding::File(bound)
                        if &bound.root_path.to_path_buf().join(bound.relative_entry.to_path_buf()) == directory)
                        && active.operation.target_results().iter().any(|result| {
                            result.target_id == target.target_id
                                && result.effect == TargetEffect::Trashed
                        })
                });
                if !moved {
                    return Some((
                        crate::rules::worktrees::WORKTREE_DIRECTORY_NOT_MOVED,
                        ErrorFamily::Eligibility,
                    ));
                }
                WorktreeStage::Record
            }
            None => WorktreeStage::Missing,
        };
        match self.authority.worktree_recheck(worktree, stage) {
            UnitRecheck::Passed => None,
            UnitRecheck::Refused(code) => Some((code, ErrorFamily::Eligibility)),
            UnitRecheck::Unknown(code) => Some((code, ErrorFamily::Evidence)),
            UnitRecheck::Absent => Some((UNIT_ABSENT, ErrorFamily::Evidence)),
        }
    }

    /// The checks before a step of the uninstall plan of one application
    /// (`docs/ACTION_CONTRACTS.md` section 7, "Uninstall plan of one
    /// application"): a step of a data entry needs the complete transfer of
    /// the bundle first, and no process of the user may use the bundle or
    /// the target of the step. `None` permits the step.
    fn uninstall_refusal(
        &self,
        active: &Active,
        file: &svalnir_core::action::FileBinding,
        uninstall: &svalnir_core::action::UninstallBinding,
    ) -> Option<(&'static str, ErrorFamily)> {
        let path: PathBuf = file
            .root_path
            .to_path_buf()
            .join(file.relative_entry.to_path_buf());
        let bundle: PathBuf = uninstall.bundle.to_path_buf();
        if path != bundle {
            // The bundle is the target of the first step of the plan.
            let moved: bool = active.plan.steps.first().is_some_and(|first| {
                active.operation.target_results().iter().any(|result| {
                    result.target_id == first.target_id && result.effect == TargetEffect::Trashed
                })
            });
            if !moved {
                return Some((code::APPLICATION_BUNDLE_NOT_MOVED, ErrorFamily::Eligibility));
            }
        }
        // The client checked Full Disk Access of its own process; the
        // process that makes the Trash call checks its own, so a call in a
        // location that macOS guards causes no privacy prompt.
        let home: Option<PathBuf> = self
            .authority
            .protected_locations()
            .home_directory()
            .map(Path::to_path_buf);
        if crate::rules::access_refused(&path, home.as_deref(), executing_full_disk_access()) {
            return Some((crate::rules::ACCESS_NOT_GRANTED, ErrorFamily::Eligibility));
        }
        for checked in [&bundle, &path] {
            match self.authority.unit_use(checked) {
                UnitUse::NotInUse => {}
                UnitUse::InUse { .. } => {
                    return Some((code::APPLICATION_RUNNING, ErrorFamily::Eligibility));
                }
                UnitUse::Unknown { .. } => {
                    return Some((code::APPLICATION_USE_UNKNOWN, ErrorFamily::Evidence));
                }
            }
        }
        None
    }

    /// Ends a file step that a check before the call refused, with no
    /// call. A unit that is gone has the result `AlreadyAbsent`, as a
    /// target that the executor finds absent; each other refusal is a
    /// skipped target with its error.
    fn end_refused(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        (charge, charged): (Option<WorkCharge>, bool),
        code: &str,
        family: ErrorFamily,
    ) -> Result<(), Fault> {
        if code != UNIT_ABSENT {
            let error = Self::step_error(active, step, code, family, ActionStage::Dispatch);
            return self.end_without_call(
                active,
                step,
                charge,
                charged,
                StopReason::TargetSkipped,
                Some(error),
            );
        }
        if charged {
            self.ledger
                .refund(&mut active.hold, charge)
                .map_err(|_| Fault)?;
        }
        let result: TargetResult = Checked::new(TargetResultRecord {
            target_id: step.target_id.clone(),
            member: None,
            dispatch: DispatchState::NotSubmitted,
            effect: TargetEffect::AlreadyAbsent,
            evidence: EffectEvidence::none(),
            attribution: Attribution::NotApplicable,
            durability: Durability::Durable,
            stop_reason: StopReason::Completed,
            failure: None,
        })
        .map_err(|_| Fault)?;
        self.record(active, &step.step_id, &Change::Settle(vec![result]))
    }

    /// The target result of an owner step, with the measurements of its
    /// scope added to the operation.
    fn owner_result(
        active: &mut Active,
        step: &PlannedStep,
        outcome: OwnerStepOutcome,
    ) -> Result<TargetResult, Fault> {
        match outcome {
            Ok(OwnerOutcome {
                result,
                scope,
                exit_status,
                diagnostic_tail,
                tool_estimate,
            }) => {
                if let Some(scope) = scope {
                    active
                        .scope_effects
                        .push(ResourceEffect::ScopeAllocation(scope));
                }
                // The tail is redacted and bounded, and it goes to the log
                // only: the journal does not keep it. A completed command
                // logs it at the level `debug`, each other result at `info`.
                if let Some(tail) = diagnostic_tail {
                    let operation: &str = active.operation.operation_id().as_str();
                    let step_id: &str = step.step_id.as_str();
                    let effect: &str = result.effect.as_str();
                    if matches!(result.effect, TargetEffect::OperationCompleted) {
                        tracing::debug!(
                            operation,
                            step = step_id,
                            exit_status,
                            effect,
                            tail = tail.as_str(),
                            "owner operation ended"
                        );
                    } else {
                        tracing::info!(
                            operation,
                            step = step_id,
                            exit_status,
                            effect,
                            tail = tail.as_str(),
                            "owner operation ended"
                        );
                    }
                }
                let estimate = tool_estimate.or_else(|| {
                    active
                        .plan
                        .targets
                        .iter()
                        .find_map(|target| match &target.binding {
                            TargetBinding::OwnerOperation(owner)
                                if target.target_id == step.target_id =>
                            {
                                owner.tool_estimate
                            }
                            _ => None,
                        })
                });
                if let Some(estimate) = estimate
                    && matches!(result.effect, TargetEffect::OperationCompleted)
                {
                    active
                        .scope_effects
                        .push(ResourceEffect::ToolEstimate(ToolEstimateEffect {
                            target_id: step.target_id.clone(),
                            estimate,
                        }));
                }
                Ok(result)
            }
            Err(fault) if matches!(fault.dispatch, DispatchState::NotSubmitted) => skipped(
                &step.target_id,
                StopReason::TargetSkipped,
                Some(Self::step_error(
                    active,
                    step,
                    code::EXECUTOR_FAULT,
                    ErrorFamily::Outcome,
                    ActionStage::Execution,
                )),
            ),
            Err(fault) => {
                let OwnerFault { dispatch, scope } = *fault;
                if let Some(scope) = scope {
                    active
                        .scope_effects
                        .push(ResourceEffect::ScopeAllocation(scope));
                }
                unknown_outcome(
                    &step.target_id,
                    dispatch.clone(),
                    action_error_with(
                        code::EXECUTOR_FAULT,
                        ErrorFamily::Outcome,
                        ActionStage::Execution,
                        dispatch,
                        Some(&active.plan.plan_id),
                        Some(active.operation.operation_id()),
                        Some(&step.step_id),
                    ),
                )
            }
        }
    }

    /// The stop condition of a running owner command, or `None`: the stop
    /// of the operation, a cancel request, and, at most one time each
    /// second, the lease, the stop fence of the journal, and the authority
    /// records at the stage `execution`. Neither the trigger standing nor
    /// the plan expiry is read.
    fn running_stop(
        &self,
        active: &Active,
        step: &PlannedStep,
        running: &mut OwnerRunning,
        time: &TimeReading,
    ) -> Option<StopReason> {
        let operation_id: &OperationId = active.operation.operation_id();
        if let Some(stop) = &active.stop {
            return Some(stop.reason.clone());
        }
        if self.board.stop_requested(operation_id) {
            return Some(StopReason::Canceled);
        }
        let now: MonotonicNanos = time.clock.now;
        if now < running.next_check {
            return None;
        }
        running.next_check = now.checked_add(OWNER_CHECK_INTERVAL).unwrap_or(now);
        if !self.ledger.holds(&active.leases, operation_id, now) {
            return Some(StopReason::DeadlineExpired);
        }
        match self.journal.has_stop_fence(operation_id) {
            Ok(false) => {}
            Ok(true) | Err(_) => return Some(StopReason::Canceled),
        }
        let incident = active
            .plan
            .trigger
            .incident_id
            .as_ref()
            .and_then(|incident_id| self.authority.incident(incident_id));
        let recording = active.recording();
        let request = ActionRequest {
            principal: active.principal.uid,
            plan: &active.plan,
            step_id: &step.step_id,
            stage: ActionStage::Execution,
            approval: Some(&active.approval),
            recording: &recording,
            incident: incident.as_ref(),
            evidence: None,
        };
        match self.authority.authorize(&request, time) {
            Err(refusal) if stops_running_command(refusal.reason) => {
                Some(stop_reason_of(refusal.reason))
            }
            Ok(_) | Err(_) => None,
        }
    }

    /// Reads the worker of a running owner step one time.
    fn advance_owner(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        mut running: OwnerRunning,
        time: &TimeReading,
    ) -> Result<StepEnd, Fault> {
        if running.stop.is_none()
            && let Some(reason) = self.running_stop(active, step, &mut running, time)
        {
            running.run.stop(stop_signal_of(&reason));
            running.stop = Some(reason);
        }
        let wake: MonotonicNanos = time
            .clock
            .now
            .checked_add(OWNER_POLL)
            .unwrap_or(time.clock.now);
        match running.run.poll() {
            OwnerPoll::Pending => {
                active.owner_run = Some(running);
                Ok(StepEnd::Wait(wake))
            }
            OwnerPoll::Descendants(change) => {
                // The journal keeps each live descendant that the worker
                // found, so a reconciliation and an acknowledgment can find
                // it by its identity. A record that fails makes the
                // recording degraded and the step `UnknownOutcome`, and the
                // record of the command becomes truncated when the journal
                // can still write that.
                let operation_id = active.operation.operation_id().clone();
                if self
                    .journal
                    .record_owner_descendants(&operation_id, &step.step_id, &change)
                    .is_err()
                {
                    active.degraded = true;
                    running.descendants_lost = true;
                    let truncation = DescendantChange {
                        truncated: true,
                        ..DescendantChange::default()
                    };
                    drop(self.journal.record_owner_descendants(
                        &operation_id,
                        &step.step_id,
                        &truncation,
                    ));
                }
                active.owner_run = Some(running);
                Ok(StepEnd::Wait(time.clock.now))
            }
            OwnerPoll::Started(process) => {
                // The process is suspended until the journal has it.
                let recorded: bool = !active.volatile
                    && self
                        .journal
                        .record_owner_process(
                            active.operation.operation_id(),
                            &step.step_id,
                            &process,
                        )
                        .is_ok();
                running.run.recorded(recorded);
                active.owner_run = Some(running);
                Ok(StepEnd::Wait(time.clock.now))
            }
            OwnerPoll::Finished(outcome) => {
                let mut result: TargetResult = Self::owner_result(active, step, *outcome)?;
                if running.descendants_lost
                    && matches!(result.effect, TargetEffect::OperationCompleted)
                {
                    let dispatch: DispatchState = result.dispatch.clone();
                    result = unknown_outcome(
                        &step.target_id,
                        dispatch.clone(),
                        action_error_with(
                            owner_code::OWNER_DESCENDANTS_NOT_RECORDED,
                            ErrorFamily::Recording,
                            ActionStage::Execution,
                            dispatch,
                            Some(&active.plan.plan_id),
                            Some(active.operation.operation_id()),
                            Some(&step.step_id),
                        ),
                    )?;
                }
                self.settle_called(
                    active,
                    step,
                    vec![result],
                    running.charge,
                    running.charged,
                    false,
                )?;
                if let Some(reason) = running.stop {
                    return Ok(StepEnd::Stop(reason, None));
                }
                Ok(StepEnd::Next)
            }
        }
    }

    /// The fresh check of a step whose target a rule found: the producer of
    /// the data must be inactive now, and no process of the user may use
    /// the target at `path`. A producer that became active after the plan
    /// was made inhibits the step, and nothing stops the producer or the
    /// process that uses the target. Each later step has its own check.
    /// `Some` is the code and the family of the refusal.
    fn fresh_refusal(
        &self,
        rule: &RuleRef,
        path: &Path,
        observed: bool,
    ) -> Option<(&'static str, ErrorFamily)> {
        match self.authority.producer_activity(rule) {
            ProducerActivity::Inactive => {}
            ProducerActivity::Active => {
                return Some((code::PRODUCER_ACTIVE, ErrorFamily::Eligibility));
            }
            ProducerActivity::Unknown => {
                return Some((code::PRODUCER_ACTIVITY_UNKNOWN, ErrorFamily::Evidence));
            }
        }
        if observed {
            return None;
        }
        match self.authority.unit_use(path) {
            UnitUse::NotInUse => None,
            UnitUse::InUse { .. } => Some((code::UNIT_IN_USE, ErrorFamily::Eligibility)),
            UnitUse::Unknown { .. } => Some((code::UNIT_USE_UNKNOWN, ErrorFamily::Evidence)),
        }
    }

    /// One step of a filesystem class: a file target, or the scope of an
    /// owner operation (`docs/ACTION_CONTRACTS.md` section 7).
    fn advance_filesystem(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        time: &TimeReading,
    ) -> Result<StepEnd, Fault> {
        let Some(binding) = active
            .plan
            .target(&step.target_id)
            .map(|t| t.binding.clone())
        else {
            return Err(Fault);
        };
        let (charge, rule, use_path) = filesystem_scope(&binding).ok_or(Fault)?;
        let charge: Option<WorkCharge> = Some(charge);
        if let Some(reason) = self.boundary(active, step, &ActionStage::Intent, time) {
            return Ok(StepEnd::Stop(reason, None));
        }
        self.take_baseline(active);
        let envelope: RequestEnvelope = self.envelope(active, step)?;
        let receipt: DispatchReceipt = match self.consume(active, step, &envelope)? {
            Ok(receipt) => receipt,
            Err(end) => return Ok(end),
        };
        // The budget charge belongs to the dispatch consumption.
        let Some(charged) = self.charge_consumed(active, step, charge)? else {
            return Ok(StepEnd::Next);
        };
        if let Some(reason) = self.final_check(active, step) {
            self.end_without_call(active, step, charge, charged, reason.clone(), None)?;
            return Ok(StepEnd::Stop(reason, None));
        }
        let admitted: Option<Admitted<'_>> = match &binding {
            TargetBinding::OwnerOperation(owner) => AdmittedOwnerStep::new(&envelope, &receipt)
                .ok()
                .map(|step| {
                    Admitted::Owner(step.with_report(crate::rules::producers::report_source(
                        owner.rule.id.as_str(),
                    )))
                }),
            _ => AdmittedStep::new(&envelope, &receipt)
                .ok()
                .map(Admitted::File),
        };
        let Some(admitted) = admitted else {
            let error = Self::step_error(
                active,
                step,
                code::EXECUTOR_REFUSED_STEP,
                ErrorFamily::Request,
                ActionStage::Dispatch,
            );
            self.end_without_call(
                active,
                step,
                charge,
                charged,
                StopReason::TargetSkipped,
                Some(error),
            )?;
            return Ok(StepEnd::Next);
        };
        if let Some(end) = self.duplicate_step_end(active, step, &binding, (charge, charged))? {
            return Ok(end);
        }
        if self.fresh_check_refused(
            active,
            step,
            (charge, charged),
            rule.as_ref(),
            (&binding, &use_path),
        )? {
            return Ok(StepEnd::Next);
        }
        let admitted: AdmittedStep<'_> = match admitted {
            Admitted::File(admitted) => admitted,
            // An owner step runs on the worker thread of the owner
            // executor. The coordinator reads it at each later call and
            // does not wait for the command.
            Admitted::Owner(admitted) => {
                let run: OwnerRun = self.owner.begin(&active.roots, admitted);
                active.owner_run = Some(OwnerRunning::new(run, charge, charged, time.clock.now));
                return Ok(StepEnd::Wait(time.clock.now));
            }
        };
        // The executor call. The status board is not locked here. The
        // executor reads the signal between the entries of a directory
        // target. The signal is the final check, read again: the stop
        // request, the deadline, the plan expiry, the leases, the trigger,
        // the authorization, and the durable stop fence.
        let stopped: Cell<Option<StopReason>> = Cell::new(None);
        let outcome: StepOutcome = {
            let active: &Active = active;
            let signal = || -> Option<Stop> {
                let halt: Stop = stop_signal_of(&self.final_check(active, step)?);
                stopped.set(Some(halt.stop_reason()));
                Some(halt)
            };
            self.filesystem.execute(&active.roots, admitted, &signal)
        };
        let result: TargetResult = Self::filesystem_result(active, step, outcome)?;
        self.settle_called(active, step, vec![result], charge, charged, false)?;
        // A stop inside a directory target ends the operation: the target
        // has the result that the executor gave (no call, a part removed,
        // or no effect), and each later step is skipped.
        if let Some(reason) = stopped.take() {
            return Ok(StepEnd::Stop(reason, None));
        }
        active.since_measurement = active.since_measurement.saturating_add(1);
        if active.since_measurement >= self.config.batch_targets.max(1) {
            self.measure(active);
        }
        Ok(StepEnd::Next)
    }

    /// Records the results of a step after its executor call returned.
    fn settle_called(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        results: Vec<TargetResult>,
        charge: Option<WorkCharge>,
        charged: bool,
        verifying: bool,
    ) -> Result<(), Fault> {
        let submitted: bool = results
            .iter()
            .any(|result| matches!(result.dispatch, DispatchState::Submitted));
        let possibly: bool = results
            .iter()
            .any(|result| result.dispatch.is_possibly_submitted());
        let results: Vec<TargetResult> = if possibly {
            results
        } else {
            // The executor established that it issued no call.
            if charged {
                self.ledger
                    .refund(&mut active.hold, charge)
                    .map_err(|_| Fault)?;
            }
            results
                .into_iter()
                .map(without_failed_stop)
                .collect::<Result<_, _>>()?
        };
        if possibly && let (Some(unused), Some(charge)) = (active.unused, charge) {
            active.unused = unused.checked_sub(charge);
        }
        // An effect that the executor saw after a call whose submission is
        // not certain is not the known effect of that call: each such
        // result is `UnknownOutcome` (`docs/ACTION_CONTRACTS.md` section
        // 6). This is also true for one member of a step whose other
        // members have a recorded submission; the aggregation of section 9
        // then gives the step its state.
        let results: Vec<TargetResult> = if possibly {
            results
                .into_iter()
                .map(|result| uncertain_as_unknown(active, step, result))
                .collect::<Result<_, _>>()?
        } else {
            results
        };
        if submitted && !verifying {
            self.record(
                active,
                &step.step_id,
                &Change::Advance(StepState::Verifying, DispatchState::Submitted),
            )?;
        }
        self.record(active, &step.step_id, &Change::Settle(results))
    }

    fn advance_application(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        time: &TimeReading,
    ) -> Result<StepEnd, Fault> {
        // The members of an application target, or the one process of a
        // process target.
        let Some(processes) = active
            .plan
            .target(&step.target_id)
            .and_then(|target| target.binding.processes())
            .map(<[ProcessIdentity]>::to_vec)
        else {
            return Err(Fault);
        };
        let follows_graceful: bool =
            is_force(step) && matches!(active.plan.limits.escalation, Escalation::ForceAfterGrace);
        if follows_graceful {
            Self::restart_grace_after_wake(active, &step.target_id, time);
        }
        let prior: Option<GracefulOutcome> = active.graceful.get(&step.target_id).cloned();
        if follows_graceful
            && let Some(end) = self.before_force(active, step, prior.as_ref(), time)?
        {
            return Ok(end);
        }
        if let Some(reason) = self.boundary(active, step, &ActionStage::Intent, time) {
            return Ok(StepEnd::Stop(reason, None));
        }
        self.take_baseline(active);
        let envelope: RequestEnvelope = self.envelope(active, step)?;
        let receipt: DispatchReceipt = match self.consume(active, step, &envelope)? {
            Ok(receipt) => receipt,
            Err(end) => return Ok(end),
        };
        // One slot for the operation, charged with the dispatch
        // consumption of its first step.
        let Some(charged) = self.charge_consumed(active, step, None)? else {
            let error = Self::step_error(
                active,
                step,
                code::BUDGET_EXHAUSTED,
                ErrorFamily::Limits,
                ActionStage::Dispatch,
            );
            return Ok(StepEnd::Stop(StopReason::Failed, Some(error)));
        };
        if let Some(reason) = self.final_check(active, step) {
            self.end_without_call(active, step, None, charged, reason.clone(), None)?;
            return Ok(StepEnd::Stop(reason, None));
        }
        // Foreground protection, read again immediately before the call of
        // each step of an automatic plan: an application that became the
        // active application in the grace period, for example to answer a
        // save dialog, gets no force step. An unknown state refuses only a
        // force step: a graceful request lets the application decide.
        if let Some((text, family)) = self.foreground_refusal(active, &processes, is_force(step)) {
            let error = Self::step_error(active, step, text, family, ActionStage::Dispatch);
            self.end_without_call(
                active,
                step,
                None,
                charged,
                StopReason::TargetSkipped,
                Some(error),
            )?;
            return Ok(StepEnd::Next);
        }
        // The record is that of the graceful step of this operation: the
        // map of the operation has it, and the executor compares the two
        // identities with the envelope of the force step.
        let operation_id: OperationId = active.operation.operation_id().clone();
        let graceful: Option<GracefulRecord<'_>> = match (&prior, follows_graceful) {
            (Some(prior), true) => prior.submitted_at.map(|submitted_at| GracefulRecord {
                submitted_at,
                operation_id: &operation_id,
                step_id: &prior.step_id,
                results: &prior.results,
            }),
            _ => None,
        };
        let input = StepInput {
            envelope: &envelope,
            receipt: &receipt,
            protection: self.authority.protection(
                &processes,
                envelope
                    .target
                    .binding
                    .leftover_limit(&envelope.trigger.class),
            ),
            graceful,
            stop: None,
        };
        active.step_continuity = Some(time.clock.continuity);
        // The executor call. It issues the request and returns; the exit
        // is observed in the later calls of `step`.
        let run: Result<StepRun, ExecutorError> = self.application.begin(input);
        self.after_begin(active, step, run, charged, time)
    }

    /// The foreground protection of a step of an automatic plan
    /// (`docs/POLICY_SPEC.md` section 10, `docs/ACTION_CONTRACTS.md`
    /// section 8). `None` permits the call. A manual plan has no foreground
    /// protection: the user chose the target.
    fn foreground_refusal(
        &self,
        active: &Active,
        processes: &[ProcessIdentity],
        force: bool,
    ) -> Option<(&'static str, ErrorFamily)> {
        if !active.is_automatic() {
            return None;
        }
        match self.authority.foreground(processes) {
            ForegroundCheck::Foreground => {
                Some((code::TARGET_FOREGROUND, ErrorFamily::Eligibility))
            }
            ForegroundCheck::Unknown if force => {
                Some((code::FOREGROUND_UNKNOWN, ErrorFamily::Evidence))
            }
            ForegroundCheck::Permitted | ForegroundCheck::Unknown => None,
        }
    }

    /// Starts the grace period of a target again when the clock had a
    /// discontinuity after the dispatch of its graceful step.
    ///
    /// The monotonic clock of the coordinator counts the time of a sleep.
    /// A grace period that ended in a sleep gave the application no time
    /// in which it could exit, so the force step is not due at the first
    /// call after the wake: it is permitted after one full grace period
    /// that starts at the discontinuity. A later discontinuity starts the
    /// period again. The execution deadline of the operation still ends
    /// the wait.
    fn restart_grace_after_wake(active: &mut Active, target_id: &TargetId, time: &TimeReading) {
        let Some(grace) = active.plan.limits.grace else {
            return;
        };
        let Some(graceful) = active.graceful.get_mut(target_id) else {
            return;
        };
        let NextStep::Force { not_before } = graceful.next else {
            return;
        };
        if graceful.continuity == Some(time.clock.continuity) {
            return;
        }
        // With no time of the discontinuity, the period starts now.
        let awake_since: MonotonicNanos = time
            .clock
            .last_discontinuity
            .map_or(time.clock.now, |at| at.min(time.clock.now));
        // A time that does not fit the clock is after each deadline.
        let restarted: MonotonicNanos = awake_since
            .checked_add(grace)
            .unwrap_or(MonotonicNanos::new(u64::MAX));
        graceful.next = NextStep::Force {
            not_before: not_before.max(restarted),
        };
        graceful.continuity = Some(time.clock.continuity);
    }

    /// Decides whether the force step of the strategy `force_after_grace`
    /// can start. `Some` ends the step with no dispatch: the grace period
    /// is not complete, a stop request ended the graceful step, or the
    /// force step is not applicable.
    fn before_force(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        prior: Option<&GracefulOutcome>,
        time: &TimeReading,
    ) -> Result<Option<StepEnd>, Fault> {
        let not_applicable = |text: &str, family: ErrorFamily| {
            skipped(
                &step.target_id,
                StopReason::TargetSkipped,
                Some(Self::step_error(
                    active,
                    step,
                    text,
                    family,
                    ActionStage::Dispatch,
                )),
            )
        };
        let result: TargetResult = match prior.map(|graceful| (graceful, graceful.next)) {
            None => not_applicable(code::FORCE_NOT_APPLICABLE, ErrorFamily::Eligibility)?,
            Some((graceful, NextStep::Force { not_before })) => {
                if time.clock.now < not_before {
                    // A stop request and the deadline end the wait.
                    let stopped: Option<StopReason> = match &active.stop {
                        Some(view) => Some(view.reason.clone()),
                        None if self.board.stop_requested(active.operation.operation_id()) => {
                            Some(StopReason::Canceled)
                        }
                        None if time.clock.now >= active.deadline => {
                            Some(StopReason::DeadlineExpired)
                        }
                        None => None,
                    };
                    return Ok(Some(match stopped {
                        Some(reason) => StepEnd::Stop(reason, None),
                        None => StepEnd::Wait(not_before),
                    }));
                }
                if graceful.submitted_at.is_some() {
                    return Ok(None);
                }
                not_applicable(code::GRACE_NOT_ESTABLISHED, ErrorFamily::Evidence)?
            }
            Some((_, NextStep::Stopped(request))) => {
                return Ok(Some(StepEnd::Stop(request.reason(), None)));
            }
            Some((_, NextStep::Reconcile)) => {
                not_applicable(code::RECONCILE_BEFORE_FORCE, ErrorFamily::Outcome)?
            }
            Some((graceful, NextStep::None | NextStep::ForceNotPermitted)) => {
                let done: bool = !graceful.results.is_empty()
                    && graceful
                        .results
                        .iter()
                        .all(|result| result.effect.is_final_condition_met());
                if done {
                    already_exited(&step.target_id)?
                } else {
                    not_applicable(code::FORCE_NOT_APPLICABLE, ErrorFamily::Eligibility)?
                }
            }
        };
        self.record(active, &step.step_id, &Change::Settle(vec![result]))?;
        Ok(Some(StepEnd::Next))
    }

    /// Records what the start of an application step returned.
    fn after_begin(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        run: Result<StepRun, ExecutorError>,
        charged: bool,
        time: &TimeReading,
    ) -> Result<StepEnd, Fault> {
        match run {
            Ok(StepRun::Finished(report)) => {
                self.take_report(active, step, &report, charged, false)?;
                Ok(StepEnd::Next)
            }
            Ok(StepRun::Observing(observation)) => {
                self.record(
                    active,
                    &step.step_id,
                    &Change::Advance(StepState::Verifying, DispatchState::Submitted),
                )?;
                let window_end: MonotonicNanos = observation.window_ends_at();
                let next_poll: MonotonicNanos = self.next_poll(time.clock.now, window_end);
                active.observing = Some(Observing {
                    observation,
                    next_poll,
                    charged,
                });
                Ok(StepEnd::Wait(next_poll))
            }
            // The checks before the first call: no call was issued.
            Err(
                ExecutorError::NotApplicationStep
                | ExecutorError::DispatchNotConsumed(_)
                | ExecutorError::Recording(_)
                | ExecutorError::GracefulRecord,
            ) => {
                let error = Self::step_error(
                    active,
                    step,
                    code::EXECUTOR_REFUSED_STEP,
                    ErrorFamily::Request,
                    ActionStage::Dispatch,
                );
                self.end_without_call(
                    active,
                    step,
                    None,
                    charged,
                    StopReason::TargetSkipped,
                    Some(error),
                )?;
                Ok(StepEnd::Next)
            }
            // A defect of the executor after its checks. A call to a
            // member was possibly issued, so the charge stays and the
            // effect is not known.
            Err(_) => {
                let dispatch = DispatchState::SubmissionUncertain;
                let failure: ActionError = action_error_with(
                    code::EXECUTOR_FAULT,
                    ErrorFamily::Outcome,
                    ActionStage::Execution,
                    dispatch.clone(),
                    Some(&active.plan.plan_id),
                    Some(active.operation.operation_id()),
                    Some(&step.step_id),
                );
                let result = unknown_outcome(&step.target_id, dispatch, failure)?;
                self.record(active, &step.step_id, &Change::Settle(vec![result]))?;
                Ok(StepEnd::Stop(StopReason::Failed, None))
            }
        }
    }

    fn next_poll(&self, now: MonotonicNanos, window_end: MonotonicNanos) -> MonotonicNanos {
        now.checked_add(self.config.poll_interval)
            .map_or(window_end, |next| next.min(window_end))
    }

    /// Records the report of a finished application step.
    fn take_report(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        report: &StepReport,
        charged: bool,
        verifying: bool,
    ) -> Result<(), Fault> {
        let results: Vec<TargetResult> = report.results();
        if !is_force(step) {
            active.graceful.insert(
                step.target_id.clone(),
                GracefulOutcome {
                    step_id: step.step_id.clone(),
                    submitted_at: report.submitted_at,
                    results: results.clone(),
                    next: report.next,
                    continuity: active.step_continuity,
                },
            );
        }
        self.settle_called(active, step, results, None, charged, verifying)
    }

    /// Reads an exit observation one time when its poll time came, or at
    /// once when the operation has a stop request.
    fn advance_observation(
        &mut self,
        active: &mut Active,
        step: &PlannedStep,
        observing: Observing,
        time: &TimeReading,
    ) -> Result<StepEnd, Fault> {
        let now: MonotonicNanos = time.clock.now;
        let request: Option<StopRequest> = match &active.stop {
            Some(view) => Some(stop_request_of(&view.reason)),
            None if self.board.stop_requested(active.operation.operation_id()) => {
                Some(StopRequest::Canceled)
            }
            None if now >= active.deadline => Some(StopRequest::DeadlineExpired),
            None => None,
        };
        if request.is_none() && now < observing.next_poll {
            let until: MonotonicNanos = observing.next_poll;
            active.observing = Some(observing);
            return Ok(StepEnd::Wait(until));
        }
        let Observing {
            observation,
            charged,
            ..
        } = observing;
        match self.application.poll(observation, request) {
            Ok(StepRun::Observing(observation)) => {
                let window_end: MonotonicNanos = observation.window_ends_at();
                // A window that ended is read again at the next call.
                let next_poll: MonotonicNanos = self.next_poll(now, window_end).max(now);
                active.observing = Some(Observing {
                    observation,
                    next_poll,
                    charged,
                });
                if next_poll > now {
                    Ok(StepEnd::Wait(next_poll))
                } else {
                    Ok(StepEnd::Wait(now))
                }
            }
            Ok(StepRun::Finished(report)) => {
                self.take_report(active, step, &report, charged, true)?;
                Ok(StepEnd::Next)
            }
            Err(_) => {
                // A call was issued, and the executor gave no result.
                let failure: ActionError = action_error_with(
                    code::EXECUTOR_FAULT,
                    ErrorFamily::Outcome,
                    ActionStage::Verification,
                    DispatchState::Submitted,
                    Some(&active.plan.plan_id),
                    Some(active.operation.operation_id()),
                    Some(&step.step_id),
                );
                let result = unknown_outcome(&step.target_id, DispatchState::Submitted, failure)?;
                self.record(active, &step.step_id, &Change::Settle(vec![result]))?;
                Ok(StepEnd::Stop(StopReason::Failed, None))
            }
        }
    }

    /// Does one unit of work on the active operation.
    pub(super) fn advance(&mut self, mut active: Box<Active>, time: &TimeReading) -> Advance {
        // A record that an earlier write did not save goes to the journal
        // before the next step. With no journal, no further step runs.
        if !active.volatile
            && !active.unsaved.is_empty()
            && active.observing.is_none()
            && active.owner_run.is_none()
            && !self.flush(&mut active)
        {
            let error: ActionError = action_error(
                code::INTENT_NOT_RECORDED,
                ErrorFamily::Recording,
                ActionStage::Intent,
                Some(&active.plan.plan_id),
                Some(active.operation.operation_id()),
                None,
            );
            self.stop_and_finish(active, &StopReason::Failed, Some(error), Some(time));
            return Advance::Finished;
        }
        let Some(step) = active.plan.steps.get(active.next_step).cloned() else {
            self.finish(active, Some(time));
            return Advance::Finished;
        };
        // A file target and the scope of an owner operation are steps of
        // a filesystem class.
        let is_file: bool = matches!(
            active.plan.target(&step.target_id).map(|t| &t.binding),
            Some(TargetBinding::File(_) | TargetBinding::OwnerOperation(_))
        );
        let end: Result<StepEnd, Fault> = if let Some(running) = active.owner_run.take() {
            self.advance_owner(&mut active, &step, running, time)
        } else {
            match active.observing.take() {
                Some(observing) => self.advance_observation(&mut active, &step, observing, time),
                None if is_file => self.advance_filesystem(&mut active, &step, time),
                None => self.advance_application(&mut active, &step, time),
            }
        };
        match end {
            Ok(StepEnd::Next) => {
                active.next_step = active.next_step.saturating_add(1);
                self.board.publish(active.view(Phase::Running));
                Advance::Continue(active)
            }
            Ok(StepEnd::Wait(until)) => {
                let phase: Phase = active
                    .observing
                    .as_ref()
                    .map_or(Phase::Running, |observing| Phase::Observing {
                        until: observing.observation.window_ends_at(),
                    });
                self.board.publish(active.view(phase));
                if until <= time.clock.now {
                    Advance::Continue(active)
                } else {
                    Advance::Wait(active, until)
                }
            }
            Ok(StepEnd::Stop(reason, failure)) => {
                self.stop_and_finish(active, &reason, failure, Some(time));
                Advance::Finished
            }
            Err(Fault) => {
                self.park(active);
                Advance::Finished
            }
        }
    }

    /// Gives each step that has no result a skipped result with the stop
    /// reason, and settles the operation.
    pub(super) fn stop_and_finish(
        &mut self,
        mut active: Box<Active>,
        reason: &StopReason,
        failure: Option<ActionError>,
        time: Option<&TimeReading>,
    ) {
        if active.stop.is_none() && !matches!(reason, &StopReason::Failed) {
            active.stop = Some(StopView {
                reason: reason.clone(),
                acknowledgement: StopAcknowledgement::CurrentInstance,
            });
        }
        // A stop reason `FAILED` or `TARGET_SKIPPED` has an error record.
        let needs_failure: bool =
            matches!(reason, &(StopReason::Failed | StopReason::TargetSkipped));
        let failure: Option<ActionError> = if needs_failure {
            Some(failure.unwrap_or_else(|| {
                action_error(
                    code::EFFECT_NOT_ESTABLISHED,
                    ErrorFamily::Outcome,
                    ActionStage::Dispatch,
                    Some(&active.plan.plan_id),
                    Some(active.operation.operation_id()),
                    None,
                )
            }))
        } else {
            None
        };
        let open: Vec<(StepId, TargetId, StepState)> = active
            .operation
            .steps()
            .iter()
            .filter(|step| step.results().is_empty())
            .map(|step| {
                (
                    step.step_id().clone(),
                    step.target_id().clone(),
                    step.progress().state().clone(),
                )
            })
            .collect();
        for (step_id, target_id, state) in open {
            let result: Result<TargetResult, Fault> = match state {
                // The call of the step was issued, and it has no result.
                StepState::Verifying => unknown_outcome(
                    &target_id,
                    DispatchState::Submitted,
                    action_error_with(
                        code::EFFECT_NOT_ESTABLISHED,
                        ErrorFamily::Outcome,
                        ActionStage::Verification,
                        DispatchState::Submitted,
                        Some(&active.plan.plan_id),
                        Some(active.operation.operation_id()),
                        Some(&step_id),
                    ),
                ),
                // A consumed step can only go to `NoAction`.
                StepState::DispatchConsumed if matches!(reason, &StopReason::Failed) => {
                    skipped(&target_id, StopReason::TargetSkipped, failure.clone())
                }
                _ => skipped(&target_id, reason.clone(), failure.clone()),
            };
            let recorded: Result<(), Fault> = result.and_then(|result| {
                self.record(&mut active, &step_id, &Change::Settle(vec![result]))
            });
            if recorded.is_err() {
                self.park(active);
                return;
            }
        }
        self.finish(active, time);
    }

    /// Takes the measurements before the first step of an operation.
    fn take_baseline(&mut self, active: &mut Active) {
        if active.baseline.taken {
            return;
        }
        active.baseline.taken = true;
        let mut volumes: Vec<VolumeId> = Vec::new();
        let mut has_application: bool = false;
        for target in &active.plan.targets {
            let volume: Option<&VolumeId> = match &target.binding {
                TargetBinding::File(file) => Some(&file.volume_id),
                TargetBinding::OwnerOperation(owner) => Some(&owner.volume_id),
                TargetBinding::Application(_) | TargetBinding::Process(_) => None,
            };
            match volume {
                Some(volume_id) => {
                    if !volumes.contains(volume_id) && volumes.len() < MAX_MEASURED_VOLUMES {
                        volumes.push(volume_id.clone());
                    }
                }
                None => has_application = true,
            }
        }
        for volume in volumes {
            let before = self.measurements.capacity(&volume);
            active.baseline.capacity.push((volume, before));
        }
        if has_application {
            active.baseline.pressure = Some(self.measurements.memory_pressure());
        }
        let session_processes: Vec<ProcessIdentity> = active
            .plan
            .targets
            .iter()
            .filter_map(|target| match &target.binding {
                TargetBinding::Process(binding) if binding.session.is_some() => {
                    Some(binding.process.clone())
                }
                _ => None,
            })
            .collect();
        if !session_processes.is_empty() {
            let planned: u64 = u64::try_from(session_processes.len()).unwrap_or(u64::MAX);
            active.baseline.footprint = Some((
                planned,
                self.measurements.process_footprints(&session_processes),
            ));
        }
    }

    /// Takes the measurements after a batch and replaces the resource
    /// effects of the operation. The values are observations: a change is
    /// not exact causal reclamation, and no value is not zero.
    fn measure(&mut self, active: &mut Active) {
        active.since_measurement = 0;
        if !active.baseline.taken {
            return;
        }
        let mut effects: Vec<ResourceEffect> = Vec::new();
        for (volume, before) in &active.baseline.capacity {
            let after = self.measurements.capacity(volume);
            effects.push(ResourceEffect::Capacity(CapacityEffect::new(
                before.clone(),
                after,
            )));
        }
        if let Some(before) = &active.baseline.pressure {
            effects.push(ResourceEffect::MemoryPressure {
                before: before.clone(),
                after: self.measurements.memory_pressure(),
            });
        }
        if let Some((planned, processes)) = &active.baseline.footprint {
            effects.push(ResourceEffect::FootprintBeforeStop {
                planned: *planned,
                processes: processes.clone(),
            });
        }
        if active.work.removed_entries.get() > 0 {
            effects.push(ResourceEffect::FileWork(active.work));
        }
        // The measurements of a scope belong to their step and stay.
        effects.extend(active.scope_effects.iter().cloned());
        active.effects = effects;
    }

    /// The benefit of a settled automatic operation, from its
    /// measurements.
    fn benefit(active: &Active, min_gain: Option<ByteDelta>) -> Benefit {
        if !super::core::possibly_submitted(&active.operation) {
            return Benefit::NoCall;
        }
        if matches!(
            active.operation.state(),
            OperationState::Failed | OperationState::UnknownOutcome
        ) {
            return Benefit::LowOrFailed;
        }
        let improved: bool = active.effects.iter().any(|effect| match effect {
            ResourceEffect::Capacity(capacity) => capacity
                .delta()
                .zip(min_gain)
                .is_some_and(|(delta, min_gain)| delta > ByteDelta::ZERO && delta >= min_gain),
            ResourceEffect::MemoryPressure { before, after } => {
                match (before.value(), after.value()) {
                    (Some(before), Some(after)) => pressure_rank(after)
                        .zip(pressure_rank(before))
                        .is_some_and(|(after, before)| after < before),
                    _ => false,
                }
            }
            ResourceEffect::ScopeAllocation(_)
            | ResourceEffect::FileWork(_)
            | ResourceEffect::ToolEstimate(_)
            | ResourceEffect::FootprintBeforeStop { .. }
            | ResourceEffect::Unrecognized => false,
        });
        if improved {
            Benefit::Observed
        } else {
            Benefit::LowOrFailed
        }
    }

    /// Settles an operation whose steps each have a result.
    pub(super) fn finish(&mut self, mut active: Box<Active>, time: Option<&TimeReading>) {
        if possibly_called(&active.operation) {
            self.measure(&mut active);
        }
        // The after-sample of a filesystem operation is taken again after
        // the settlement, with no lease held (`docs/ACTION_CONTRACTS.md`
        // section 9, "Settled after-sample").
        let now: Option<MonotonicNanos> = time.map(|time| time.clock.now);
        let again: bool = self.prepare_after_sample(&mut active, now);
        if active.operation.settle().is_err() {
            if again {
                Self::abandon_after_sample(&mut active);
            }
            self.park(active);
            return;
        }
        let operation_id: OperationId = active.operation.operation_id().clone();
        let recorded: bool = if active.volatile {
            drop(self.volatile.settle_operation(&operation_id));
            true
        } else {
            self.record_result(&mut active)
        };
        match (again, recorded, now) {
            (true, true, Some(now)) => self.start_after_sample(&active, now),
            (true, _, _) => Self::abandon_after_sample(&mut active),
            (false, _, _) => {}
        }
        let unknown: bool = matches!(active.operation.state(), OperationState::UnknownOutcome);
        if let Some(stop) = &mut active.stop
            && !unknown
            && recorded
        {
            stop.acknowledgement = StopAcknowledgement::Settled;
        }
        if !recorded {
            active.degraded = true;
            active.unrecorded = true;
        }
        self.board.publish(active.view(Phase::Finished));
        self.board.set_recorded(&operation_id, recorded);
        // A volatile record is not in the journal; its settlement is
        // still the final result of this lifetime.
        if recorded {
            self.keep_settled(&active.operation, &active.plan);
        }
        if unknown || !recorded {
            // The leases and the reservation stay: a conflicting step
            // needs a reconciliation first.
            self.parked.insert(operation_id, active);
            return;
        }
        self.release(&mut active, time);
    }

    /// Writes the steps, the resource observations, and then the record of
    /// an operation to the journal. Returns whether the journal has the
    /// record of the operation.
    ///
    /// The observations are written before the record: a client that reads
    /// a settled record from the journal then also reads the observations
    /// of the operation. With the opposite sequence, a client can read the
    /// result in the time between the two writes and show no observation.
    fn record_result(&mut self, active: &mut Active) -> bool {
        if !self.flush(active) {
            return false;
        }
        self.record_effects(active);
        fault_point!(BeforeOperationResult);
        self.journal.record_operation(&active.operation).is_ok()
    }

    /// Writes the resource observations of an operation to the journal,
    /// so that each client reads them and not only this process. The
    /// observations are not a part of the outcome: a failed write makes
    /// the recording degraded and changes no state of the operation.
    fn record_effects(&mut self, active: &mut Active) {
        if active.effects.is_empty() {
            return;
        }
        let operation_id: OperationId = active.operation.operation_id().clone();
        if self
            .journal
            .record_resource_effects(&operation_id, &active.effects)
            .is_err()
        {
            active.degraded = true;
        }
    }

    /// Releases the leases and the unused reservation of a settled
    /// operation, and applies the pacing of its incident.
    pub(super) fn release(&mut self, active: &mut Active, time: Option<&TimeReading>) {
        let operation_id: OperationId = active.operation.operation_id().clone();
        let unused: Option<WorkCharge> = active.unused;
        self.ledger.release(&mut active.hold, unused);
        self.ledger.release_leases(&operation_id);
        if let (Some(incident_id), Some(time)) = (active.hold.incident().cloned(), time) {
            let min_gain: Option<ByteDelta> = self.ledger.min_capacity_gain(&incident_id);
            let benefit: Benefit = Self::benefit(active, min_gain);
            self.ledger.pace(&incident_id, benefit, time.clock.now);
        }
    }

    /// Takes an operation out of the active place with no settlement: a
    /// record was rejected, so its state is not established. Its leases
    /// and its reservation stay, its journal record stays unsettled, and
    /// a restart reconciles it.
    pub(super) fn park(&mut self, mut active: Box<Active>) {
        active.degraded = true;
        active.observing = None;
        self.board.publish(active.view(Phase::Finished));
        self.parked
            .insert(active.operation.operation_id().clone(), active);
    }

    /// Writes the records of the parked operations that have a result
    /// in memory and not in the journal. An operation that the journal
    /// took and that is settled is released. An `UnknownOutcome`
    /// operation stays parked with its leases.
    pub(super) fn retry_parked(&mut self, time: &TimeReading) {
        let pending: Vec<OperationId> = self
            .parked
            .iter()
            .filter(|(_, active)| active.unrecorded && !active.volatile)
            .map(|(operation_id, _)| operation_id.clone())
            .collect();
        for operation_id in pending {
            let Some(mut active) = self.parked.remove(&operation_id) else {
                continue;
            };
            let saved: bool = self.record_result(&mut active);
            if saved {
                active.unrecorded = false;
                self.board.set_recorded(&operation_id, true);
            }
            if saved && active.operation.state().is_settled() {
                self.keep_settled(&active.operation, &active.plan);
                if let Some(stop) = &mut active.stop {
                    stop.acknowledgement = StopAcknowledgement::Settled;
                }
                self.release(&mut active, Some(time));
                self.board.publish(active.view(Phase::Finished));
            } else {
                self.parked.insert(operation_id, active);
            }
        }
    }
}

/// The rank of a pressure state. A state that this build does not
/// recognize has no rank.
fn pressure_rank(state: &PressureState) -> Option<u8> {
    match state {
        PressureState::Normal => Some(0),
        PressureState::Warning => Some(1),
        PressureState::Critical => Some(2),
        PressureState::Unrecognized(_) => None,
    }
}

fn possibly_called(operation: &Operation) -> bool {
    operation
        .steps()
        .iter()
        .any(|step| step.progress().dispatch().is_possibly_submitted())
}

/// The state of Full Disk Access of this process, for the check before a
/// step of an uninstall plan. A test build has `unknown`, so that no test
/// probes the protected locations of the host.
fn executing_full_disk_access() -> crate::scan::FullDiskAccess {
    if cfg!(any(test, feature = "test-support")) {
        crate::scan::FullDiskAccess::Unknown
    } else {
        crate::capability::full_disk_access()
    }
}
