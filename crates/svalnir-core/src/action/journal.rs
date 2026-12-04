use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::class::{ActionClass, TriggerClass};
use super::envelope::{RecordingMode, RequestEnvelope};
use super::error::{ActionError, ErrorFamily};
use super::operation::{Operation, Step};
use super::plan::{Plan, PlanApproval, Principal};
use super::state::Durability;
use crate::id::{ExecutorEpochId, OperationId, PlanId, StepId};

pub fn critical_exception_applies(class: &ActionClass, trigger: &TriggerClass) -> bool {
    class.is_application_intervention() && matches!(trigger, TriggerClass::GlobalCriticalMemory)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RecordingRefusal {
    #[error("the step needs durable recording")]
    DurableRequired,
    #[error("the step has no usable record")]
    NoRecord,
}

pub fn check_dispatch_recording(
    class: &ActionClass,
    trigger: &TriggerClass,
    mode: &RecordingMode,
    recorded: &Durability,
) -> Result<(), RecordingRefusal> {
    match recorded {
        Durability::Durable => Ok(()),
        Durability::Volatile => {
            if matches!(mode, RecordingMode::VolatileCriticalException)
                && critical_exception_applies(class, trigger)
            {
                Ok(())
            } else {
                Err(RecordingRefusal::DurableRequired)
            }
        }
        _ => Err(RecordingRefusal::NoRecord),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JournalError {
    #[error("the journal is not available")]
    Unavailable,
    #[error("the journal is locked by a different process")]
    Busy,
    #[error("the journal storage is full")]
    Full,
    #[error("the journal did not synchronize the record")]
    Sync,
    #[error("a journal record cannot be decoded")]
    Corrupt,
    #[error("the journal has no record with the identity")]
    NotFound,
    #[error("the identity exists with different content")]
    Conflict,
    #[error("the record is older than the retention")]
    Expired,
    #[error("the record does not agree with the stored state")]
    Sequence,
}

impl JournalError {
    pub fn family(&self) -> ErrorFamily {
        match self {
            Self::Conflict | Self::Expired | Self::Sequence | Self::NotFound => {
                ErrorFamily::Request
            }
            Self::Unavailable | Self::Busy | Self::Full | Self::Sync | Self::Corrupt => {
                ErrorFamily::Recording
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "admission", rename_all = "snake_case")]
pub enum Admission {
    Admitted,
    Existing { operation: Box<Operation> },
    Rejected { error: ActionError },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchConsumption {
    Consumed,
    AlreadyConsumed,
    Fenced,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchReceipt {
    pub consumption: DispatchConsumption,
    pub durability: Durability,
}

impl DispatchReceipt {
    pub fn permits_submission(
        &self,
        class: &ActionClass,
        trigger: &TriggerClass,
        mode: &RecordingMode,
    ) -> bool {
        matches!(self.consumption, DispatchConsumption::Consumed)
            && check_dispatch_recording(class, trigger, mode, &self.durability).is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopFence {
    Durable,
    CurrentInstance,
}

pub trait Journal {
    fn record_plan(&mut self, plan: &Plan) -> Result<(), JournalError>;

    fn plan(&self, plan_id: &PlanId) -> Result<Option<Plan>, JournalError>;

    fn admit(
        &mut self,
        approval: &PlanApproval,
        principal: &Principal,
        operation: &Operation,
    ) -> Result<Admission, JournalError>;

    fn record_rejection(
        &mut self,
        approval: &PlanApproval,
        principal: &Principal,
        error: &ActionError,
    ) -> Result<(), JournalError>;

    fn commit_intent(&mut self, envelope: &RequestEnvelope) -> Result<(), JournalError>;

    fn consume_dispatch(
        &mut self,
        operation_id: &OperationId,
        step_id: &StepId,
    ) -> Result<DispatchReceipt, JournalError>;

    fn record_step(&mut self, operation_id: &OperationId, step: &Step) -> Result<(), JournalError>;

    fn record_operation(&mut self, operation: &Operation) -> Result<(), JournalError>;

    fn operation(&self, operation_id: &OperationId) -> Result<Option<Operation>, JournalError>;

    fn unsettled_operations(&self, limit: usize) -> Result<Vec<Operation>, JournalError>;

    fn set_stop_fence(&mut self, operation_id: &OperationId) -> Result<(), JournalError>;

    fn has_stop_fence(&self, operation_id: &OperationId) -> Result<bool, JournalError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VolatileJournalError {
    #[error("the request was not admitted under the critical-memory exception")]
    NotPermitted,
    #[error("the request is from an earlier executor lifetime")]
    EarlierEpoch,
    #[error("the volatile record is full")]
    Full,
    #[error("the volatile record has no step with the identity")]
    NotFound,
}

pub trait VolatileJournal {
    fn executor_epoch(&self) -> &ExecutorEpochId;

    fn capacity(&self) -> usize;

    fn record_intent_and_consumption(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<DispatchReceipt, VolatileJournalError>;

    fn record_step(
        &mut self,
        operation_id: &OperationId,
        step: &Step,
    ) -> Result<(), VolatileJournalError>;

    fn pending_operations(&self) -> Vec<Operation>;
}

#[cfg(test)]
mod tests {
    use super::{
        Admission, DispatchConsumption, DispatchReceipt, JournalError, RecordingRefusal, StopFence,
        check_dispatch_recording, critical_exception_applies,
    };
    use crate::action::class::{ActionClass, TriggerClass};
    use crate::action::envelope::RecordingMode;
    use crate::action::error::ErrorFamily;
    use crate::action::state::Durability;

    fn triggers() -> [TriggerClass; 5] {
        [
            TriggerClass::Manual,
            TriggerClass::DiskPressure,
            TriggerClass::GlobalCriticalMemory,
            TriggerClass::ApplicationBudget,
            TriggerClass::from_wire("thermal"),
        ]
    }

    #[test]
    fn the_exception_applies_only_to_a_critical_memory_intervention() {
        for class in &ActionClass::ALL {
            for trigger in triggers() {
                let expected = class.is_application_intervention()
                    && trigger == TriggerClass::GlobalCriticalMemory;
                assert_eq!(
                    critical_exception_applies(class, &trigger),
                    expected,
                    "{class} {trigger}"
                );
            }
        }
        assert!(!critical_exception_applies(
            &ActionClass::from_wire("UnloadModel"),
            &TriggerClass::GlobalCriticalMemory
        ));
    }

    #[test]
    fn a_filesystem_action_fails_closed_without_a_durable_record() {
        let modes = [
            RecordingMode::Durable,
            RecordingMode::VolatileCriticalException,
            RecordingMode::from_wire("best_effort"),
        ];
        for class in ActionClass::ALL
            .iter()
            .filter(|class| class.is_filesystem())
        {
            for trigger in triggers() {
                for mode in &modes {
                    assert_eq!(
                        check_dispatch_recording(class, &trigger, mode, &Durability::Durable),
                        Ok(())
                    );
                    assert_eq!(
                        check_dispatch_recording(class, &trigger, mode, &Durability::Volatile),
                        Err(RecordingRefusal::DurableRequired)
                    );
                    for failed in [Durability::PersistenceFailed, Durability::from_wire("x")] {
                        assert_eq!(
                            check_dispatch_recording(class, &trigger, mode, &failed),
                            Err(RecordingRefusal::NoRecord)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_volatile_record_permits_only_the_admitted_exception() {
        let volatile = Durability::Volatile;
        let exception = RecordingMode::VolatileCriticalException;
        let critical = TriggerClass::GlobalCriticalMemory;
        for class in [
            ActionClass::RequestApplicationExit,
            ActionClass::ForceApplicationExit,
        ] {
            assert_eq!(
                check_dispatch_recording(&class, &critical, &exception, &volatile),
                Ok(())
            );
            assert_eq!(
                check_dispatch_recording(&class, &critical, &RecordingMode::Durable, &volatile),
                Err(RecordingRefusal::DurableRequired)
            );
            for trigger in [TriggerClass::Manual, TriggerClass::ApplicationBudget] {
                assert_eq!(
                    check_dispatch_recording(&class, &trigger, &exception, &volatile),
                    Err(RecordingRefusal::DurableRequired)
                );
            }
            assert_eq!(
                check_dispatch_recording(
                    &class,
                    &critical,
                    &exception,
                    &Durability::PersistenceFailed
                ),
                Err(RecordingRefusal::NoRecord)
            );
        }
    }

    #[test]
    fn a_receipt_permits_submission_only_for_a_consumed_step_with_a_usable_record() {
        let exit = ActionClass::RequestApplicationExit;
        let evict = ActionClass::EvictRegenerableData;
        let critical = TriggerClass::GlobalCriticalMemory;
        let exception = RecordingMode::VolatileCriticalException;
        let receipt = |consumption, durability| DispatchReceipt {
            consumption,
            durability,
        };
        let durable = receipt(DispatchConsumption::Consumed, Durability::Durable);
        assert!(durable.permits_submission(&evict, &TriggerClass::Manual, &RecordingMode::Durable));
        assert!(durable.permits_submission(&exit, &critical, &exception));
        for consumption in [
            DispatchConsumption::AlreadyConsumed,
            DispatchConsumption::Fenced,
        ] {
            let receipt = receipt(consumption, Durability::Durable);
            assert!(!receipt.permits_submission(
                &evict,
                &TriggerClass::Manual,
                &RecordingMode::Durable
            ));
        }
        let volatile = receipt(DispatchConsumption::Consumed, Durability::Volatile);
        assert!(!volatile.permits_submission(&evict, &TriggerClass::DiskPressure, &exception));
        assert!(volatile.permits_submission(&exit, &critical, &exception));
        assert!(!volatile.permits_submission(&exit, &critical, &RecordingMode::Durable));
        let value = serde_json::to_value(&volatile).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "consumption": "consumed", "durability": "volatile" })
        );
        assert_eq!(
            serde_json::from_value::<DispatchReceipt>(value).unwrap(),
            volatile
        );
    }

    #[test]
    fn a_journal_error_has_its_family() {
        for error in [
            JournalError::Unavailable,
            JournalError::Busy,
            JournalError::Full,
            JournalError::Sync,
            JournalError::Corrupt,
        ] {
            assert_eq!(error.family(), ErrorFamily::Recording, "{error}");
        }
        for error in [
            JournalError::Conflict,
            JournalError::Expired,
            JournalError::Sequence,
            JournalError::NotFound,
        ] {
            assert_eq!(error.family(), ErrorFamily::Request, "{error}");
        }
    }

    #[test]
    fn the_result_values_round_trip() {
        for (value, text) in [
            (DispatchConsumption::Consumed, "\"consumed\""),
            (DispatchConsumption::AlreadyConsumed, "\"already_consumed\""),
            (DispatchConsumption::Fenced, "\"fenced\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), text);
            assert_eq!(
                serde_json::from_str::<DispatchConsumption>(text).unwrap(),
                value
            );
        }
        assert!(serde_json::from_str::<DispatchConsumption>("\"maybe\"").is_err());
        for (value, text) in [
            (StopFence::Durable, "\"durable\""),
            (StopFence::CurrentInstance, "\"current_instance\""),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), text);
            assert_eq!(serde_json::from_str::<StopFence>(text).unwrap(), value);
        }
        assert!(serde_json::from_str::<StopFence>("\"none\"").is_err());
        let admitted = serde_json::to_value(Admission::Admitted).unwrap();
        assert_eq!(admitted, serde_json::json!({ "admission": "admitted" }));
        assert_eq!(
            serde_json::from_value::<Admission>(admitted).unwrap(),
            Admission::Admitted
        );
        assert!(
            serde_json::from_value::<Admission>(serde_json::json!({ "admission": "queued" }))
                .is_err()
        );
    }
}
