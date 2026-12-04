use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::class::{ActionClass, TriggerClass};
use super::journal::critical_exception_applies;
use super::outcome::{OutcomeError, TargetResult, aggregate, aggregate_step};
use super::plan::Plan;
use super::state::{
    DispatchState, Durability, OperationState, StepProgress, StepState, TransitionError,
};
use crate::digest::ContentDigest;
use crate::id::{ExecutorEpochId, OperationId, PlanId, StepId, TargetId};
use crate::time::WallTime;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(rename = "step_id")]
    id: StepId,
    action_class: ActionClass,
    target_id: TargetId,
    progress: StepProgress,
    results: Vec<TargetResult>,
}

impl Step {
    pub fn step_id(&self) -> &StepId {
        &self.id
    }

    pub fn action_class(&self) -> &ActionClass {
        &self.action_class
    }

    pub fn target_id(&self) -> &TargetId {
        &self.target_id
    }

    pub fn progress(&self) -> &StepProgress {
        &self.progress
    }

    pub fn results(&self) -> &[TargetResult] {
        &self.results
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OperationError {
    #[error("the recording mode is not permitted for the plan")]
    Recording,
    #[error("the operation has no step with the identity")]
    UnknownStep,
    #[error("the operation is settled")]
    Settled,
    #[error("an earlier step for the same target does not permit this step")]
    Sequence,
    #[error("a result state needs target results")]
    ResultsRequired,
    #[error("a target result names a different target than the step")]
    ResultTarget,
    #[error("a step has no result")]
    Unfinished,
    #[error("the operation record does not agree with itself")]
    Inconsistent,
    #[error(transparent)]
    Transition(#[from] TransitionError),
    #[error(transparent)]
    Outcome(#[from] OutcomeError),
}

fn dispatch_of(results: &[TargetResult]) -> DispatchState {
    let mut dispatch = DispatchState::NotSubmitted;
    for result in results {
        match result.dispatch {
            DispatchState::Submitted => return DispatchState::Submitted,
            DispatchState::NotSubmitted => {}
            _ => dispatch = DispatchState::SubmissionUncertain,
        }
    }
    dispatch
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "OperationWire")]
pub struct Operation {
    #[serde(rename = "operation_id")]
    id: OperationId,
    plan_id: PlanId,
    plan_digest: ContentDigest,
    trigger_class: TriggerClass,
    executor_epoch: ExecutorEpochId,
    state: OperationState,
    admission_durability: Durability,
    admitted_at: WallTime,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationWire {
    operation_id: OperationId,
    plan_id: PlanId,
    plan_digest: ContentDigest,
    trigger_class: TriggerClass,
    executor_epoch: ExecutorEpochId,
    state: OperationState,
    admission_durability: Durability,
    admitted_at: WallTime,
    steps: Vec<Step>,
}

impl TryFrom<OperationWire> for Operation {
    type Error = OperationError;

    fn try_from(wire: OperationWire) -> Result<Self, Self::Error> {
        let operation = Self {
            id: wire.operation_id,
            plan_id: wire.plan_id,
            plan_digest: wire.plan_digest,
            trigger_class: wire.trigger_class,
            executor_epoch: wire.executor_epoch,
            state: wire.state,
            admission_durability: wire.admission_durability,
            admitted_at: wire.admitted_at,
            steps: wire.steps,
        };
        operation.check_decoded()?;
        Ok(operation)
    }
}

impl Operation {
    pub fn admit(
        plan: &Plan,
        operation_id: OperationId,
        executor_epoch: ExecutorEpochId,
        durability: Durability,
        admitted_at: WallTime,
    ) -> Result<Self, OperationError> {
        let trigger_class: TriggerClass = plan.trigger.class.clone();
        let durability_agrees: bool = match durability {
            Durability::Durable => true,
            Durability::Volatile => plan
                .steps
                .iter()
                .all(|step| critical_exception_applies(&step.action_class, &trigger_class)),
            _ => false,
        };
        if !durability_agrees {
            return Err(OperationError::Recording);
        }
        let mut steps: Vec<Step> = Vec::with_capacity(plan.steps.len());
        for planned in &plan.steps {
            steps.push(Step {
                id: planned.step_id.clone(),
                action_class: planned.action_class.clone(),
                target_id: planned.target_id.clone(),
                progress: StepProgress::admitted(durability.clone())?,
                results: Vec::new(),
            });
        }
        Ok(Self {
            id: operation_id,
            plan_id: plan.plan_id.clone(),
            plan_digest: plan.digest().clone(),
            trigger_class,
            executor_epoch,
            state: OperationState::Admitted,
            admission_durability: durability,
            admitted_at,
            steps,
        })
    }

    pub fn operation_id(&self) -> &OperationId {
        &self.id
    }

    pub fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    pub fn plan_digest(&self) -> &ContentDigest {
        &self.plan_digest
    }

    pub fn trigger_class(&self) -> &TriggerClass {
        &self.trigger_class
    }

    pub fn executor_epoch(&self) -> &ExecutorEpochId {
        &self.executor_epoch
    }

    pub fn state(&self) -> &OperationState {
        &self.state
    }

    pub fn admitted_at(&self) -> WallTime {
        self.admitted_at
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn step(&self, step_id: &StepId) -> Option<&Step> {
        self.steps.iter().find(|step| &step.id == step_id)
    }

    pub fn dispatch(&self) -> DispatchState {
        let mut dispatch = DispatchState::NotSubmitted;
        for step in &self.steps {
            match step.progress.dispatch() {
                DispatchState::Submitted => return DispatchState::Submitted,
                DispatchState::NotSubmitted => {}
                _ => dispatch = DispatchState::SubmissionUncertain,
            }
        }
        dispatch
    }

    pub fn durability(&self) -> Durability {
        let failed = |step: &Step| !matches!(step.progress.durability(), Durability::Durable);
        if self.admission_durability.is_durable() && self.steps.iter().any(failed) {
            Durability::PersistenceFailed
        } else {
            self.admission_durability.clone()
        }
    }

    pub fn target_results(&self) -> Vec<TargetResult> {
        self.steps
            .iter()
            .flat_map(|step| step.results.iter().cloned())
            .collect()
    }

    fn open_step(&mut self, step_id: &StepId) -> Result<usize, OperationError> {
        if !matches!(
            self.state,
            OperationState::Admitted | OperationState::UnknownOutcome
        ) {
            return Err(OperationError::Settled);
        }
        if !self.admission_durability.is_recognized() {
            return Err(OperationError::Recording);
        }
        self.steps
            .iter()
            .position(|step| &step.id == step_id)
            .ok_or(OperationError::UnknownStep)
    }

    fn step_durability_permitted(&self, index: usize, durability: &Durability) -> bool {
        match (&self.admission_durability, durability) {
            (Durability::Durable, Durability::Durable | Durability::PersistenceFailed) => true,
            (Durability::Volatile, Durability::Volatile) => {
                critical_exception_applies(&self.steps[index].action_class, &self.trigger_class)
            }
            _ => false,
        }
    }

    fn earlier_steps_permit(&self, index: usize) -> bool {
        let target: &TargetId = &self.steps[index].target_id;
        self.steps[..index]
            .iter()
            .filter(|step| &step.target_id == target)
            .all(|step| {
                matches!(
                    step.progress.state(),
                    StepState::Incomplete | StepState::Partial | StepState::Failed
                ) && matches!(step.progress.dispatch(), DispatchState::Submitted)
            })
    }

    fn result_durabilities_permitted(&self, index: usize, results: &[TargetResult]) -> bool {
        results.iter().all(|result| {
            !result.durability.is_recognized()
                || self.step_durability_permitted(index, &result.durability)
        })
    }

    pub fn advance_step(
        &mut self,
        step_id: &StepId,
        state: StepState,
        dispatch: DispatchState,
        durability: Durability,
    ) -> Result<(), OperationError> {
        let index: usize = self.open_step(step_id)?;
        if !matches!(
            state,
            StepState::IntentCommitted | StepState::DispatchConsumed | StepState::Verifying
        ) {
            return Err(OperationError::ResultsRequired);
        }
        if !self.earlier_steps_permit(index) {
            return Err(OperationError::Sequence);
        }
        if !self.step_durability_permitted(index, &durability) {
            return Err(OperationError::Recording);
        }
        let step: &mut Step = &mut self.steps[index];
        step.progress = step.progress.advance(state, dispatch, durability)?;
        Ok(())
    }

    pub fn settle_step(
        &mut self,
        step_id: &StepId,
        results: Vec<TargetResult>,
        durability: Durability,
    ) -> Result<(), OperationError> {
        let index: usize = self.open_step(step_id)?;
        if !self.step_durability_permitted(index, &durability)
            || !self.result_durabilities_permitted(index, &results)
        {
            return Err(OperationError::Recording);
        }
        let step: &mut Step = &mut self.steps[index];
        if results
            .iter()
            .any(|result| result.target_id != step.target_id)
        {
            return Err(OperationError::ResultTarget);
        }
        let state: StepState = aggregate_step(&results)?;
        let dispatch: DispatchState = dispatch_of(&results);
        step.progress = step.progress.advance(state, dispatch, durability)?;
        step.results = results;
        Ok(())
    }

    pub fn settle(&mut self) -> Result<&OperationState, OperationError> {
        if self.state.is_settled() {
            return Err(OperationError::Settled);
        }
        if self.steps.iter().any(|step| step.results.is_empty()) {
            return Err(OperationError::Unfinished);
        }
        let next: OperationState = aggregate(&self.target_results())?;
        self.state = self.state.transition(next)?;
        Ok(&self.state)
    }

    fn check_decoded(&self) -> Result<(), OperationError> {
        let mut step_ids: BTreeSet<&StepId> = BTreeSet::new();
        for step in &self.steps {
            if !step_ids.insert(&step.id)
                || step
                    .results
                    .iter()
                    .any(|result| result.target_id != step.target_id)
            {
                return Err(OperationError::Inconsistent);
            }
        }
        if self.steps.is_empty() {
            return Err(OperationError::Inconsistent);
        }
        let admission_agrees: bool = match self.admission_durability {
            Durability::Durable | Durability::Unrecognized(_) => true,
            Durability::Volatile => self
                .steps
                .iter()
                .all(|step| critical_exception_applies(&step.action_class, &self.trigger_class)),
            Durability::PersistenceFailed => false,
        };
        if !admission_agrees {
            return Err(OperationError::Inconsistent);
        }
        for (index, step) in self.steps.iter().enumerate() {
            if !step.progress.is_recognized() {
                continue;
            }
            let state: &StepState = step.progress.state();
            let has_result_state: bool =
                state.is_settled() || matches!(state, StepState::UnknownOutcome);
            let results_agree: bool = if has_result_state {
                aggregate_step(&step.results).is_ok_and(|expected| &expected == state)
                    && &dispatch_of(&step.results) == step.progress.dispatch()
            } else {
                step.results.is_empty()
            };
            let permitted = |durability: &Durability| {
                if self.admission_durability.is_recognized() {
                    self.step_durability_permitted(index, durability)
                } else {
                    !matches!(durability, Durability::Volatile)
                        || critical_exception_applies(&step.action_class, &self.trigger_class)
                }
            };
            let durability_agrees: bool = permitted(step.progress.durability())
                && step.results.iter().all(|result| {
                    !result.durability.is_recognized() || permitted(&result.durability)
                });
            let started: bool = step.progress.dispatch().is_possibly_submitted()
                || matches!(
                    state,
                    StepState::IntentCommitted | StepState::DispatchConsumed | StepState::Verifying
                );
            let sequence_agrees: bool = !started || self.earlier_steps_permit(index);
            if !(results_agree && durability_agrees && sequence_agrees) {
                return Err(OperationError::Inconsistent);
            }
        }
        let state_agrees: bool = match self.state {
            OperationState::Admitted | OperationState::Unrecognized(_) => true,
            _ => {
                self.steps.iter().all(|step| !step.results.is_empty())
                    && aggregate(&self.target_results()).is_ok_and(|state| state == self.state)
            }
        };
        if state_agrees {
            Ok(())
        } else {
            Err(OperationError::Inconsistent)
        }
    }
}
