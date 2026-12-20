use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::checked::{Check, Checked};
use super::error::ActionError;
use super::owner::ScopeAllocationEffect;
use super::state::{DispatchState, Durability, OperationState, StepState};
use crate::encoding::wire_enum;
use crate::file::LosslessPath;
use crate::id::{AdapterId, ProcessGenerationId, TargetId};
use crate::observation::Observation;
use crate::quantity::{ByteDelta, Bytes, EntryCount};
use crate::state::PressureState;
use crate::time::WallTime;

wire_enum! {
    TargetEffect {
        Trashed => "Trashed",
        Restored => "Restored",
        Removed => "Removed",
        ExitVerified => "ExitVerified",
        OperationCompleted => "OperationCompleted",
        AlreadyAbsent => "AlreadyAbsent",
        AlreadyExited => "AlreadyExited",
        Skipped => "Skipped",
        Refused => "Refused",
        StillRunning => "StillRunning",
        UnknownOutcome => "UnknownOutcome",
    }
}

impl TargetEffect {
    pub const ALL: [Self; 11] = [
        Self::Trashed,
        Self::Restored,
        Self::Removed,
        Self::ExitVerified,
        Self::OperationCompleted,
        Self::AlreadyAbsent,
        Self::AlreadyExited,
        Self::Skipped,
        Self::Refused,
        Self::StillRunning,
        Self::UnknownOutcome,
    ];

    pub fn is_verified(&self) -> bool {
        matches!(
            self,
            Self::Trashed
                | Self::Restored
                | Self::Removed
                | Self::ExitVerified
                | Self::OperationCompleted
        )
    }

    pub fn is_final_condition_met(&self) -> bool {
        self.is_verified() || matches!(self, Self::AlreadyAbsent | Self::AlreadyExited)
    }

    pub fn is_indeterminate(&self) -> bool {
        matches!(self, Self::UnknownOutcome | Self::Unrecognized(_))
    }
}

wire_enum! {
    Attribution {
        Established => "established",
        Possible => "possible",
        NotApplicable => "not_applicable",
    }
}

wire_enum! {
    StopReason {
        Completed => "COMPLETED",
        Canceled => "CANCELED",
        Paused => "PAUSED",
        PolicyChanged => "POLICY_CHANGED",
        TriggerCleared => "TRIGGER_CLEARED",
        DeadlineExpired => "DEADLINE_EXPIRED",
        AuthorityMissing => "AUTHORITY_MISSING",
        TargetSkipped => "TARGET_SKIPPED",
        Failed => "FAILED",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeResult {
    NotCalled,
    Succeeded,
    Errno {
        errno: i32,
    },
    ExitStatus {
        status: i32,
    },
    Refused,
    Unavailable,
    CoveredByApplicationRequest,
    #[serde(other)]
    Unrecognized,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EffectEvidence {
    pub native: NativeResult,
    pub source: Option<AdapterId>,
    pub observed_at: Option<WallTime>,
    pub trash_item: Option<LosslessPath>,
}

impl EffectEvidence {
    pub const fn none() -> Self {
        Self {
            native: NativeResult::NotCalled,
            source: None,
            observed_at: None,
            trash_item: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetResultRecord {
    pub target_id: TargetId,
    pub member: Option<ProcessGenerationId>,
    pub dispatch: DispatchState,
    pub effect: TargetEffect,
    pub evidence: EffectEvidence,
    pub attribution: Attribution,
    pub durability: Durability,
    pub stop_reason: StopReason,
    pub failure: Option<ActionError>,
}

pub type TargetResult = Checked<TargetResultRecord>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OutcomeError {
    #[error("the dispatch state is not possible for the effect")]
    Dispatch,
    #[error("the attribution is not possible for the effect and the dispatch state")]
    Attribution,
    #[error("the stop reason is not possible for the effect")]
    StopReason,
    #[error("the error record does not agree with the effect and the stop reason")]
    Failure,
    #[error("the evidence is not possible for the effect")]
    Evidence,
    #[error("the result list is empty")]
    NoResults,
}

impl TargetResultRecord {
    fn is_recognized(&self) -> bool {
        self.dispatch.is_recognized()
            && self.effect.is_recognized()
            && self.attribution.is_recognized()
            && self.durability.is_recognized()
            && self.stop_reason.is_recognized()
            && !matches!(self.evidence.native, NativeResult::Unrecognized)
    }
}

impl Check for TargetResultRecord {
    type Error = OutcomeError;

    fn check(&self) -> Result<(), OutcomeError> {
        use DispatchState::{NotSubmitted, SubmissionUncertain, Submitted};
        if !self.is_recognized() {
            return Ok(());
        }
        let dispatch_agrees: bool = match self.effect {
            TargetEffect::Trashed
            | TargetEffect::Restored
            | TargetEffect::Removed
            | TargetEffect::ExitVerified
            | TargetEffect::OperationCompleted
            | TargetEffect::Refused
            | TargetEffect::StillRunning => matches!(self.dispatch, Submitted),
            TargetEffect::Skipped => matches!(self.dispatch, NotSubmitted),
            TargetEffect::UnknownOutcome => {
                matches!(self.dispatch, Submitted | SubmissionUncertain)
            }
            _ => true,
        };
        if !dispatch_agrees {
            return Err(OutcomeError::Dispatch);
        }
        let attribution_agrees: bool = match self.effect {
            TargetEffect::Trashed
            | TargetEffect::Restored
            | TargetEffect::Removed
            | TargetEffect::ExitVerified => {
                matches!(
                    self.attribution,
                    Attribution::Established | Attribution::Possible
                )
            }
            TargetEffect::AlreadyAbsent | TargetEffect::AlreadyExited => match self.dispatch {
                NotSubmitted => matches!(self.attribution, Attribution::NotApplicable),
                _ => matches!(self.attribution, Attribution::Possible),
            },
            TargetEffect::UnknownOutcome | TargetEffect::OperationCompleted => {
                matches!(self.attribution, Attribution::Possible)
            }
            _ => matches!(self.attribution, Attribution::NotApplicable),
        };
        if !attribution_agrees {
            return Err(OutcomeError::Attribution);
        }
        let stop_agrees: bool = match self.effect {
            TargetEffect::Skipped => !matches!(self.stop_reason, StopReason::Completed),
            TargetEffect::Refused => matches!(self.stop_reason, StopReason::Failed),
            TargetEffect::Trashed
            | TargetEffect::Restored
            | TargetEffect::Removed
            | TargetEffect::ExitVerified
            | TargetEffect::OperationCompleted
            | TargetEffect::AlreadyAbsent
            | TargetEffect::AlreadyExited => !matches!(
                self.stop_reason,
                StopReason::Failed | StopReason::TargetSkipped
            ),
            _ => !matches!(self.stop_reason, StopReason::TargetSkipped),
        };
        if !stop_agrees {
            return Err(OutcomeError::StopReason);
        }
        let needs_failure: bool = matches!(
            self.stop_reason,
            StopReason::Failed | StopReason::TargetSkipped
        );
        if needs_failure != self.failure.is_some() {
            return Err(OutcomeError::Failure);
        }
        let failure_understates: bool = self.dispatch.is_possibly_submitted()
            && self
                .failure
                .as_ref()
                .is_some_and(|failure| matches!(failure.dispatch, NotSubmitted));
        if failure_understates {
            return Err(OutcomeError::Failure);
        }
        self.check_effect_evidence()
    }
}

impl TargetResultRecord {
    fn check_effect_evidence(&self) -> Result<(), OutcomeError> {
        use DispatchState::{NotSubmitted, Submitted};
        let has_trash_item: bool = self.evidence.trash_item.is_some();
        let called: bool = !matches!(self.evidence.native, NativeResult::NotCalled);
        let evidence_agrees: bool = match self.dispatch {
            NotSubmitted => !called && !has_trash_item,
            _ => called && (!has_trash_item || matches!(self.effect, TargetEffect::Trashed)),
        };
        if !evidence_agrees {
            return Err(OutcomeError::Evidence);
        }
        let is_covered: bool = matches!(
            self.evidence.native,
            NativeResult::CoveredByApplicationRequest
        );
        let covered_agrees: bool = self.member.is_some()
            && matches!(self.dispatch, Submitted)
            && !matches!(
                self.effect,
                TargetEffect::Trashed
                    | TargetEffect::Restored
                    | TargetEffect::Removed
                    | TargetEffect::AlreadyAbsent
            );
        let completion_differs: bool = matches!(self.effect, TargetEffect::OperationCompleted)
            && !matches!(self.evidence.native, NativeResult::ExitStatus { status: 0 });
        if (is_covered && !covered_agrees)
            || (self.effect.is_verified() && self.evidence.source.is_none())
            || completion_differs
        {
            return Err(OutcomeError::Evidence);
        }
        Ok(())
    }
}

type ResultKey<'a> = (&'a TargetId, Option<&'a ProcessGenerationId>);

#[must_use]
pub fn final_results(results: &[TargetResult]) -> Vec<&TargetResult> {
    reduce(results, false)
}

#[must_use]
pub fn counted_results(results: &[TargetResult]) -> Vec<&TargetResult> {
    reduce(results, true)
}

fn reduce(results: &[TargetResult], keep_observed: bool) -> Vec<&TargetResult> {
    let mut last: BTreeMap<ResultKey<'_>, usize> = BTreeMap::new();
    for (index, result) in results.iter().enumerate() {
        let step_did_not_run: bool = matches!(result.effect, TargetEffect::Skipped)
            && matches!(result.dispatch, DispatchState::NotSubmitted);
        let replaces = |(target, member): &ResultKey<'_>| {
            *target == &result.target_id
                && (result.member.is_none()
                    || member.is_none()
                    || *member == result.member.as_ref())
        };
        if keep_observed && step_did_not_run && last.keys().any(replaces) {
            continue;
        }
        match &result.member {
            None => last.retain(|(target, _), _| *target != &result.target_id),
            Some(_) => {
                last.remove(&(&result.target_id, None));
            }
        }
        last.insert((&result.target_id, result.member.as_ref()), index);
    }
    let mut indices: Vec<usize> = last.into_values().collect();
    indices.sort_unstable();
    indices
        .into_iter()
        .filter_map(|index| results.get(index))
        .collect()
}

pub fn aggregate(results: &[TargetResult]) -> Result<OperationState, OutcomeError> {
    if results.is_empty() {
        return Err(OutcomeError::NoResults);
    }
    let indeterminate =
        |result: &TargetResult| result.effect.is_indeterminate() || !result.is_recognized();
    if results.iter().any(indeterminate) {
        return Ok(OperationState::UnknownOutcome);
    }
    let last: Vec<&TargetResult> = final_results(results);
    let submitted: bool = results
        .iter()
        .any(|result| result.dispatch.is_possibly_submitted());
    let all_met: bool = last
        .iter()
        .all(|result| result.effect.is_final_condition_met());
    let state = if all_met {
        if submitted {
            OperationState::Completed
        } else {
            OperationState::NoAction
        }
    } else if last.iter().any(|result| result.effect.is_verified()) {
        OperationState::Partial
    } else if results
        .iter()
        .any(|result| matches!(result.stop_reason, StopReason::Failed))
    {
        OperationState::Failed
    } else if submitted {
        OperationState::Incomplete
    } else {
        OperationState::NoAction
    };
    Ok(state)
}

pub fn aggregate_step(results: &[TargetResult]) -> Result<StepState, OutcomeError> {
    let state = match aggregate(results)? {
        OperationState::Completed => StepState::Completed,
        OperationState::Partial => StepState::Partial,
        OperationState::Incomplete => StepState::Incomplete,
        OperationState::NoAction => StepState::NoAction,
        OperationState::Failed => StepState::Failed,
        _ => StepState::UnknownOutcome,
    };
    Ok(state)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resource", rename_all = "snake_case")]
pub enum ResourceEffect {
    Capacity(CapacityEffect),
    FileWork(WorkTotals),
    MemoryPressure {
        before: Observation<PressureState>,
        after: Observation<PressureState>,
    },
    ScopeAllocation(ScopeAllocationEffect),
    ToolEstimate(super::owner::ToolEstimateEffect),
    FootprintBeforeStop {
        planned: u64,
        processes: Vec<Observation<Bytes>>,
    },
    #[serde(other)]
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkTotals {
    pub removed_entries: EntryCount,
    pub removed_logical_bytes: Bytes,
    pub removed_allocated_bytes: Bytes,
    pub trashed_entries: EntryCount,
    pub exact: bool,
}

impl WorkTotals {
    pub fn recorded(effects: &[ResourceEffect]) -> Option<Self> {
        effects.iter().find_map(|effect| match effect {
            ResourceEffect::FileWork(work) => Some(*work),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootprintBefore {
    pub planned: u64,
    pub measured: u64,
    pub total: Bytes,
}

impl FootprintBefore {
    pub fn of(planned: u64, processes: &[Observation<Bytes>]) -> Self {
        let values: Vec<Bytes> = processes
            .iter()
            .filter_map(Observation::value)
            .copied()
            .collect();
        Self {
            planned,
            measured: u64::try_from(values.len()).unwrap_or(u64::MAX),
            total: Bytes::new(
                values
                    .iter()
                    .fold(0_u64, |sum, bytes| sum.saturating_add(bytes.get())),
            ),
        }
    }

    pub const fn complete(&self) -> bool {
        self.measured == self.planned
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CapacityEffectWire")]
pub struct CapacityEffect {
    before: Observation<Bytes>,
    after: Observation<Bytes>,
    delta: Option<ByteDelta>,
    after_sample: AfterSample,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityEffectWire {
    before: Observation<Bytes>,
    after: Observation<Bytes>,
    delta: Option<ByteDelta>,
    after_sample: AfterSample,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterSampleState {
    Pending,
    Settled,
    NotSettled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfterSample {
    pub state: AfterSampleState,
    pub samples: u32,
}

impl AfterSample {
    pub const FIRST: Self = Self {
        state: AfterSampleState::Pending,
        samples: 1,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the capacity change is not the difference of the two observations")]
pub struct CapacityEffectError;

impl TryFrom<CapacityEffectWire> for CapacityEffect {
    type Error = CapacityEffectError;

    fn try_from(wire: CapacityEffectWire) -> Result<Self, Self::Error> {
        let effect = Self::new(wire.before, wire.after).with_after_sample(wire.after_sample);
        if effect.delta == wire.delta {
            Ok(effect)
        } else {
            Err(CapacityEffectError)
        }
    }
}

impl CapacityEffect {
    pub fn new(before: Observation<Bytes>, after: Observation<Bytes>) -> Self {
        let delta: Option<ByteDelta> = match (before.value(), after.value()) {
            (Some(earlier), Some(later)) if before.scope == after.scope => {
                Some(later.delta_from(*earlier))
            }
            _ => None,
        };
        Self {
            before,
            after,
            delta,
            after_sample: AfterSample::FIRST,
        }
    }

    #[must_use]
    pub const fn with_after_sample(mut self, after_sample: AfterSample) -> Self {
        self.after_sample = after_sample;
        self
    }

    pub const fn after_sample(&self) -> AfterSample {
        self.after_sample
    }

    pub fn before(&self) -> &Observation<Bytes> {
        &self.before
    }

    pub fn after(&self) -> &Observation<Bytes> {
        &self.after
    }

    pub fn delta(&self) -> Option<ByteDelta> {
        self.delta
    }
}
