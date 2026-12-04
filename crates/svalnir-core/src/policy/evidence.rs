use std::fmt::Display;
use std::time::Duration;

use serde::Serialize;

use super::reason::{DecisionReason, Explanation, ReasonDetail};
use super::window::{ContinuityGeneration, QualifyingSample, WindowBinding};
use crate::id::{BootId, ClockDomainId, SampleId};
use crate::observation::{
    Coverage, MetricId, Observation, ObservationValue, Reading, Sample, Scope, ScopeKind,
    UnavailableReason, Unit, metric,
};
use crate::quantity::Nanoseconds;
use crate::time::{MonotonicNanos, WallTime};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct EvaluationClock {
    pub now: MonotonicNanos,
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
    pub continuity: ContinuityGeneration,
    pub last_discontinuity: Option<MonotonicNanos>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "problem", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceProblem {
    Missing,
    Unavailable {
        reason: UnavailableReason,
    },
    Unrecognized,
    UnitMismatch,
    MetricMismatch,
    ScopeMismatch,
    CoverageIncomplete,
    ClockMismatch,
    SampleFromFuture,
    SampleBeforeDiscontinuity,
    SampleTooOld {
        age: Nanoseconds,
        max_age: Nanoseconds,
    },
    CorroborationMissing,
    SelectorUnresolved,
    SelectorAmbiguous,
    MembershipUnverified,
    AmbiguousInstances,
    InventoryIncomplete,
}

impl EvidenceProblem {
    pub const fn explanation(&self) -> Explanation {
        let (reason, detail): (DecisionReason, ReasonDetail) = match self {
            Self::Missing => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::ObservationMissing,
            ),
            Self::Unavailable { .. } => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::ObservationUnavailable,
            ),
            Self::Unrecognized => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::ObservationUnrecognized,
            ),
            Self::UnitMismatch => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::UnitMismatch,
            ),
            Self::MetricMismatch => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::MetricMismatch,
            ),
            Self::ScopeMismatch => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::ScopeMismatch,
            ),
            Self::CoverageIncomplete => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::CoverageIncomplete,
            ),
            Self::ClockMismatch => (DecisionReason::MetricStale, ReasonDetail::ClockMismatch),
            Self::SampleFromFuture => (DecisionReason::MetricStale, ReasonDetail::SampleFromFuture),
            Self::SampleTooOld { .. } => (DecisionReason::MetricStale, ReasonDetail::SampleTooOld),
            Self::SampleBeforeDiscontinuity => (
                DecisionReason::MetricStale,
                ReasonDetail::SampleBeforeDiscontinuity,
            ),
            Self::CorroborationMissing => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::CorroborationMissing,
            ),
            Self::SelectorUnresolved => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::SelectorUnresolved,
            ),
            Self::SelectorAmbiguous => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::SelectorAmbiguous,
            ),
            Self::MembershipUnverified => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::MembershipUnverified,
            ),
            Self::AmbiguousInstances => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::AmbiguousInstances,
            ),
            Self::InventoryIncomplete => (
                DecisionReason::MetricUnavailable,
                ReasonDetail::InventoryIncomplete,
            ),
        };
        Explanation::new(reason, detail)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceReport {
    pub metric_id: MetricId,
    pub scope: Option<Scope>,
    pub value: Option<String>,
    pub unit: Option<Unit>,
    pub sample_id: Option<SampleId>,
    pub captured_at: Option<WallTime>,
    pub sampled_at: Option<MonotonicNanos>,
    pub age: Option<Nanoseconds>,
    pub usable: bool,
    pub problem: Option<EvidenceProblem>,
}

impl EvidenceReport {
    pub(super) fn missing(metric_id: MetricId, problem: EvidenceProblem) -> Self {
        Self {
            metric_id,
            scope: None,
            value: None,
            unit: None,
            sample_id: None,
            captured_at: None,
            sampled_at: None,
            age: None,
            usable: false,
            problem: Some(problem),
        }
    }
}

#[derive(Debug)]
pub(super) struct Usable<'a, T> {
    pub(super) value: &'a T,
    pub(super) sample: &'a Sample,
}

impl<T> Usable<'_, T> {
    pub(super) fn qualifying(
        &self,
        clock: &EvaluationClock,
        subject: Vec<String>,
    ) -> QualifyingSample {
        QualifyingSample {
            binding: binding(self.sample, clock, subject),
            at: self.sample.started_monotonic_ns,
            sample_id: self.sample.sample_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ScopeCheck<'a> {
    Exact(&'a Scope),
    Kind(&'a ScopeKind),
}

pub(super) fn binding(
    sample: &Sample,
    clock: &EvaluationClock,
    subject: Vec<String>,
) -> WindowBinding {
    WindowBinding {
        clock_domain: sample.clock_domain.clone(),
        boot_id: sample.boot_id.clone(),
        collector_epoch: sample.collector_epoch.clone(),
        continuity: clock.continuity,
        subject,
    }
}

pub(super) fn nanoseconds(duration: Duration) -> Nanoseconds {
    Nanoseconds::try_from(duration).unwrap_or(Nanoseconds::MAX)
}

pub(super) fn sample_age(
    sample: &Sample,
    clock: &EvaluationClock,
    max_age: Nanoseconds,
) -> Result<Nanoseconds, EvidenceProblem> {
    if sample.clock_domain != clock.clock_domain || sample.boot_id != clock.boot_id {
        return Err(EvidenceProblem::ClockMismatch);
    }
    if sample.finished_monotonic_ns > clock.now {
        return Err(EvidenceProblem::SampleFromFuture);
    }
    if clock
        .last_discontinuity
        .is_some_and(|at| sample.started_monotonic_ns < at)
    {
        return Err(EvidenceProblem::SampleBeforeDiscontinuity);
    }
    let Some(age) = clock
        .now
        .checked_duration_since(sample.started_monotonic_ns)
    else {
        return Err(EvidenceProblem::SampleFromFuture);
    };
    if age > max_age {
        return Err(EvidenceProblem::SampleTooOld { age, max_age });
    }
    Ok(age)
}

pub(super) fn assess<'a, T: ObservationValue>(
    observation: &'a Observation<T>,
    metric: &MetricId,
    scope: ScopeCheck<'_>,
    clock: &EvaluationClock,
    max_age: Nanoseconds,
) -> Result<Usable<'a, T>, EvidenceProblem> {
    if observation.metric_id != *metric {
        return Err(EvidenceProblem::MetricMismatch);
    }
    let scope_matches: bool = match scope {
        ScopeCheck::Exact(expected) => observation.scope == *expected,
        ScopeCheck::Kind(expected) => observation.scope.kind == *expected,
    };
    if !scope_matches {
        return Err(EvidenceProblem::ScopeMismatch);
    }
    match &observation.reading {
        Reading::Available(_) => {}
        Reading::Unavailable(reason) => {
            return Err(EvidenceProblem::Unavailable {
                reason: reason.clone(),
            });
        }
        Reading::Unrecognized(_) => return Err(EvidenceProblem::Unrecognized),
    }
    let Some(value) = observation.value() else {
        return Err(EvidenceProblem::UnitMismatch);
    };
    if observation.coverage != Coverage::Complete {
        return Err(EvidenceProblem::CoverageIncomplete);
    }
    sample_age(&observation.sample, clock, max_age)?;
    Ok(Usable {
        value,
        sample: &observation.sample,
    })
}

pub(super) fn report<T: ObservationValue + Display>(
    observation: &Observation<T>,
    clock: &EvaluationClock,
    problem: Option<EvidenceProblem>,
) -> EvidenceReport {
    let sample: &Sample = &observation.sample;
    let comparable: bool =
        sample.clock_domain == clock.clock_domain && sample.boot_id == clock.boot_id;
    let age: Option<Nanoseconds> = if comparable {
        clock
            .now
            .checked_duration_since(sample.started_monotonic_ns)
    } else {
        None
    };
    EvidenceReport {
        metric_id: observation.metric_id.clone(),
        scope: Some(observation.scope.clone()),
        value: if problem.is_none() {
            observation.value().map(ToString::to_string)
        } else {
            None
        },
        unit: Some(observation.unit.clone()),
        sample_id: Some(sample.sample_id.clone()),
        captured_at: Some(sample.captured_at),
        sampled_at: Some(sample.started_monotonic_ns),
        age,
        usable: problem.is_none(),
        problem,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroboratingEvidence {
    pub metric_id: MetricId,
    pub scope: Scope,
    pub available: bool,
    pub coverage: Coverage,
    pub sample: Sample,
}

pub const CORROBORATING_MEMORY_METRICS: &[MetricId] = &[
    metric::MEMORY_VM_FREE_PAGES,
    metric::MEMORY_VM_ACTIVE_PAGES,
    metric::MEMORY_VM_INACTIVE_PAGES,
    metric::MEMORY_VM_WIRED_PAGES,
    metric::MEMORY_VM_SPECULATIVE_PAGES,
    metric::MEMORY_VM_INTERNAL_PAGES,
    metric::MEMORY_VM_EXTERNAL_PAGES,
    metric::MEMORY_VM_PAGEINS_TOTAL,
    metric::MEMORY_VM_PAGEOUTS_TOTAL,
    metric::MEMORY_COMPRESSOR_PHYSICAL_PAGES,
    metric::MEMORY_COMPRESSOR_UNCOMPRESSED_PAGES,
    metric::MEMORY_COMPRESSOR_COMPRESSIONS_TOTAL,
    metric::MEMORY_COMPRESSOR_DECOMPRESSIONS_TOTAL,
    metric::MEMORY_SWAP_SWAPINS_TOTAL,
    metric::MEMORY_SWAP_SWAPOUTS_TOTAL,
    metric::MEMORY_SWAP_ALLOCATED_BYTES,
    metric::MEMORY_SWAP_USED_BYTES,
    metric::MEMORY_SWAP_AVAILABLE_BYTES,
];

impl CorroboratingEvidence {
    pub fn from_observation<T: ObservationValue>(observation: &Observation<T>) -> Self {
        Self {
            metric_id: observation.metric_id.clone(),
            scope: observation.scope.clone(),
            available: observation.is_available(),
            coverage: observation.coverage.clone(),
            sample: observation.sample.clone(),
        }
    }

    pub(super) fn corroborates(&self, clock: &EvaluationClock, max_age: Nanoseconds) -> bool {
        self.available
            && self.coverage == Coverage::Complete
            && CORROBORATING_MEMORY_METRICS.contains(&self.metric_id)
            && self.scope.kind == ScopeKind::Host
            && sample_age(&self.sample, clock, max_age).is_ok()
    }
}
