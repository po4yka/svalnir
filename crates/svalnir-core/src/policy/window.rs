use serde::{Deserialize, Serialize};

use super::evidence::EvidenceProblem;
use crate::id::{BootId, ClockDomainId, CollectorEpochId, SampleId};
use crate::quantity::Nanoseconds;
use crate::time::MonotonicNanos;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ContinuityGeneration(u64);

impl ContinuityGeneration {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowBinding {
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
    pub collector_epoch: CollectorEpochId,
    pub continuity: ContinuityGeneration,
    pub subject: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QualificationWindow {
    #[default]
    Idle,
    Open(OpenWindow),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpenWindow {
    pub binding: WindowBinding,
    pub first_at: MonotonicNanos,
    pub last_at: MonotonicNanos,
    pub last_sample: SampleId,
    pub instants: u32,
}

impl OpenWindow {
    fn span(&self) -> Nanoseconds {
        self.last_at
            .checked_duration_since(self.first_at)
            .unwrap_or(Nanoseconds::ZERO)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifyingSample {
    pub binding: WindowBinding,
    pub at: MonotonicNanos,
    pub sample_id: SampleId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowEvidence {
    Holds(QualifyingSample),
    Contradicts,
    Unusable(EvidenceProblem),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ResetCause {
    Contradicted,
    EvidenceUnusable { problem: EvidenceProblem },
    Gap,
    IdentityChanged,
    ClockDiscontinuity,
    CollectorRestarted,
    TimeWentBackwards,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "transition", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WindowTransition {
    Idle,
    Started,
    Continued,
    Unchanged,
    Qualified,
    Reset(ResetCause),
    Restarted(ResetCause),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowStep {
    pub window: QualificationWindow,
    pub report: WindowReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct WindowReport {
    #[serde(flatten)]
    pub transition: WindowTransition,
    pub qualified: bool,
    pub observed_for: Nanoseconds,
    pub required: Nanoseconds,
    pub instants: u32,
}

fn step(
    window: QualificationWindow,
    transition: WindowTransition,
    required: Nanoseconds,
) -> WindowStep {
    let (observed_for, instants): (Nanoseconds, u32) = match &window {
        QualificationWindow::Idle => (Nanoseconds::ZERO, 0),
        QualificationWindow::Open(open) => (open.span(), open.instants),
    };
    let qualified: bool = instants >= 2 && observed_for >= required;
    let transition: WindowTransition = match transition {
        WindowTransition::Continued if qualified => WindowTransition::Qualified,
        other => other,
    };
    WindowStep {
        window,
        report: WindowReport {
            transition,
            qualified,
            observed_for,
            required,
            instants,
        },
    }
}

fn open_at(sample: QualifyingSample) -> QualificationWindow {
    QualificationWindow::Open(OpenWindow {
        binding: sample.binding,
        first_at: sample.at,
        last_at: sample.at,
        last_sample: sample.sample_id,
        instants: 1,
    })
}

fn binding_change(window: &WindowBinding, sample: &WindowBinding) -> Option<ResetCause> {
    if window.clock_domain != sample.clock_domain
        || window.boot_id != sample.boot_id
        || window.continuity != sample.continuity
    {
        Some(ResetCause::ClockDiscontinuity)
    } else if window.collector_epoch != sample.collector_epoch {
        Some(ResetCause::CollectorRestarted)
    } else if window.subject != sample.subject {
        Some(ResetCause::IdentityChanged)
    } else {
        None
    }
}

pub fn advance(
    prior: &QualificationWindow,
    evidence: WindowEvidence,
    required: Nanoseconds,
    max_gap: Nanoseconds,
) -> WindowStep {
    let sample: QualifyingSample = match evidence {
        WindowEvidence::Holds(sample) => sample,
        WindowEvidence::Contradicts => {
            return reset(prior, ResetCause::Contradicted, required);
        }
        WindowEvidence::Unusable(problem) => {
            return reset(prior, ResetCause::EvidenceUnusable { problem }, required);
        }
    };
    let QualificationWindow::Open(open) = prior else {
        return step(open_at(sample), WindowTransition::Started, required);
    };
    if let Some(cause) = binding_change(&open.binding, &sample.binding) {
        return step(
            open_at(sample),
            WindowTransition::Restarted(cause),
            required,
        );
    }
    if sample.sample_id == open.last_sample || sample.at == open.last_at {
        return step(prior.clone(), WindowTransition::Unchanged, required);
    }
    let Some(gap) = sample.at.checked_duration_since(open.last_at) else {
        let cause: ResetCause = ResetCause::TimeWentBackwards;
        return step(
            open_at(sample),
            WindowTransition::Restarted(cause),
            required,
        );
    };
    if gap > max_gap {
        let cause: ResetCause = ResetCause::Gap;
        return step(
            open_at(sample),
            WindowTransition::Restarted(cause),
            required,
        );
    }
    let continued: QualificationWindow = QualificationWindow::Open(OpenWindow {
        binding: open.binding.clone(),
        first_at: open.first_at,
        last_at: sample.at,
        last_sample: sample.sample_id,
        instants: open.instants.saturating_add(1),
    });
    step(continued, WindowTransition::Continued, required)
}

fn reset(prior: &QualificationWindow, cause: ResetCause, required: Nanoseconds) -> WindowStep {
    let transition: WindowTransition = match prior {
        QualificationWindow::Idle => WindowTransition::Idle,
        QualificationWindow::Open(_) => WindowTransition::Reset(cause),
    };
    step(QualificationWindow::Idle, transition, required)
}
