use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::state::{AuthorityState, Change, Fallback, InstanceInhibition, Settled};
use crate::id::{BootId, ClockDomainId};
use crate::policy::EvaluationClock;
use crate::process::Uid;
use crate::quantity::Nanoseconds;
use crate::time::{MonotonicNanos, WallTime};

const NANOSECONDS_PER_SECOND: u128 = 1_000_000_000;

#[derive(Debug, Clone, Copy)]
pub struct ControlClock<'a> {
    pub clock: &'a EvaluationClock,
    pub wall: WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseDeadline {
    pub monotonic: MonotonicNanos,
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
    pub wall: WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pause {
    pub started_wall: WallTime,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub deadline: Option<PauseDeadline>,
}

impl Pause {
    pub(super) fn longer(left: Self, right: Self) -> Self {
        match (&left.deadline, &right.deadline) {
            (None, _) => left,
            (_, None) => right,
            (Some(first), Some(second)) => {
                let same_timeline: bool =
                    first.clock_domain == second.clock_domain && first.boot_id == second.boot_id;
                let second_is_later: bool = if same_timeline {
                    second.monotonic > first.monotonic
                } else {
                    second.wall > first.wall
                };
                if second_is_later { right } else { left }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementFloor {
    pub at: MonotonicNanos,
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseBasis {
    Indefinite,
    Monotonic,
    Retained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PauseStatus {
    NotPaused,
    Paused {
        remaining: Option<Nanoseconds>,
        until: Option<WallTime>,
        basis: PauseBasis,
    },
    Expired {
        floor: MonotonicNanos,
    },
}

impl PauseStatus {
    pub const fn is_paused(&self) -> bool {
        matches!(self, Self::Paused { .. })
    }
}

fn wall_after(start: WallTime, duration: Nanoseconds) -> Option<WallTime> {
    let total: u128 =
        u128::from(start.subsecond_nanoseconds()).checked_add(u128::from(duration.get()))?;
    let seconds: i64 = i64::try_from(total / NANOSECONDS_PER_SECOND).ok()?;
    let fraction: u32 = u32::try_from(total % NANOSECONDS_PER_SECOND).ok()?;
    let unix_seconds: i64 = start.unix_seconds().checked_add(seconds)?;
    WallTime::from_unix(unix_seconds, fraction).ok()
}

pub fn pause_status(pause: Option<&Pause>, clock: &ControlClock<'_>) -> PauseStatus {
    let Some(pause) = pause else {
        return PauseStatus::NotPaused;
    };
    let Some(deadline) = &pause.deadline else {
        return PauseStatus::Paused {
            remaining: None,
            until: None,
            basis: PauseBasis::Indefinite,
        };
    };
    let same_timeline: bool = deadline.clock_domain == clock.clock.clock_domain
        && deadline.boot_id == clock.clock.boot_id;
    if same_timeline {
        return match deadline.monotonic.checked_duration_since(clock.clock.now) {
            Some(remaining) if remaining > Nanoseconds::ZERO => PauseStatus::Paused {
                remaining: Some(remaining),
                until: Some(deadline.wall),
                basis: PauseBasis::Monotonic,
            },
            _ => PauseStatus::Expired {
                floor: deadline.monotonic,
            },
        };
    }
    PauseStatus::Paused {
        remaining: None,
        until: None,
        basis: PauseBasis::Retained,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseRequest {
    pub principal: Uid,
    pub duration: Option<Nanoseconds>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PauseRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
    #[error("the length of the pause is zero")]
    ZeroDuration,
    #[error("the expiry of the pause is out of range")]
    DeadlineOutOfRange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PauseReport {
    pub pause: Pause,
    pub replaced: Option<Pause>,
}

pub fn pause(
    state: &AuthorityState,
    request: &PauseRequest,
    clock: &ControlClock<'_>,
) -> Result<Change<PauseReport>, PauseRefusal> {
    if request.principal != state.principal {
        return Err(PauseRefusal::WrongPrincipal);
    }
    let deadline: Option<PauseDeadline> = match request.duration {
        None => None,
        Some(duration) if duration == Nanoseconds::ZERO => {
            return Err(PauseRefusal::ZeroDuration);
        }
        Some(duration) => Some(PauseDeadline {
            monotonic: clock
                .clock
                .now
                .checked_add(duration)
                .ok_or(PauseRefusal::DeadlineOutOfRange)?,
            clock_domain: clock.clock.clock_domain.clone(),
            boot_id: clock.clock.boot_id.clone(),
            wall: wall_after(clock.wall, duration).ok_or(PauseRefusal::DeadlineOutOfRange)?,
        }),
    };
    let new_pause: Pause = Pause {
        started_wall: clock.wall,
        deadline,
    };
    let mut next: AuthorityState = state.clone();
    let replaced: Option<Pause> = next.pause.replace(new_pause.clone());
    let report: PauseReport = PauseReport {
        pause: new_pause.clone(),
        replaced,
    };
    let on_failure: Fallback = Fallback {
        guards: Vec::new(),
        pause: Some(new_pause),
    };
    let on_durable: Settled = Settled {
        clear_pause: true,
        ..Settled::default()
    };
    Ok(Change::new(state, next, report, on_failure, on_durable))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeRequest {
    pub principal: Uid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ResumeRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResumeReport {
    pub durable_pause: Option<Pause>,
    pub volatile_pause: Option<Pause>,
    pub requires_fresh_measurement: bool,
    pub measurement_floor: MeasurementFloor,
}

pub fn resume(
    state: &AuthorityState,
    inhibition: &InstanceInhibition,
    request: &ResumeRequest,
    clock: &ControlClock<'_>,
) -> Result<Change<ResumeReport>, ResumeRefusal> {
    if request.principal != state.principal {
        return Err(ResumeRefusal::WrongPrincipal);
    }
    let floor: MeasurementFloor = MeasurementFloor {
        at: clock.clock.now,
        clock_domain: clock.clock.clock_domain.clone(),
        boot_id: clock.clock.boot_id.clone(),
    };
    let mut next: AuthorityState = state.clone();
    let durable_pause: Option<Pause> = next.pause.take();
    if durable_pause.is_some() {
        next.resume_floor = Some(floor.clone());
    }
    let report: ResumeReport = ResumeReport {
        durable_pause,
        volatile_pause: inhibition.pause.clone(),
        requires_fresh_measurement: true,
        measurement_floor: floor.clone(),
    };
    let on_durable: Settled = Settled {
        clear_guards: Vec::new(),
        clear_pause: true,
        floor: Some(floor),
    };
    Ok(Change::new(
        state,
        next,
        report,
        Fallback::default(),
        on_durable,
    ))
}

pub fn measurement_floor(
    state: &AuthorityState,
    inhibition: &InstanceInhibition,
    clock: &ControlClock<'_>,
) -> Option<MonotonicNanos> {
    let of_timeline = |floor: Option<&MeasurementFloor>| {
        floor
            .filter(|floor| {
                floor.clock_domain == clock.clock.clock_domain
                    && floor.boot_id == clock.clock.boot_id
            })
            .map(|floor| floor.at)
    };
    let resumed: Option<MonotonicNanos> = of_timeline(inhibition.measurement_floor.as_ref());
    let resumed_durably: Option<MonotonicNanos> = of_timeline(state.resume_floor.as_ref());
    let expired = |pause: Option<&Pause>| match pause_status(pause, clock) {
        PauseStatus::Expired { floor } => Some(floor),
        _ => None,
    };
    [
        resumed,
        resumed_durably,
        expired(state.pause.as_ref()),
        expired(inhibition.pause.as_ref()),
    ]
    .into_iter()
    .flatten()
    .max()
}
