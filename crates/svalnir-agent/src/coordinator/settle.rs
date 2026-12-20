//! The settled after-sample of the available capacity
//! (`docs/ACTION_CONTRACTS.md` section 9, "Settled after-sample").
//!
//! After the last step of a filesystem operation, the available capacity
//! can still change while the file system frees the blocks. The coordinator
//! therefore takes the after-sample again at an interval, until two samples
//! in sequence differ by less than a bound or until a limit of samples, and
//! records whether the sample settled.
//!
//! The samples come after the settlement of the operation: its leases and
//! its reservation are released as before, so the wait holds no lease and
//! blocks no other operation. Each sample is one call of the measurement
//! port in [`Coordinator::step`], which never sleeps, so the wait does not
//! stall observation.

use svalnir_core::action::{AfterSample, AfterSampleState, CapacityEffect, ResourceEffect};
use svalnir_core::id::{OperationId, VolumeId};
use svalnir_core::observation::Observation;
use svalnir_core::quantity::{Bytes, Nanoseconds};
use svalnir_core::time::MonotonicNanos;

use super::core::{Active, Coordinator};
use super::ports::CoordinatorJournal;
use crate::journal::OperationJournalError;

/// The bounds of the repeated after-sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfterSampleLimits {
    /// The time between two after-samples.
    pub interval: Nanoseconds,
    /// Two samples in sequence that differ by less than this bound settle
    /// the after value.
    pub bound: Bytes,
    /// The largest number of after-samples, the first one included. With
    /// 1, the coordinator takes no further sample and the first one is not
    /// settled.
    pub max_samples: u32,
}

impl Default for AfterSampleLimits {
    fn default() -> Self {
        Self {
            interval: Nanoseconds::new(2_000_000_000),
            bound: Bytes::new(16 * 1024 * 1024),
            max_samples: 5,
        }
    }
}

/// The largest number of operations whose after-sample the coordinator
/// takes again at one time. An operation above it is not settled.
pub const MAX_SETTLING_OPERATIONS: usize = 16;

const MAX_SAMPLE_WRITE_RETRIES: u8 = 2;

/// One settled operation whose after-sample is not settled yet.
#[derive(Debug)]
pub(super) struct Settling {
    operation_id: OperationId,
    /// The volume and the before-observation of each capacity effect; the
    /// capacity effects are the first entries of `effects`, in this order.
    baseline: Vec<(VolumeId, Observation<Bytes>)>,
    effects: Vec<ResourceEffect>,
    samples: u32,
    write_failures: u8,
    already_degraded: bool,
    due: MonotonicNanos,
}

/// The time `interval` after `now`, or the latest time on overflow.
fn later(now: MonotonicNanos, interval: Nanoseconds) -> MonotonicNanos {
    now.checked_add(interval)
        .unwrap_or(MonotonicNanos::new(u64::MAX))
}

/// Sets the after-sample state of each capacity effect.
fn mark(effects: &mut [ResourceEffect], after_sample: AfterSample) {
    for effect in effects {
        if let ResourceEffect::Capacity(capacity) = effect {
            *capacity = capacity.clone().with_after_sample(after_sample);
        }
    }
}

/// Whether the effects have a capacity effect.
fn has_capacity(effects: &[ResourceEffect]) -> bool {
    effects
        .iter()
        .any(|effect| matches!(effect, ResourceEffect::Capacity(_)))
}

impl<J: CoordinatorJournal> Coordinator<J> {
    /// Sets the bounds of the repeated after-sample. A test gives short
    /// bounds; the default is [`AfterSampleLimits::default`].
    /// An interval of zero is taken as 1 ns, so that two samples are
    /// never taken in one step.
    pub fn set_after_sample_limits(&mut self, limits: AfterSampleLimits) {
        self.after_sample_limits = AfterSampleLimits {
            interval: Nanoseconds::new(limits.interval.get().max(1)),
            ..limits
        };
    }

    /// Decides, before the record of a settled operation, whether its
    /// after-sample is taken again. Returns whether it is; otherwise each
    /// capacity effect is marked not settled. `now` is `None` when the
    /// clock gave no time.
    pub(super) fn prepare_after_sample(
        &mut self,
        active: &mut Active,
        now: Option<MonotonicNanos>,
    ) -> bool {
        if !has_capacity(&active.effects) {
            return false;
        }
        let again: bool = !active.volatile
            && now.is_some()
            && self.after_sample_limits.max_samples > 1
            && self.settling.len() < MAX_SETTLING_OPERATIONS;
        if !again {
            mark(
                &mut active.effects,
                AfterSample {
                    state: AfterSampleState::NotSettled,
                    samples: 1,
                },
            );
        }
        again
    }

    /// Starts the repeated after-sample of a settled operation whose
    /// record the journal has.
    pub(super) fn start_after_sample(&mut self, active: &Active, now: MonotonicNanos) {
        self.settling.push(Settling {
            operation_id: active.operation.operation_id().clone(),
            baseline: active.baseline.capacity.clone(),
            effects: active.effects.clone(),
            samples: 1,
            write_failures: 0,
            already_degraded: active.degraded,
            due: later(now, self.after_sample_limits.interval),
        });
    }

    /// Marks the after-sample of an operation whose record the journal did
    /// not take as not settled, so that a later write of the record does
    /// not say `pending`.
    pub(super) fn abandon_after_sample(active: &mut Active) {
        mark(
            &mut active.effects,
            AfterSample {
                state: AfterSampleState::NotSettled,
                samples: 1,
            },
        );
    }

    /// Takes the due after-samples. Returns whether a sample was taken and
    /// the time of the next one.
    pub(super) fn sample_after(&mut self, now: MonotonicNanos) -> (bool, Option<MonotonicNanos>) {
        let limits: AfterSampleLimits = self.after_sample_limits;
        let mut worked: bool = false;
        let mut index: usize = 0;
        while index < self.settling.len() {
            if self.settling[index].due > now {
                index += 1;
                continue;
            }
            worked = true;
            let mut entry: Settling = self.settling.swap_remove(index);
            if entry.write_failures != 0 {
                self.write_after_sample(entry, Some(now));
                continue;
            }
            let mut stable: bool = true;
            for (position, (volume, before)) in entry.baseline.iter().enumerate() {
                let Some(ResourceEffect::Capacity(earlier)) = entry.effects.get(position) else {
                    continue;
                };
                let later: Observation<Bytes> = self.measurements.capacity(volume);
                stable &= match (earlier.after().value(), later.value()) {
                    // The two samples are of the same volume.
                    (Some(earlier), Some(later)) => {
                        earlier.get().abs_diff(later.get()) < limits.bound.get()
                    }
                    _ => false,
                };
                entry.effects[position] =
                    ResourceEffect::Capacity(CapacityEffect::new(before.clone(), later));
            }
            entry.samples = entry.samples.saturating_add(1);
            let state: AfterSampleState = if stable {
                AfterSampleState::Settled
            } else if entry.samples >= limits.max_samples {
                AfterSampleState::NotSettled
            } else {
                AfterSampleState::Pending
            };
            mark(
                &mut entry.effects,
                AfterSample {
                    state,
                    samples: entry.samples,
                },
            );
            if state == AfterSampleState::Pending {
                entry.due = later(now, limits.interval);
                self.settling.push(entry);
                // The entry is now at the end; the loop examines it again
                // only after the entries before it, and it is not due.
                continue;
            }
            self.write_after_sample(entry, Some(now));
        }
        let next: Option<MonotonicNanos> = self.settling.iter().map(|entry| entry.due).min();
        (worked, next)
    }

    /// Records each after-sample that is not settled yet as not settled,
    /// with the samples taken so far, for a coordinator that stops. The
    /// agent calls it also when it stops with no release of the
    /// coordinator; [`Coordinator::shutdown`] calls it first.
    pub fn end_after_samples(&mut self) {
        for mut entry in std::mem::take(&mut self.settling) {
            if entry.write_failures == 0 {
                mark(
                    &mut entry.effects,
                    AfterSample {
                        state: AfterSampleState::NotSettled,
                        samples: entry.samples,
                    },
                );
            }
            self.write_after_sample(entry, None);
        }
    }

    /// Writes the final effects of an after-sample to the journal and to
    /// the board. A failed write leaves the earlier record, whose state is
    /// `pending`: a reader takes a `pending` record of a stopped coordinator
    /// as not settled.
    fn write_after_sample(&mut self, mut entry: Settling, now: Option<MonotonicNanos>) {
        let saved = self
            .journal
            .record_resource_effects(&entry.operation_id, &entry.effects);
        if let Err(error) = &saved {
            if matches!(
                error,
                OperationJournalError::Busy(_)
                    | OperationJournalError::Full(_)
                    | OperationJournalError::Io(_)
            ) && entry.write_failures < MAX_SAMPLE_WRITE_RETRIES
                && let Some(next) =
                    now.and_then(|time| time.checked_add(self.after_sample_limits.interval))
            {
                entry.write_failures += 1;
                entry.due = next;
                self.board.replace_effects(&entry.operation_id, None, true);
                self.settling.push(entry);
                return;
            }
            tracing::warn!(
                operation = entry.operation_id.as_str(),
                "the journal did not take the settled after-sample"
            );
        }
        let degraded = entry.already_degraded || saved.is_err();
        self.board
            .replace_effects(&entry.operation_id, Some(&entry.effects), degraded);
        // A parked operation, for example an `UnknownOutcome` one, keeps
        // its view; a later view of it has the final effects.
        if let Some(parked) = self.parked.get_mut(&entry.operation_id) {
            parked.effects.clone_from(&entry.effects);
            parked.degraded = degraded;
        }
    }
}
