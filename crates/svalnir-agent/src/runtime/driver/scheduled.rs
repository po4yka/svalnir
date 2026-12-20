use std::path::{Path, PathBuf};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use svalnir_core::config::ScanSettings;
use svalnir_core::policy::CapacityLevel;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::state::PressureState;
use svalnir_core::time::MonotonicNanos;

use super::{ClockHandle, Driver, TimeReading};
use crate::runtime::storage_schedule::{self, ScheduleStatus, TaskStatus};
use crate::scan::CancellationToken;

mod work;
use work::{Saved, Work};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Task {
    Scan,
    Inspection,
}

const TASKS: [Task; 2] = [Task::Scan, Task::Inspection];
const STOPPED: &str = "The agent stopped before the task finished.";
const DEADLINE: &str = "The task reached its time limit.";

impl Task {
    const fn budget(self) -> Nanoseconds {
        match self {
            Self::Scan => Nanoseconds::new(1_800_000_000_000),
            Self::Inspection => Nanoseconds::new(300_000_000_000),
        }
    }

    fn slot(self, status: &mut ScheduleStatus) -> &mut Option<TaskStatus> {
        match self {
            Self::Scan => &mut status.scan,
            Self::Inspection => &mut status.inspection,
        }
    }

    fn settings(self, settings: &ScanSettings) -> Option<(Option<String>, Duration)> {
        match self {
            Self::Scan => Some((
                Some(settings.scheduled_root.as_ref()?.to_string()),
                settings.scheduled_interval,
            )),
            Self::Inspection => Some((None, settings.inspection_interval?)),
        }
    }

    fn configure(self, status: &mut ScheduleStatus, settings: Option<&ScanSettings>, now: i64) {
        let slot = self.slot(status);
        let Some((root, interval)) = settings.and_then(|settings| self.settings(settings)) else {
            *slot = None;
            return;
        };
        let interval_seconds = i64::try_from(interval.as_secs()).unwrap_or(i64::MAX);
        if let Some(task) = slot
            && task.root == root
        {
            if task.interval_seconds != interval_seconds {
                task.interval_seconds = interval_seconds;
                task.next_due = task
                    .last_attempt
                    .max(task.last_success)
                    .map_or(now, |last| last.saturating_add(interval_seconds));
            }
            return;
        }
        *slot = Some(TaskStatus {
            root,
            interval_seconds,
            last_attempt: None,
            last_success: None,
            next_due: now,
            running: false,
            failed: false,
            reason: None,
        });
    }
}

struct Running {
    handle: JoinHandle<Result<Saved, &'static str>>,
    cancel: CancellationToken,
    revision: Option<u64>,
    start: MonotonicNanos,
}

pub(super) struct Scheduled {
    directory: PathBuf,
    running: [Option<Running>; 2],
    status: ScheduleStatus,
    persisted: Option<ScheduleStatus>,
}

impl Scheduled {
    pub(super) fn new(directory: &Path) -> Self {
        let mut scheduler = Self {
            directory: directory.into(),
            running: [None, None],
            status: ScheduleStatus::default(),
            persisted: None,
        };
        scheduler.load();
        scheduler
    }

    fn load(&mut self) {
        if let Ok(record) = storage_schedule::read(&self.directory) {
            self.status = record.unwrap_or_default();
            self.persisted = Some(self.status.clone());
            for kind in TASKS {
                if let Some(task) = kind.slot(&mut self.status)
                    && task.running
                {
                    task.running = false;
                    task.reason = Some(STOPPED.into());
                    task.failed = true;
                }
            }
            self.flush();
        }
    }

    fn flush(&mut self) -> bool {
        if self.persisted.as_ref() == Some(&self.status) {
            return true;
        }
        if self.persisted.is_none()
            || storage_schedule::write(&self.directory, &self.status).is_err()
        {
            return false;
        }
        self.persisted = Some(self.status.clone());
        true
    }

    pub(super) fn failed(&self) -> bool {
        self.persisted.as_ref() != Some(&self.status)
            || self.status.scan.as_ref().is_some_and(|task| task.failed)
            || self
                .status
                .inspection
                .as_ref()
                .is_some_and(|task| task.failed)
    }

    fn interrupt(&mut self, kind: Task, reason: &'static str) {
        let Some(job) = &self.running[kind as usize] else {
            return;
        };
        if let Some(task) = kind.slot(&mut self.status)
            && task.running
        {
            job.cancel.cancel();
            task.running = false;
            task.reason = Some(reason.to_owned());
            task.failed = reason == DEADLINE;
        }
    }

    fn check_running(
        &mut self,
        kind: Task,
        now: MonotonicNanos,
        revision: Option<u64>,
        blocked: Option<&'static str>,
    ) -> bool {
        let Some(job) = &self.running[kind as usize] else {
            return false;
        };
        let reason = if job.revision != revision {
            Some("The active configuration changed.")
        } else if now
            .checked_duration_since(job.start)
            .is_none_or(|age| age >= kind.budget())
        {
            Some(DEADLINE)
        } else {
            blocked
        };
        if let Some(reason) = reason
            && !job.cancel.is_cancelled()
        {
            self.interrupt(kind, reason);
            return true;
        }
        false
    }

    pub(super) fn stop(&mut self) {
        self.interrupt_all(STOPPED);
    }

    pub(super) fn interrupt_all(&mut self, reason: &'static str) {
        for kind in TASKS {
            self.reap(kind);
            self.interrupt(kind, reason);
        }
        self.flush();
    }

    fn reap(&mut self, kind: Task) {
        let slot = &mut self.running[kind as usize];
        if slot.as_ref().is_none_or(|job| !job.handle.is_finished()) {
            return;
        }
        let Some(job) = slot.take() else { return };
        let outcome = job
            .handle
            .join()
            .unwrap_or(Err("The background worker stopped unexpectedly."));
        let Some(task) = kind.slot(&mut self.status) else {
            return;
        };
        match outcome {
            Ok(saved) => {
                task.last_success = Some(saved.finished);
                task.next_due = task
                    .next_due
                    .max(saved.finished.saturating_add(task.interval_seconds));
                task.failed = saved.retention_failed;
                task.reason = saved.detail.map(str::to_owned);
            }
            Err(reason) if task.running => {
                task.reason = Some(reason.to_owned());
                task.failed = true;
            }
            Err(_) => {}
        }
        task.running = false;
    }

    fn reserve(&mut self, kind: Task, now: i64, blocked: Option<&str>) -> bool {
        let Some(task) = kind.slot(&mut self.status) else {
            return false;
        };
        if now < task.next_due {
            return false;
        }
        if let Some(reason) = blocked {
            if task.reason.as_deref() != Some(reason) {
                task.reason = Some(reason.to_owned());
            }
            return false;
        }
        let prior = task.clone();
        task.last_attempt = Some(now);
        task.next_due = now.saturating_add(task.interval_seconds);
        task.running = true;
        task.failed = false;
        task.reason = None;
        if self.flush() {
            return true;
        }
        *kind.slot(&mut self.status) = Some(TaskStatus {
            reason: Some("The agent could not save the next run time.".into()),
            failed: true,
            ..prior
        });
        false
    }
}

impl Drop for Scheduled {
    fn drop(&mut self) {
        for job in self.running.iter().flatten() {
            job.cancel.cancel();
        }
    }
}

impl Driver {
    #[cfg(all(test, target_os = "macos"))]
    pub(in crate::runtime) fn finish_scheduled_check(&mut self) -> bool {
        let pending = self.wait_for_scheduled_work();
        if pending {
            assert!(!self.scheduled.failed());
            assert!(
                self.scheduled
                    .status
                    .scan
                    .as_ref()
                    .is_none_or(|task| task.last_success.is_some())
            );
        }
        pending
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(in crate::runtime) fn wait_for_scheduled_work(&mut self) -> bool {
        let pending = self.scheduled.running.iter().any(Option::is_some);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        for kind in TASKS {
            if let Some(job) = &self.scheduled.running[kind as usize] {
                assert!(!job.cancel.is_cancelled());
                while !job.handle.is_finished() {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                self.scheduled.reap(kind);
            }
        }
        assert!(self.scheduled.flush());
        pending
    }

    fn schedule_block(&self, now: MonotonicNanos) -> Option<&'static str> {
        if self.stopping {
            Some(STOPPED)
        } else if self.authority_unread || self.record_health.unavailable() {
            Some("The active configuration or the agent journal is unavailable.")
        } else if self.history.unavailable() {
            Some("The storage history database is unavailable.")
        } else if self.state.paused {
            Some("The agent is paused.")
        } else if self.over_budget {
            Some("The agent is above its memory budget.")
        } else if self.settings.home_directory.is_none() {
            Some("The home directory is unavailable.")
        } else if self
            .last_sample_at
            .and_then(|at| now.checked_duration_since(at))
            .is_none_or(|age| age >= self.settings.sample_stale_after)
        {
            Some("The agent needs a fresh resource sample.")
        } else if self.startup_capacity.is_none() {
            Some("The startup volume has no fresh capacity reading.")
        } else if !matches!(
            self.startup_capacity,
            Some((
                CapacityLevel::AtRecoveryTarget | CapacityLevel::AboveWarning,
                _
            ))
        ) {
            Some("Free space on the startup volume is low.")
        } else if !matches!(
            self.observations
                .memory
                .pressure
                .as_ref()
                .and_then(|p| p.value()),
            Some(PressureState::Normal)
        ) {
            Some("Memory pressure is high or unknown.")
        } else if self.state.outstanding.is_some()
            || !self.state.disk_incidents.is_empty()
            || self.state.memory_incident.is_some()
        {
            Some("An intervention or resource incident is active.")
        } else if self.optional_reduced || self.fast_sampling {
            Some("The agent has reduced background work to limit resource use.")
        } else {
            None
        }
    }

    pub(super) fn update_schedule(&mut self, time: &TimeReading, fresh: bool) {
        if self.scheduled.persisted.is_none() {
            if fresh {
                self.scheduled.load();
            }
            if self.scheduled.persisted.is_none() {
                return;
            }
        }
        let blocked = self.schedule_block(time.clock.now);
        let now = time.wall.unix_seconds();
        let mut changed = false;
        for kind in TASKS {
            let was_running = self.scheduled.running[kind as usize].is_some();
            self.scheduled.reap(kind);
            if self.scheduled.running[kind as usize].is_some() {
                changed |= self.scheduled.check_running(
                    kind,
                    time.clock.now,
                    self.authority_revision,
                    blocked,
                );
                continue;
            }
            changed |= was_running;
            if !fresh || self.stopping {
                continue;
            }
            if !self.authority_unread {
                kind.configure(
                    &mut self.scheduled.status,
                    self.effective
                        .as_ref()
                        .map(svalnir_core::config::ValidatedConfig::scan),
                    now,
                );
            }
            if self.scheduled.reserve(kind, now, blocked) {
                self.start_scheduled_work(kind, time);
            }
        }
        if fresh || changed {
            self.scheduled.flush();
        }
    }

    fn start_scheduled_work(&mut self, kind: Task, time: &TimeReading) {
        let Some(config) = &self.effective else {
            return;
        };
        let Some(home) = self.settings.home_directory.clone() else {
            return;
        };
        let work = Work {
            directory: self.scheduled.directory.clone(),
            home,
            user: self.settings.principal,
            config: config.clone(),
            cancel: CancellationToken::new(),
            start: time.clock.now,
            clock: ClockHandle(std::sync::Arc::clone(&self.clock)),
        };
        let cancel = work.cancel.clone();
        match Builder::new()
            .name(format!("storage-{kind:?}"))
            .spawn(move || work.run(kind))
        {
            Ok(handle) => {
                self.scheduled.running[kind as usize] = Some(Running {
                    handle,
                    cancel,
                    revision: self.authority_revision,
                    start: time.clock.now,
                });
            }
            Err(_) => {
                if let Some(task) = kind.slot(&mut self.scheduled.status) {
                    task.running = false;
                    task.failed = true;
                    task.reason = Some("The agent could not start a background worker.".into());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
