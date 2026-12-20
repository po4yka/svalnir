use std::path::{Path, PathBuf};
use std::time::Duration;

use svalnir_core::observation::Observation;
use svalnir_core::policy::CapacityLevel;
use svalnir_core::quantity::{Bytes, Nanoseconds};
use svalnir_core::time::MonotonicNanos;

use crate::client::state::CATALOG_FILE_NAME;
use crate::controller::Observations;
use crate::store::{EncodedSample, Store, StoreError, StoreOptions};

const MINUTE: Nanoseconds = Nanoseconds::new(60_000_000_000);

pub(super) struct SampleHistory {
    path: PathBuf,
    limit: Option<Bytes>,
    pub(super) store: Option<Store>,
    failure: Option<MonotonicNanos>,
    last_rotation: Option<MonotonicNanos>,
    last: Option<(MonotonicNanos, CapacityLevel, bool)>,
}

impl SampleHistory {
    pub(super) fn new(directory: &Path) -> Self {
        Self {
            path: directory.join(CATALOG_FILE_NAME),
            limit: None,
            store: None,
            failure: None,
            last_rotation: None,
            last: None,
        }
    }

    pub(super) fn unavailable(&self) -> bool {
        self.failure.is_some()
    }

    pub(super) fn connect(&mut self, now: MonotonicNanos, limit: Bytes) {
        if self.limit != Some(limit) {
            self.limit = Some(limit);
            self.store = None;
            self.failure = None;
            self.last_rotation = None;
            self.last = None;
        }
        if self.store.is_some()
            || self.failure.is_some_and(|failed| {
                now.checked_duration_since(failed)
                    .is_some_and(|age| age < MINUTE)
            })
        {
            return;
        }
        let options = StoreOptions {
            busy_timeout: Duration::ZERO,
            max_database_size: self.limit,
        };
        if let Ok(store) = Store::open(&self.path, &options) {
            self.store = Some(store);
            self.failure = None;
        } else {
            if self.failure.is_none() {
                tracing::warn!("the catalog store is not usable");
            }
            self.failure = Some(now);
        }
    }

    pub(super) fn retain(
        &mut self,
        now: MonotonicNanos,
        level: CapacityLevel,
        reduced: bool,
        observations: &Observations,
        sleep: Option<&Observation<Nanoseconds>>,
    ) {
        let Some(store) = &mut self.store else { return };
        let rotation_due = self.last_rotation.is_none_or(|at| {
            now.checked_duration_since(at)
                .is_none_or(|age| age >= MINUTE)
        });
        if self.failure.is_some() && !rotation_due {
            return;
        }
        if reduced
            && self.last.is_some_and(|(at, earlier, was_reduced)| {
                was_reduced
                    && earlier == level
                    && now
                        .checked_duration_since(at)
                        .is_some_and(|age| age < MINUTE)
            })
        {
            return;
        }
        let mut encoded = Vec::new();
        if !reduced
            && let Some(pressure) = &observations.memory.pressure
            && let Ok(sample) = EncodedSample::encode(pressure)
        {
            encoded.push(sample);
        }
        let before = encoded.len();
        for volume in &observations.volumes {
            if let Ok(sample) = EncodedSample::encode(&volume.available) {
                encoded.push(sample);
            }
        }
        let has_capacity = encoded.len() > before;
        if has_capacity
            && let Some(sleep) = sleep
            && let Ok(sample) = EncodedSample::encode(sleep)
        {
            encoded.push(sample);
        }
        if encoded.is_empty() {
            return;
        }
        let result = match store.insert_samples(&encoded) {
            Err(StoreError::Full(_)) if rotation_due && has_capacity => {
                self.last_rotation = Some(now);
                store.rotate_samples(&encoded)
            }
            result => result,
        };
        match result {
            Ok(()) => {
                if has_capacity {
                    self.last = Some((now, level, reduced));
                }
                self.failure = None;
            }
            Err(error) => {
                self.failure = Some(now);
                if !matches!(error, StoreError::Full(_) | StoreError::Busy(_)) {
                    self.store = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::tests::support::observations;
    use crate::store::{QueryLimit, SampleQuery};
    use svalnir_core::time::WallTime;

    fn retained(history: &SampleHistory) -> u64 {
        let store = history.store.as_ref().unwrap();
        store.sample_count().unwrap().get()
    }

    fn full_history() -> (SampleHistory, Observations, u64) {
        let mut history = SampleHistory::new(Path::new("/unused"));
        let mut store = Store::open_in_memory(&StoreOptions {
            max_database_size: Some(Bytes::new(48 * 4096)),
            ..StoreOptions::default()
        })
        .unwrap();
        let mut readings = observations(Some(4096), None, 1_000_000_000);
        let reading = &mut readings.volumes[0].available;
        for second in 0..10_000 {
            reading.sample.captured_at = WallTime::from_unix(second, 0).unwrap();
            match store.insert_sample(reading) {
                Ok(()) => {}
                Err(StoreError::Full(_)) => {
                    let count = store.sample_count().unwrap().get();
                    assert!(count >= 128);
                    history.store = Some(store);
                    return (history, readings, count);
                }
                Err(error) => panic!("{error}"),
            }
        }
        panic!("the store did not reach its limit")
    }

    #[test]
    fn an_incident_rotates_a_full_history_and_keeps_the_current_reading() {
        let (mut history, readings, count) = full_history();
        let now = MonotonicNanos::new(1_000_000_000);
        history.retain(now, CapacityLevel::Emergency, true, &readings, None);
        assert!(!history.unavailable());
        let store = history.store.as_ref().unwrap();
        let kept = store.sample_count().unwrap().get();
        assert_eq!(kept, count - 64 + 1);
        assert_eq!(
            store
                .count_samples_before(WallTime::from_unix(64, 0).unwrap())
                .unwrap(),
            0
        );
        let latest = store
            .samples(&SampleQuery::newest(QueryLimit::new(1).unwrap()))
            .unwrap();
        assert_eq!(
            latest[0].sample.captured_at(),
            readings.volumes[0].available.sample.captured_at
        );
        history.retain(
            MonotonicNanos::new(60_000_000_000),
            CapacityLevel::Emergency,
            true,
            &readings,
            None,
        );
        assert_eq!(retained(&history), kept);
    }

    #[test]
    fn a_failed_rotation_keeps_the_series_and_backs_off_for_one_minute() {
        let (mut history, readings, count) = full_history();
        let mut too_large = readings.clone();
        too_large.volumes = vec![readings.volumes[0].clone(); 1024];
        history.retain(
            MonotonicNanos::new(0),
            CapacityLevel::Emergency,
            true,
            &too_large,
            None,
        );
        assert!(history.unavailable());
        assert_eq!(retained(&history), count);
        history.retain(
            MonotonicNanos::new(59_000_000_000),
            CapacityLevel::Reclaim,
            true,
            &readings,
            None,
        );
        assert!(history.unavailable());
        assert_eq!(retained(&history), count);
        history.retain(
            MonotonicNanos::new(60_000_000_000),
            CapacityLevel::Emergency,
            true,
            &readings,
            None,
        );
        assert!(!history.unavailable());
        assert_eq!(retained(&history), count - 64 + 1);
    }
}
