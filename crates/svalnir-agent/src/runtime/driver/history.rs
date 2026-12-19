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
    last: Option<(MonotonicNanos, CapacityLevel, bool)>,
}

impl SampleHistory {
    pub(super) fn new(directory: &Path) -> Self {
        Self {
            path: directory.join(CATALOG_FILE_NAME),
            limit: None,
            store: None,
            failure: None,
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
        match Store::open(&self.path, &options) {
            Ok(store) => {
                self.store = Some(store);
                self.failure = None;
            }
            Err(_) => {
                if self.failure.is_none() {
                    tracing::warn!("the catalog store is not usable");
                }
                self.failure = Some(now);
            }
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
        match store.insert_samples(&encoded) {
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
