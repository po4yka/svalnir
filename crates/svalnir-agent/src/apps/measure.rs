//! The bounded size of one object for a read-only reading: a bundle, a
//! data entry, or a group of the capacity report. A directory is measured
//! with the scanner (one worker, the consent gate, an entry bound, and a
//! time bound); a file or a symbolic link with `lstat`. A partial
//! measurement is a lower bound, and an unavailable size is never zero.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Serialize;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};

use crate::scan::{
    CancellationToken, ConsentGate, NoObserver, ScanClock, ScanError, ScanLimits, ScanRequest,
    run_scan,
};

/// The bounds of the measurements of one reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasureLimits {
    /// The largest number of names that one measurement examines.
    pub max_entries: EntryCount,
    /// The deepest directory level that one measurement opens.
    pub max_depth: u32,
    /// The longest time of one measurement.
    pub max_duration: Duration,
    /// The longest time of all measurements of one reading together. After
    /// it, each size that is not measured is `not_measured`.
    pub total_duration: Duration,
}

impl Default for MeasureLimits {
    fn default() -> Self {
        Self {
            max_entries: EntryCount::new(250_000),
            max_depth: 256,
            max_duration: Duration::from_secs(10),
            total_duration: Duration::from_secs(120),
        }
    }
}

/// Why a size is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeUnavailable {
    /// The object is in a location that macOS guards, and the process does
    /// not have Full Disk Access. The reading did not open it.
    ConsentRequired,
    /// The time of the reading was used up, or the reading was cancelled.
    NotMeasured,
    /// The object does not exist.
    Absent,
    /// The system refused the read of the object.
    PermissionDenied,
    /// The object cannot be read.
    NotReadable,
    /// This build has no scanner for the operating system.
    Unsupported,
}

impl SizeUnavailable {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsentRequired => "consent_required",
            Self::NotMeasured => "not_measured",
            Self::Absent => "absent",
            Self::PermissionDenied => "permission_denied",
            Self::NotReadable => "not_readable",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The size of one object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SizeReading {
    /// The object was measured. With the coverage `partial`, each figure is
    /// a lower bound.
    Measured {
        /// The sum of `st_size`.
        logical_bytes: Bytes,
        /// The sum of `st_blocks * 512`, an object with several names one
        /// time.
        allocated_bytes: Bytes,
        /// The number of names, the object included.
        entries: EntryCount,
        /// `complete` or `partial`.
        coverage: Coverage,
    },
    /// The object has no size; the cause says why.
    Unavailable {
        /// The cause.
        cause: SizeUnavailable,
    },
}

impl SizeReading {
    /// The unavailable reading with `cause`.
    #[must_use]
    pub const fn unavailable(cause: SizeUnavailable) -> Self {
        Self::Unavailable { cause }
    }

    /// The allocated bytes and whether they are complete, when measured.
    #[must_use]
    pub fn allocated(&self) -> Option<(Bytes, bool)> {
        match self {
            Self::Measured {
                allocated_bytes,
                coverage,
                ..
            } => Some((*allocated_bytes, matches!(coverage, Coverage::Complete))),
            Self::Unavailable { .. } => None,
        }
    }
}

/// The time budget of the measurements of one reading.
#[derive(Debug, Clone, Copy)]
pub struct MeasureBudget {
    limits: MeasureLimits,
    deadline: Option<Instant>,
}

impl MeasureBudget {
    /// A budget that starts now.
    #[must_use]
    pub fn start(limits: MeasureLimits) -> Self {
        Self {
            limits,
            deadline: Instant::now().checked_add(limits.total_duration),
        }
    }

    /// The limits of a new budget with the time that is left of this one.
    #[must_use]
    pub fn left(&self) -> MeasureLimits {
        MeasureLimits {
            total_duration: self
                .deadline
                .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
                .unwrap_or_default(),
            ..self.limits
        }
    }

    /// The time that one more measurement can use, or `None` when the
    /// budget is used up.
    fn remaining(&self) -> Option<Duration> {
        let left: Duration = self
            .deadline?
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())?;
        Some(left.min(self.limits.max_duration))
    }
}

/// The scan identity of a reading. The reading saves no scan.
fn scan_id() -> Option<ScanId> {
    ScanId::new("bounded_measurement").ok()
}

/// Measures the object at `path` within the budget. The object is read
/// with `lstat` first; a directory is scanned with the consent gate.
pub fn measure(
    path: &Path,
    gate: Option<&ConsentGate>,
    budget: &MeasureBudget,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> SizeReading {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return SizeReading::unavailable(SizeUnavailable::Absent);
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return SizeReading::unavailable(SizeUnavailable::PermissionDenied);
        }
        Err(_) => return SizeReading::unavailable(SizeUnavailable::NotReadable),
    };
    if !metadata.is_dir() {
        return SizeReading::Measured {
            logical_bytes: Bytes::new(metadata.size()),
            allocated_bytes: Bytes::new(metadata.blocks().saturating_mul(512)),
            entries: EntryCount::new(1),
            coverage: Coverage::Complete,
        };
    }
    if cancel.is_cancelled() {
        return SizeReading::unavailable(SizeUnavailable::NotMeasured);
    }
    let Some(time) = budget.remaining() else {
        return SizeReading::unavailable(SizeUnavailable::NotMeasured);
    };
    let (Ok(root), Some(scan_id)) = (LosslessPath::from_path(path), scan_id()) else {
        return SizeReading::unavailable(SizeUnavailable::NotReadable);
    };
    let request: ScanRequest = ScanRequest {
        scan_id,
        root,
        limits: ScanLimits {
            max_depth: budget.limits.max_depth,
            max_entries: budget.limits.max_entries,
            max_largest_files: 0,
            max_largest_directories: 0,
            max_recognized_locations: 0,
            max_duration: Nanoseconds::try_from(time).ok(),
            workers: 1,
            ..ScanLimits::default()
        },
        volume: None,
        categories: None,
        consent: gate.cloned(),
        deferred: Vec::new(),
    };
    match run_scan(&request, cancel, clock, &mut NoObserver) {
        Ok(result) => SizeReading::Measured {
            logical_bytes: result.totals.logical_bytes,
            allocated_bytes: result.totals.allocated_bytes,
            entries: result.totals.entries,
            coverage: result.coverage,
        },
        Err(ScanError::RootConsentRequired { .. }) => {
            SizeReading::unavailable(SizeUnavailable::ConsentRequired)
        }
        Err(ScanError::Unsupported) => SizeReading::unavailable(SizeUnavailable::Unsupported),
        Err(ScanError::RootUnavailable(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            SizeReading::unavailable(SizeUnavailable::Absent)
        }
        Err(ScanError::RootUnavailable(error))
            if error.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            SizeReading::unavailable(SizeUnavailable::PermissionDenied)
        }
        Err(_) => SizeReading::unavailable(SizeUnavailable::NotReadable),
    }
}
