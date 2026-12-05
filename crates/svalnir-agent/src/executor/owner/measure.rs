//! The measurement of the scope of an owner operation with the read-only
//! scanner.

use std::path::Path;

use svalnir_core::action::ScopeMeasurement;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::EntryCount;

use crate::scan::{
    CancellationToken, NoObserver, PrivateBytes, ScanClock, ScanCompletion, ScanLimits,
    ScanRequest, ScanResult, run_scan,
};

/// The scan identity of a measurement of a scope.
const SCOPE_SCAN_ID: &str = "owner-operation-scope";

/// The bounds of one measurement of a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeLimits {
    /// The deepest directory level below the scope root.
    pub max_depth: u32,
    /// The largest number of entries. A scope with more entries has a
    /// measurement that is not complete.
    pub max_entries: EntryCount,
}

impl Default for ScopeLimits {
    fn default() -> Self {
        Self {
            max_depth: 256,
            max_entries: EntryCount::new(2_000_000),
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_SYSTEM_ROOT: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_system_root(root: Option<std::path::PathBuf>) {
    TEST_SYSTEM_ROOT.with(|cell| *cell.borrow_mut() = root);
}

fn system_root() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(root) = TEST_SYSTEM_ROOT.with(|cell| cell.borrow().clone()) {
        return root;
    }
    std::path::PathBuf::from(svalnir_core::action::SYSTEM_SCOPE_ROOT)
}

pub(crate) fn measured_path(root: &Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    if root != system_root() {
        return Some(root.to_path_buf());
    }
    let child: std::path::PathBuf = root.join(svalnir_core::action::SYSTEM_SCOPE_MEASURED_CHILD);
    let found = std::fs::symlink_metadata(&child).ok()?;
    let parent = std::fs::symlink_metadata(root).ok()?;
    (found.is_dir() && found.dev() == parent.dev()).then_some(child)
}

/// Measures the scope at `root` with the read-only scanner.
///
/// The scan reads metadata only and stays on the device of the root. The
/// measurement is complete only when the scan examined each directory
/// that it could open, with no region that it could not measure. `None`
/// when the scan cannot start, for example because the root is not a
/// directory.
pub fn measure_scope(
    root: &Path,
    limits: ScopeLimits,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> Option<ScopeMeasurement> {
    let measured: std::path::PathBuf = measured_path(root)?;
    let request: ScanRequest = ScanRequest {
        scan_id: ScanId::new(SCOPE_SCAN_ID).ok()?,
        root: LosslessPath::from_path(&measured).ok()?,
        limits: ScanLimits {
            max_depth: limits.max_depth,
            max_entries: limits.max_entries,
            max_largest_files: 0,
            max_largest_directories: 0,
            max_recorded_regions: 64,
            max_recorded_boundaries: 16,
            max_hard_link_objects: 100_000,
            max_recognized_locations: 0,
            max_duration: None,
            // The agent measures with one worker.
            workers: 1,
            max_indexed_directories: 0,
            kind_files: None,
        },
        volume: None,
        categories: None,
        consent: None,
        deferred: Vec::new(),
    };
    let result: ScanResult = run_scan(&request, cancel, clock, &mut NoObserver).ok()?;
    let complete: bool = matches!(result.completion, ScanCompletion::Finished)
        && result.coverage == Coverage::Complete;
    let private_allocated_bytes = match result.private_allocation.bytes {
        PrivateBytes::Available { bytes } => Some(bytes),
        PrivateBytes::Unavailable { .. } => None,
    };
    Some(ScopeMeasurement {
        allocated_bytes: result.totals.allocated_bytes,
        private_allocated_bytes,
        entries: result.totals.entries,
        complete,
        measured_at: result.finished.wall,
    })
}
