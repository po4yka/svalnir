//! Volume-aware filesystem scanner.
//!
//! A scan examines one root directory and returns a [`ScanResult`]: totals,
//! bounded lists of the largest files and directories, the mount boundaries
//! that it did not cross, and each region that it could not measure. The
//! scan is read-only. It reads metadata and no file content.
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 8.
//! `docs/CLEANUP_RULES.md` owns rule scopes. This module has no cleanup
//! candidate and no deletion. With a classifier context in the request,
//! the result has the totals of each storage category (section 8,
//! "Storage categories"); a category is an attribution for a person and
//! never permits a removal.
//!
//! # Use
//!
//! Make a [`ScanRequest`] and call [`run_scan`] on a worker thread. Keep a
//! clone of the [`CancellationToken`] to stop the scan from another thread.
//! Give a [`ScanObserver`] to receive each measured entry; the scan itself
//! keeps aggregates only. [`ScanResult`] is the record to save and to
//! report. [`ScanResult::observations`] gives the totals as observations of
//! the `scan` scope.
//!
//! # Sizes
//!
//! - Logical size is `st_size` of a regular file or a symbolic link.
//! - Allocated size is `st_blocks * 512` of a regular file, a directory
//!   object, or a symbolic link.
//! - The totals count an object with several hard links one time, on its
//!   device and inode number. The entry counts count each name.
//! - Allocated size is not exclusive size and not reclaimable size. APFS
//!   clones, snapshots, sparse files, and compressed files share or save
//!   storage, and a metadata scan cannot measure that.
//!
//! # Traversal
//!
//! - The scan stays on the device of the root. An entry with another device
//!   number is recorded as a [`MountBoundary`] and is not counted.
//! - A symbolic link is counted as an entry and is not followed.
//! - On macOS the scan reads the names and the metadata of a directory in
//!   batches with `getattrlistbulk`, and measures with `fstatat` each entry
//!   that a batch does not describe exactly ([`DirectoryListing`]).
//! - With more than one worker ([`ScanLimits::workers`]), a pool measures
//!   the entries of each listing batch, and the scan thread keeps the
//!   traversal and the aggregation, so the result does not depend on the
//!   worker count.
//! - Each directory below the root is opened relative to its open parent,
//!   with no-follow protection, and is then compared with the measured
//!   object.
//! - A directory that is a dataless cloud placeholder is not read, so the
//!   scan starts no download.
//! - With a closed [`ConsentGate`], a consent-gated area of the home
//!   directory is not opened, so macOS shows no privacy prompt; it is a
//!   region with the cause `consent_required`.
//! - A directory with several hard links (HFS+ only) is not deduplicated:
//!   the scan reads it through each name.
//! - The scan holds each open directory. A directory that another actor
//!   moves out of the root during the scan is still read to its end.
//! - A failure below the root leaves the measured part in place and is
//!   recorded as a [`ScanRegion`]. The coverage is then `partial`.
//! - On APFS, the scan also reads the private size and the clone family of
//!   each counted regular file with `getattrlistat`, and gives the private
//!   allocated bytes of the root as a [`PrivateAllocation`].

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod batch;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod categories;
mod consent;
mod control;
mod deferred;
mod digest;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod index;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod kinds;
mod model;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod native;

pub(crate) use self::native::utility_disk_io_for_this_thread;
#[cfg(feature = "test-support")]
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use self::native::{FuzzBulkEntry, fuzz_bulk_records};
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod private;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod reuse;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod top;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod walk;

#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod category_tests;
#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod consent_tests;
#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod phase_tests;
#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod reuse_tests;
#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod tests;

pub use consent::{ConsentGate, FullDiskAccess, GuardedArea};
pub use control::{CancellationToken, NoObserver, ScanClock, ScanObserver, WallScanClock};
pub use deferred::default_deferred_folders;
pub use digest::{SCAN_DIGEST_VERSION, result_digest};
pub use model::{
    BaseChoice, CategoryBreakdown, CategoryTotal, CategoryUnavailable, ChangeBasis,
    DEFAULT_KIND_FILES, DirectoryIndexSummary, DirectoryRecord, EntryKind, EntryRecord,
    FullScanReason, IndexBase, IndexReuse, IndexedDirectory, KindBreakdown, KindSum, KindTotal,
    KindUnavailable, LargeDirectory, LargeFile, MAX_DEPTH_LIMIT, MAX_HARD_LINK_OBJECTS_LIMIT,
    MAX_INDEXED_DIRECTORIES, MAX_LARGEST_ITEMS_LIMIT, MAX_RECORDED_REGIONS_LIMIT, MAX_SCAN_WORKERS,
    METRIC_SCAN_ALLOCATED_BYTES, METRIC_SCAN_ENTRIES, METRIC_SCAN_EXCLUSIVE_BYTES,
    METRIC_SCAN_LOGICAL_BYTES, MountBoundary, PrivateAllocation, PrivateBytes,
    PrivateSizeUnavailable, RecognizedLocation, RegionCause, RegionKind,
    SCAN_RESULT_SCHEMA_VERSION, ScanBasis, ScanCompletion, ScanError, ScanLimits, ScanObservations,
    ScanPhase, ScanRegion, ScanRequest, ScanResult, ScanTimestamp, ScanTotals, ScanVolumeEvidence,
    SharedStorageEvidence, SubtreeSums, user_scan_workers,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use native::DirectoryListing;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use native::MaterializationOff;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use native::materialization_policy_of_this_thread;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use reuse::check_base;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) use walk::file_sharing;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use walk::{file_private_allocation, run_scan, run_scan_with_basis, run_scan_with_listing};

/// The private allocated bytes of one regular file. This build has no
/// scanner for the host operating system, so they are unavailable.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn file_private_allocation(
    _path: &std::path::Path,
    _device: svalnir_core::file::DeviceNumber,
    _inode: u64,
) -> PrivateAllocation {
    PrivateAllocation::unavailable(PrivateSizeUnavailable::NotReported)
}

/// Scans one root directory. This build has no scanner for the host
/// operating system.
///
/// # Errors
///
/// Returns [`ScanError::Unsupported`].
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn run_scan(
    _request: &ScanRequest,
    _cancel: &CancellationToken,
    _clock: &dyn ScanClock,
    _observer: &mut dyn ScanObserver,
) -> Result<ScanResult, ScanError> {
    Err(ScanError::Unsupported)
}
