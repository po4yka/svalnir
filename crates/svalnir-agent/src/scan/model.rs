//! The request, the limits, and the serializable result of a scan.
//!
//! `docs/RESOURCE_MODEL.md` section 8 owns the size definitions and the
//! aggregation convention. Each size in this file is a logical size, an
//! allocated size, or the private allocated size of the APFS backend. No
//! value in this file is a reclaimable size.

use std::path::Path;

use serde::{Deserialize, Serialize};
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath, PathError};
use svalnir_core::id::ScanId;
use svalnir_core::observation::{
    Coverage, MetricId, MetricIdError, MetricKind, Observation, Reading, Sample, Scope, Source,
    UnavailableReason, Unit,
};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::storage::{
    ClassifierContext, Confidence, FileKind, ItemLabel, PersonalKind, StorageCategory,
};
use svalnir_core::time::{MonotonicNanos, WallTime};
use svalnir_core::volume::VolumeIdentity;
use thiserror::Error;

use super::consent::{ConsentGate, GuardedArea};

/// The version of the serialized [`ScanResult`].
pub const SCAN_RESULT_SCHEMA_VERSION: u32 = 12;

/// The metric name of the logical-size total of a scan.
pub const METRIC_SCAN_LOGICAL_BYTES: &str = "scan.logical_bytes";
/// The metric name of the allocated-size total of a scan.
pub const METRIC_SCAN_ALLOCATED_BYTES: &str = "scan.allocated_bytes";
/// The metric name of the exclusive-size total of a scan: the private
/// allocated bytes of [`PrivateAllocation`], or unavailable.
pub const METRIC_SCAN_EXCLUSIVE_BYTES: &str = "scan.exclusive_bytes";
/// The metric name of the entry total of a scan.
pub const METRIC_SCAN_ENTRIES: &str = "scan.entries";

/// The largest permitted [`ScanLimits::max_depth`]. The scan holds one open
/// directory for each level. When the process has no free file descriptor,
/// a deeper directory is a [`RegionCause::ResourceLimit`] region.
pub const MAX_DEPTH_LIMIT: u32 = 1_024;
/// The largest permitted length of a list of largest items.
pub const MAX_LARGEST_ITEMS_LIMIT: usize = 10_000;
/// The largest permitted number of recorded regions or boundaries.
pub const MAX_RECORDED_REGIONS_LIMIT: usize = 100_000;
/// The largest permitted number of hard-linked objects that a scan tracks.
pub const MAX_HARD_LINK_OBJECTS_LIMIT: usize = 16_000_000;
/// The largest permitted [`ScanLimits::workers`].
pub const MAX_SCAN_WORKERS: u32 = 8;
/// The largest value of [`ScanLimits::max_indexed_directories`]: the bound
/// of the directory index of one scan (owner decision of 2026-11-30).
pub const MAX_INDEXED_DIRECTORIES: usize = 200_000;
pub const DEFAULT_KIND_FILES: usize = 50;
/// The most workers of a scan that the user starts
/// ([`user_scan_workers`]).
const USER_SCAN_WORKERS: u32 = 4;

/// The worker count of a scan that the user starts: the smaller of 4 and
/// the number of processors that the system reports, and 1 when the system
/// reports none.
#[must_use]
pub fn user_scan_workers() -> u32 {
    std::thread::available_parallelism().map_or(1, |count| {
        u32::try_from(count.get()).map_or(USER_SCAN_WORKERS, |count| count.min(USER_SCAN_WORKERS))
    })
}

/// The bounds of one scan.
///
/// A scan keeps aggregates and bounded lists. It does not keep each entry.
/// Each limit bounds memory or time, and a limit that stops a part of the
/// scan makes the coverage partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanLimits {
    /// The deepest directory level that the scan opens. The root is level 0.
    /// A directory below this level is recorded as an incomplete region.
    pub max_depth: u32,
    /// The largest number of names that the scan examines. The scan stops
    /// when the next name is above this number.
    pub max_entries: EntryCount,
    /// The largest length of [`ScanResult::largest_files`].
    pub max_largest_files: usize,
    /// The largest length of [`ScanResult::largest_directories`].
    pub max_largest_directories: usize,
    /// The largest length of [`ScanResult::regions`]. The scan counts each
    /// region above this number in [`ScanResult::regions_omitted`].
    pub max_recorded_regions: usize,
    /// The largest length of [`ScanResult::boundaries`]. The scan counts
    /// each boundary above this number in [`ScanResult::boundaries_omitted`].
    pub max_recorded_boundaries: usize,
    /// The largest number of hard-linked objects that the scan tracks for
    /// deduplication. A hard-linked name above this number is not counted
    /// and is recorded as an incomplete region.
    pub max_hard_link_objects: usize,
    /// The largest length of the list of recognized locations of the
    /// category breakdown. The scan counts each location above this number
    /// in `locations_omitted`.
    pub max_recognized_locations: usize,
    /// The longest duration of the scan, measured on the
    /// [`ScanClock`](super::ScanClock) of the caller from the start of the
    /// scan. The scan reads the clock before each name and stops when the
    /// duration is at or above this value, as it stops at
    /// [`ScanLimits::max_entries`], with the completion
    /// [`ScanCompletion::DeadlineReached`]. `None` sets no limit, and the
    /// scan then reads the clock only at its start and its end.
    pub max_duration: Option<Nanoseconds>,
    /// The number of threads that measure the entries of the scan
    /// (`docs/RESOURCE_MODEL.md` section 8, "Parallel measurement"). With
    /// more than one, a pool of this many threads measures each listing
    /// batch, and the scan thread keeps the traversal and the aggregation,
    /// so the result is the result of one worker. 0 is read as 1. The
    /// agent uses 1.
    pub workers: u32,
    /// The largest number of directories in the directory index of the
    /// scan (`docs/RESOURCE_MODEL.md` section 8, "Directory index"). 0
    /// keeps no index. The index keeps the largest directories first.
    pub max_indexed_directories: usize,
    pub kind_files: Option<usize>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_depth: 128,
            max_entries: EntryCount::new(20_000_000),
            max_largest_files: 100,
            max_largest_directories: 100,
            max_recorded_regions: 1_000,
            max_recorded_boundaries: 256,
            max_hard_link_objects: 1_000_000,
            max_recognized_locations: 100,
            max_duration: None,
            workers: 1,
            max_indexed_directories: 0,
            kind_files: None,
        }
    }
}

impl ScanLimits {
    /// Checks each limit against its permitted maximum.
    ///
    /// # Errors
    ///
    /// Returns [`ScanError::LimitTooLarge`] with the name of the first field
    /// that is above its maximum.
    pub fn validate(&self) -> Result<(), ScanError> {
        let too_large = |field: &'static str| Err(ScanError::LimitTooLarge { field });
        if self.max_depth > MAX_DEPTH_LIMIT {
            return too_large("max_depth");
        }
        if self.max_largest_files > MAX_LARGEST_ITEMS_LIMIT {
            return too_large("max_largest_files");
        }
        if self.max_largest_directories > MAX_LARGEST_ITEMS_LIMIT {
            return too_large("max_largest_directories");
        }
        if self.max_recorded_regions > MAX_RECORDED_REGIONS_LIMIT {
            return too_large("max_recorded_regions");
        }
        if self.max_recorded_boundaries > MAX_RECORDED_REGIONS_LIMIT {
            return too_large("max_recorded_boundaries");
        }
        if self.max_hard_link_objects > MAX_HARD_LINK_OBJECTS_LIMIT {
            return too_large("max_hard_link_objects");
        }
        if self.max_recognized_locations > MAX_LARGEST_ITEMS_LIMIT {
            return too_large("max_recognized_locations");
        }
        if self.workers > MAX_SCAN_WORKERS {
            return too_large("workers");
        }
        if self.max_indexed_directories > MAX_INDEXED_DIRECTORIES {
            return too_large("max_indexed_directories");
        }
        if self
            .kind_files
            .is_some_and(|bound| bound > MAX_LARGEST_ITEMS_LIMIT)
        {
            return too_large("kind_files");
        }
        Ok(())
    }
}

/// The input of one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// The identity of the scan.
    pub scan_id: ScanId,
    /// The root directory. The operating system resolves this path, which
    /// includes a symbolic link in it. The scan follows no symbolic link
    /// below the root.
    pub root: LosslessPath,
    /// The bounds of the scan.
    pub limits: ScanLimits,
    /// The identity of the volume that holds the root, when the caller has
    /// it. The scan fails when its device number is not that of the root.
    pub volume: Option<VolumeIdentity>,
    /// The context of the storage classifier (`docs/RESOURCE_MODEL.md`
    /// section 8, "Storage categories"). With `None`, the result has no
    /// category totals.
    pub categories: Option<ClassifierContext>,
    /// The consent gate of the home directory (`docs/RESOURCE_MODEL.md`
    /// section 8, "Consent-gated areas"). With a closed gate, the scan
    /// opens no gated area. `None`: no gate, for a root that the caller
    /// knows to be outside the gated areas, such as a rule unit.
    pub consent: Option<ConsentGate>,
    /// The deferred folders (`docs/RESOURCE_MODEL.md` section 8, "Two-phase
    /// scan"): the scan opens a child directory of one of these folders only
    /// in its second phase, after it gives the observer a provisional
    /// result. Empty: one phase.
    pub deferred: Vec<LosslessPath>,
}

/// The reason a scan did not start.
///
/// A failure after the root is open is not an error: it is a region of a
/// partial [`ScanResult`].
#[derive(Debug, Error)]
pub enum ScanError {
    /// A limit is above its permitted maximum.
    #[error("the scan limit `{field}` is above its permitted maximum")]
    LimitTooLarge {
        /// The name of the field of [`ScanLimits`].
        field: &'static str,
    },
    /// The root path cannot be given to the operating system.
    #[error("the root path is not a valid path")]
    RootPath(#[source] PathError),
    /// The root is not a directory.
    #[error("the root is not a directory")]
    RootNotDirectory,
    /// The root cannot be opened or measured.
    #[error("the root directory cannot be opened")]
    RootUnavailable(#[source] std::io::Error),
    /// The root is a dataless placeholder. The scan does not read it,
    /// because that downloads its content.
    #[error("the root is a dataless placeholder")]
    RootNotHydrated,
    /// The root is in a consent-gated area and the process does not have
    /// Full Disk Access. The scan opens nothing.
    #[error("the root is in the consent-gated area {}", .area.display_name())]
    RootConsentRequired {
        /// The area.
        area: GuardedArea,
    },
    /// The device number of the root does not fit the device-number type.
    #[error("the device number of the root is not supported")]
    RootDeviceUnsupported,
    /// The volume identity in the request is for another device.
    #[error("the volume identity is not for the device of the root")]
    VolumeMismatch,
    /// This build has no scanner for the host operating system.
    #[error("the scanner does not support this operating system")]
    Unsupported,
}

/// The kind of a filesystem entry, from `st_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link. The scan records the link and does not follow it.
    Symlink,
    /// A FIFO, a socket, or a device node. The scan gives it no size.
    Other,
}

/// One measured entry, given to a [`ScanObserver`](super::ScanObserver).
///
/// The scan does not keep this record. The path is valid only during the
/// call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryRecord<'a> {
    /// The path of the entry: the root as requested, then the names below
    /// it.
    pub path: &'a Path,
    /// The kind of the entry.
    pub kind: EntryKind,
    /// The directory level of the entry. An entry of the root is level 1.
    pub depth: u32,
    /// `st_size` of a regular file or a symbolic link. `None` for a
    /// directory, whose `st_size` is not a content length, and for another
    /// kind.
    pub logical_bytes: Option<Bytes>,
    /// `st_blocks * 512`. For a directory this is the allocation of the
    /// directory object, not of its subtree. `None` for a kind that is not
    /// a file, a directory, or a symbolic link.
    pub allocated_bytes: Option<Bytes>,
    /// `st_nlink`: the number of names of the object.
    pub link_count: u64,
    /// `st_dev` and `st_ino`.
    pub object: FileObjectEvidence,
    /// Whether the sizes of this entry are in the totals. This is `false`
    /// for a second or later name of a hard-linked object.
    pub counted_in_totals: bool,
    /// `st_uid`: the owner of the object.
    pub owner: Uid,
    /// `st_mtime`: the time of the last modification. `None` when the
    /// time is outside the range of [`WallTime`].
    pub modified: Option<WallTime>,
    /// `st_ctime`: the time of the last status change. `None` when the
    /// time is outside the range of [`WallTime`].
    pub changed: Option<WallTime>,
}

#[cfg(unix)]
impl EntryRecord<'_> {
    /// The path with its exact bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`PathError`] when the path is empty or has a NUL byte. The
    /// scanner makes no such path.
    pub fn lossless_path(&self) -> Result<LosslessPath, PathError> {
        LosslessPath::from_path(self.path)
    }
}

/// The totals of one directory, given to a
/// [`ScanObserver`](super::ScanObserver) when the scan leaves the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryRecord<'a> {
    /// The path of the directory.
    pub path: &'a Path,
    /// The directory level. The root is level 0.
    pub depth: u32,
    /// The logical size of the counted files and symbolic links below the
    /// directory.
    pub logical_bytes: Bytes,
    /// The allocated size of the directory object and of each counted
    /// object below it.
    pub allocated_bytes: Bytes,
    /// The number of counted names below the directory.
    pub entries: EntryCount,
    /// `partial` when a region below the directory is missing.
    pub coverage: Coverage,
    /// `st_dev` and `st_ino` of the directory.
    pub object: FileObjectEvidence,
}

/// The class of a region that the totals do not fully cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    /// The scan could not read the region.
    Inaccessible,
    /// The region changed between two steps of the scan.
    Changed,
    /// The scan did not examine the region, or could not count it.
    Incomplete,
}

/// The cause of a region that the totals do not fully cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionCause {
    /// The operating system denied access (`EACCES` or `EPERM`).
    PermissionDenied,
    /// The directory is a consent-gated area and the process does not have
    /// Full Disk Access. The scan did not open it, so macOS showed no
    /// prompt.
    ConsentRequired,
    /// A native call failed for a reason that is not in this list.
    ReadFailed,
    /// The process has no free file descriptor or no memory for the
    /// directory (`EMFILE`, `ENFILE`, or `ENOMEM`).
    ResourceLimit,
    /// The directory is a dataless placeholder (`SF_DATALESS`, or `EDEADLK`
    /// with materialization off). The scan does not read it, because that
    /// downloads its content.
    NotHydrated,
    /// The entry was in the directory listing and was gone at the
    /// measurement (`ENOENT`).
    Disappeared,
    /// The object at the name was replaced between the measurement and the
    /// open.
    IdentityChanged,
    /// The metadata has a negative size, a negative block count, or a value
    /// that no type of the model can hold.
    InconsistentMetadata,
    /// The directory is a guarded folder that the choice of
    /// `[scan].guarded_folders` leaves out. The scan did not open it, so
    /// macOS showed no prompt for it.
    LeftOut,
    /// The directory is below [`ScanLimits::max_depth`].
    DepthLimit,
    /// The scan stopped in this directory at [`ScanLimits::max_entries`].
    EntryLimit,
    /// The scan was cancelled in this directory.
    Cancelled,
    /// The scan stopped in this directory at [`ScanLimits::max_duration`].
    Deadline,
    /// The name has several hard links and the scan tracks no more
    /// hard-linked objects ([`ScanLimits::max_hard_link_objects`]).
    HardLinkLimit,
    /// A total of this directory is larger than the largest byte or entry
    /// count.
    Overflow,
    /// The directory is a child of a deferred folder, and the provisional
    /// result of the first phase does not include it. A final result has
    /// no region of this cause.
    Deferred,
}

impl RegionCause {
    /// The class of the region.
    pub const fn kind(self) -> RegionKind {
        match self {
            Self::PermissionDenied
            | Self::ConsentRequired
            | Self::ReadFailed
            | Self::ResourceLimit
            | Self::NotHydrated => RegionKind::Inaccessible,
            Self::Disappeared | Self::IdentityChanged | Self::InconsistentMetadata => {
                RegionKind::Changed
            }
            Self::LeftOut
            | Self::DepthLimit
            | Self::EntryLimit
            | Self::Cancelled
            | Self::Deadline
            | Self::HardLinkLimit
            | Self::Overflow
            | Self::Deferred => RegionKind::Incomplete,
        }
    }

    /// The stable reason of `docs/RESOURCE_MODEL.md` section 4 for the
    /// missing measurement.
    pub const fn unavailable_reason(self) -> UnavailableReason {
        match self {
            Self::PermissionDenied | Self::ConsentRequired => UnavailableReason::PermissionDenied,
            Self::ReadFailed | Self::ResourceLimit => UnavailableReason::TransientFailure,
            Self::Disappeared => UnavailableReason::ResourceGone,
            Self::IdentityChanged => UnavailableReason::IdentityChanged,
            Self::InconsistentMetadata => UnavailableReason::InconsistentData,
            Self::Overflow => UnavailableReason::Overflow,
            Self::NotHydrated
            | Self::LeftOut
            | Self::DepthLimit
            | Self::EntryLimit
            | Self::Cancelled
            | Self::Deadline
            | Self::HardLinkLimit
            | Self::Deferred => UnavailableReason::NotCollected,
        }
    }
}

/// One region that the totals do not fully cover.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScanRegion {
    /// The entry or the directory. For a cancelled or stopped scan this is
    /// the directory in which the scan stopped; each directory above it is
    /// also incomplete.
    pub path: LosslessPath,
    /// The cause.
    pub cause: RegionCause,
    /// The `errno` value of the failed native call, when there is one.
    pub native_errno: Option<i32>,
    /// The consent-gated area, for the cause `consent_required`, and the
    /// guarded folder, for the cause `left_out`.
    pub area: Option<GuardedArea>,
}

impl ScanRegion {
    /// The class of the region.
    pub const fn kind(&self) -> RegionKind {
        self.cause.kind()
    }
}

/// One mount boundary that the scan did not cross.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MountBoundary {
    /// The entry whose device number is not that of the root.
    pub path: LosslessPath,
    /// The device number of the other filesystem. `None` when the number
    /// does not fit the device-number type.
    pub device: Option<DeviceNumber>,
}

/// One of the largest files of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LargeFile {
    /// The path of the file. For a hard-linked object this is the first
    /// name that the scan found.
    pub path: LosslessPath,
    /// `st_size`.
    pub logical_bytes: Bytes,
    /// `st_blocks * 512`. Other files can share this storage.
    pub allocated_bytes: Bytes,
    /// `st_nlink`: the number of names of the object.
    pub link_count: EntryCount,
    /// `st_dev` and `st_ino`.
    pub object: FileObjectEvidence,
    /// The kind of the file, from its name extension, for a review by a
    /// person (`docs/RESOURCE_MODEL.md` section 8, "Large-file review").
    pub kind: FileKind,
    /// `st_mtime`: the last modification. `None` when the time is outside
    /// the range of [`WallTime`].
    pub modified: Option<WallTime>,
    /// `st_atime`: the last access, as the volume records it. A separate
    /// reading for a review only: it is not a policy input and permits
    /// nothing. `None` when the time is outside the range of [`WallTime`].
    pub accessed: Option<WallTime>,
    pub label: Option<ItemLabel>,
    pub entries: Option<EntryCount>,
}

/// One of the largest directories of a scan. The list does not have the
/// root, whose totals are [`ScanResult::totals`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LargeDirectory {
    /// The path of the directory.
    pub path: LosslessPath,
    /// The logical size of the counted files and symbolic links below the
    /// directory.
    pub logical_bytes: Bytes,
    /// The allocated size of the directory object and of each counted
    /// object below it.
    pub allocated_bytes: Bytes,
    /// The number of counted names below the directory.
    pub entries: EntryCount,
    /// `partial` when a region below the directory is missing.
    pub coverage: Coverage,
    /// `st_dev` and `st_ino` of the directory.
    pub object: FileObjectEvidence,
    /// `st_mtime` of the directory object: the last change of its list of
    /// names, not of the content below it. `None` when the time is outside
    /// the range of [`WallTime`].
    pub modified: Option<WallTime>,
}

/// The totals of a scan.
///
/// The sizes are object totals: an object with several hard links is in the
/// sizes one time. The entry counts are name totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ScanTotals {
    /// The sum of `st_size` of the counted regular files and symbolic
    /// links.
    pub logical_bytes: Bytes,
    /// The sum of `st_blocks * 512` of the root directory and of each
    /// counted file, directory, and symbolic link. This is allocated
    /// storage. It is not exclusive storage and it is not reclaimable
    /// storage.
    pub allocated_bytes: Bytes,
    /// The number of counted names below the root. The root is not a name
    /// of this count.
    pub entries: EntryCount,
    /// The number of names that are regular files.
    pub files: EntryCount,
    /// The number of names that are directories.
    pub directories: EntryCount,
    /// The number of names that are symbolic links.
    pub symlinks: EntryCount,
    /// The number of names of another kind.
    pub other_entries: EntryCount,
}

/// Evidence that the allocated total is not exclusive storage.
///
/// A metadata scan cannot find APFS clones or snapshots, so a zero in each
/// field does not show that the allocated total is exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct SharedStorageEvidence {
    /// The number of objects that have several hard links and that the scan
    /// counted one time. A value above zero states that hard-linked data
    /// was found. An object can have more names outside the root.
    pub hard_linked_objects: EntryCount,
    /// The number of later names of those objects. Each is in the entry
    /// counts and is not in the sizes.
    pub hard_link_names_not_counted_again: EntryCount,
    /// The number of hard-linked names that the scan did not count because
    /// of [`ScanLimits::max_hard_link_objects`].
    pub hard_link_names_not_tracked: EntryCount,
    /// The number of counted regular files with the `UF_COMPRESSED` flag.
    /// Always zero on a system that has no such flag.
    pub compressed_files: EntryCount,
    /// The number of counted regular files whose allocated size is less
    /// than their logical size: sparse files, compressed files, and
    /// dataless files.
    pub files_allocated_below_logical: EntryCount,
}

impl SharedStorageEvidence {
    /// Whether the scan found an object with several hard links.
    pub fn hard_linked_data_found(&self) -> bool {
        self.hard_linked_objects != EntryCount::ZERO
            || self.hard_link_names_not_tracked != EntryCount::ZERO
    }
}

/// Why the private allocated bytes of a scan are unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateSizeUnavailable {
    /// The volume did not return `ATTR_CMNEXT_PRIVATESIZE` for a file, for
    /// example because it is not an APFS volume.
    NotReported,
    /// The attribute call failed for a file.
    QueryFailed,
    /// The attribute call failed with a permission error for a file.
    PermissionDenied,
    /// The file identity of the attribute call is not the identity of the
    /// `fstatat` measurement.
    IdentityChanged,
    /// The volume returned a negative private size.
    InconsistentValue,
    /// A sum overflowed.
    Overflow,
    FromIndex,
}

impl PrivateSizeUnavailable {
    /// The stable name of the cause.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotReported => "not_reported",
            Self::QueryFailed => "query_failed",
            Self::PermissionDenied => "permission_denied",
            Self::IdentityChanged => "identity_changed",
            Self::InconsistentValue => "inconsistent_value",
            Self::Overflow => "overflow",
            Self::FromIndex => "from_index",
        }
    }

    /// The reason of the observation.
    pub fn reason(self) -> UnavailableReason {
        match self {
            Self::NotReported => UnavailableReason::Unsupported,
            Self::QueryFailed => UnavailableReason::TransientFailure,
            Self::PermissionDenied => UnavailableReason::PermissionDenied,
            Self::IdentityChanged => UnavailableReason::IdentityChanged,
            Self::InconsistentValue => UnavailableReason::InconsistentData,
            Self::Overflow => UnavailableReason::Overflow,
            Self::FromIndex => UnavailableReason::NotCollected,
        }
    }
}

/// The private allocated bytes of the scan root, or why they are not
/// known. An unavailable value is not zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum PrivateBytes {
    /// The volume reported the private size of each counted file.
    Available {
        /// The private allocated bytes.
        bytes: Bytes,
    },
    /// The quantity is not known.
    Unavailable {
        /// The first cause that the scan found.
        cause: PrivateSizeUnavailable,
    },
}

impl PrivateBytes {
    /// The bytes of an available value.
    pub fn value(&self) -> Option<Bytes> {
        match self {
            Self::Available { bytes } => Some(*bytes),
            Self::Unavailable { .. } => None,
        }
    }
}

/// The private allocated bytes of the scan root, the complete-family shared
/// bytes, and the evidence of their calculation.
///
/// `docs/RESOURCE_MODEL.md` section 8 defines the two quantities. The
/// private allocated bytes are the sum of the private parts of the counted
/// objects; they count no block that a clone shares, and the reclaim
/// estimate uses only them. The complete-family shared bytes are the shared
/// parts of the clone families whose members the scan found. They are not a
/// reclaim figure: a modified clone outside the root, or a snapshot, can
/// hold each of those blocks. Neither quantity is the logical size or the
/// allocated size, and neither proves reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PrivateAllocation {
    /// The private allocated bytes, or the cause that they are unavailable.
    pub bytes: PrivateBytes,
    /// The shared parts of the complete clone families, or the cause that
    /// they are unavailable. Not a reclaim figure.
    pub complete_family_shared_bytes: PrivateBytes,
    /// The number of counted files with a private part from the reported
    /// private size, and the compressed members of a clone family.
    pub files_by_private_size: EntryCount,
    /// The number of counted files that add their allocated size: a
    /// dataless file, a file whose private size is above its allocated
    /// size, or a compressed file with a clone count of 1.
    pub files_by_allocated_size: EntryCount,
    /// The number of compressed files whose clone count the volume did not
    /// report. Each adds zero.
    pub compressed_files_with_unknown_sharing: EntryCount,
    /// The number of clone families that the scan found a member of.
    pub clone_families: EntryCount,
    /// The number of those families whose members the scan found. Each adds
    /// its shared part one time to the complete-family shared bytes.
    pub clone_families_complete: EntryCount,
    /// The number of family members with a shared part of zero.
    pub clone_members_without_shared_part: EntryCount,
    /// The number of family members that add nothing to the
    /// complete-family shared bytes because the scan tracked its largest
    /// number of families.
    pub clone_families_not_tracked: EntryCount,
    /// The number of hard-linked objects with a name that the scan did not
    /// find. Each adds zero bytes.
    pub hard_linked_objects_with_names_outside: EntryCount,
    /// The number of counted entries with no allocated size: a device, a
    /// socket, or a FIFO. Each adds zero bytes.
    pub entries_without_allocated_size: EntryCount,
}

impl PrivateAllocation {
    /// A value with no measurement, for a test or a fixture.
    pub fn unavailable(cause: PrivateSizeUnavailable) -> Self {
        Self {
            bytes: PrivateBytes::Unavailable { cause },
            complete_family_shared_bytes: PrivateBytes::Unavailable { cause },
            files_by_private_size: EntryCount::ZERO,
            files_by_allocated_size: EntryCount::ZERO,
            compressed_files_with_unknown_sharing: EntryCount::ZERO,
            clone_families: EntryCount::ZERO,
            clone_families_complete: EntryCount::ZERO,
            clone_members_without_shared_part: EntryCount::ZERO,
            clone_families_not_tracked: EntryCount::ZERO,
            hard_linked_objects_with_names_outside: EntryCount::ZERO,
            entries_without_allocated_size: EntryCount::ZERO,
        }
    }
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanCompletion {
    /// The scan examined each directory that it could open.
    Finished,
    /// The caller cancelled the scan.
    Cancelled,
    /// The scan stopped at [`ScanLimits::max_entries`].
    EntryLimitReached,
    /// The scan stopped at [`ScanLimits::max_duration`].
    DeadlineReached,
}

/// A time of a scan, from the [`ScanClock`](super::ScanClock) of the caller.
/// A clock that cannot give a value gives `None`, not a substitute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ScanTimestamp {
    /// The wall-clock time, for display and history.
    pub wall: Option<WallTime>,
    /// The time on the host monotonic timeline of the clock adapter.
    pub monotonic_ns: Option<MonotonicNanos>,
}

/// The filesystem evidence of the root of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScanVolumeEvidence {
    /// `st_dev` of the root. The scan examined only entries of this device.
    pub device: DeviceNumber,
    /// `st_dev` and `st_ino` of the root directory that the scan opened.
    pub root_object: FileObjectEvidence,
    /// `f_fstypename` of `fstatfs` on the root, for example `apfs`. `None`
    /// when the query failed or the system has no such field.
    pub filesystem_type: Option<String>,
    /// `f_mntonname` of `fstatfs` on the root. `None` when the query failed
    /// or the system has no such field.
    pub mount_point: Option<LosslessPath>,
    /// The volume identity from the request.
    pub identity: Option<VolumeIdentity>,
}

/// The result of one scan.
///
/// The result has aggregates and bounded lists. `coverage` is `partial`
/// when a region is missing; the totals are then a sum of the measured part
/// only. `complete` means complete for the root, the filesystem of the
/// root, and the collection method. It is not an atomic view of a
/// filesystem that changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    /// [`SCAN_RESULT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The identity of the scan.
    pub scan_id: ScanId,
    /// The root as requested.
    pub root: LosslessPath,
    /// The filesystem evidence of the root.
    pub volume: ScanVolumeEvidence,
    /// When the scan started.
    pub started: ScanTimestamp,
    /// When the scan finished.
    pub finished: ScanTimestamp,
    /// The duration of the scan on a process-local clock. `None` when the
    /// duration does not fit the type.
    pub elapsed: Option<Nanoseconds>,
    /// How the scan ended.
    pub completion: ScanCompletion,
    /// `complete` or `partial`, for the totals and the lists.
    pub coverage: Coverage,
    /// The limits of the scan.
    pub limits: ScanLimits,
    /// The number of names that the scan examined. This number includes
    /// names that the scan could not measure, and boundaries.
    pub entries_examined: EntryCount,
    /// The totals of the measured part.
    pub totals: ScanTotals,
    /// Evidence that the allocated total is not exclusive storage.
    pub shared_storage: SharedStorageEvidence,
    /// The private allocated bytes of the root.
    pub private_allocation: PrivateAllocation,
    /// The largest files by allocated size, largest first.
    pub largest_files: Vec<LargeFile>,
    /// The largest directories by allocated size, largest first. A
    /// directory and a directory above it can both be in the list.
    pub largest_directories: Vec<LargeDirectory>,
    /// The mount boundaries that the scan did not cross. A boundary does
    /// not make the coverage partial: it is outside the scope of the scan.
    pub boundaries: Vec<MountBoundary>,
    /// The number of boundaries that are not in `boundaries`.
    pub boundaries_omitted: EntryCount,
    /// The inaccessible, changed, and incomplete regions.
    pub regions: Vec<ScanRegion>,
    /// The number of regions that are not in `regions`.
    pub regions_omitted: EntryCount,
    /// The totals of each storage category and the recognized locations,
    /// or why the scan has none. A category is an attribution for a person:
    /// it is not a policy input and never permits a removal.
    pub categories: CategoryBreakdown,
    pub kinds: KindBreakdown,
    /// Whether the result is the provisional result of the first phase of
    /// a two-phase scan or the final result.
    pub phase: ScanPhase,
    /// The summary of the directory index, or `None` when the request asked
    /// for no index ([`ScanLimits::max_indexed_directories`] of 0).
    pub directory_index: Option<DirectoryIndexSummary>,
    pub change_basis: Option<ChangeBasis>,
    pub index_reuse: IndexReuse,
    /// The rows of the directory index, the root first, each after its
    /// parent. They are not in the JSON text of the result: the catalog
    /// store keeps them in a table of their own.
    #[serde(skip)]
    pub index: Vec<IndexedDirectory>,
}

/// The phase of a scan result (`docs/RESOURCE_MODEL.md` section 8,
/// "Two-phase scan").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    /// The result of the scan. The scan measured each folder that it could.
    Final,
    /// The result of the first phase of a two-phase scan. The regions with
    /// the cause [`RegionCause::Deferred`] are the open regions, which the
    /// second phase measures.
    Provisional,
}

/// The summary of the directory index of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryIndexSummary {
    /// The bound of the request.
    pub limit: usize,
    /// The number of directories in the index.
    pub indexed: EntryCount,
    /// The number of measured directories that are not in the index.
    pub omitted: EntryCount,
}

/// One directory of the directory index of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedDirectory {
    /// The position of the parent in the index; `None` for the root.
    pub parent: Option<u32>,
    /// The name in the parent, with each byte; empty for the root.
    pub name: Vec<u8>,
    /// The logical total of the subtree.
    pub logical_bytes: Bytes,
    /// The allocated total of the subtree, with the directory object.
    pub allocated_bytes: Bytes,
    /// The names below the directory.
    pub entries: EntryCount,
    /// The logical bytes of the direct names that are not directories.
    pub file_logical_bytes: Bytes,
    /// The allocated bytes of the direct names that are not directories.
    pub file_allocated_bytes: Bytes,
    /// The number of direct names that are not directories.
    pub files: EntryCount,
    /// The number of direct names that are directories.
    pub subdirectories: EntryCount,
    /// `st_mtime` of the directory object.
    pub modified: Option<WallTime>,
    /// The storage category of the directory object, when the scan has a
    /// classifier.
    pub category: Option<StorageCategory>,
    /// Whether a region below the directory is missing.
    pub partial: bool,
    pub inode: Option<InodeNumber>,
    pub sums: Option<SubtreeSums>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtreeSums {
    pub totals: ScanTotals,
    pub shared: SharedStorageEvidence,
    pub recognized: EntryCount,
    pub boundaries: EntryCount,
    pub categories: Vec<CategoryTotal>,
    pub kinds: Vec<KindSum>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindSum {
    pub kind: PersonalKind,
    pub logical_bytes: Bytes,
    pub allocated_bytes: Bytes,
    pub files: EntryCount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeBasis {
    pub event_id: u64,
    pub classifier: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullScanReason {
    NoBase,
    BaseNotComplete,
    NoEventStart,
    NoIndex,
    OtherLimits,
    OtherVolume,
    OtherClassifier,
    MustScanSubdirectories,
    EventsDropped,
    EventIdsWrapped,
    RootChanged,
    Mount,
    Unmount,
    EventsLost,
    TooManyChanges,
    HistoryUnavailable,
    HistoryTimeout,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IndexReuse {
    NotRequested,
    Full {
        reason: FullScanReason,
    },
    Reused {
        base: ScanId,
        base_finished: ScanTimestamp,
        directories: EntryCount,
        entries: EntryCount,
        logical_bytes: Bytes,
        allocated_bytes: Bytes,
        largest: Vec<LargeDirectory>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ScanBasis {
    pub event_id: Option<u64>,
    pub base: BaseChoice,
}

#[derive(Debug, Clone, Default)]
pub enum BaseChoice {
    #[default]
    NotRequested,
    Full(FullScanReason),
    Index(Box<IndexBase>),
}

#[derive(Debug, Clone)]
pub struct IndexBase {
    pub result: ScanResult,
    pub changed: std::collections::BTreeSet<Vec<u8>>,
}

/// The totals of one storage category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CategoryTotal {
    /// The category.
    pub category: StorageCategory,
    /// The logical size of the counted objects of the category.
    pub logical_bytes: Bytes,
    /// The allocated size of the counted objects of the category.
    pub allocated_bytes: Bytes,
    /// The counted names of the category.
    pub entries: EntryCount,
}

/// One location that a rule of the classifier recognized: the object at a
/// path that a rule names, when the location that contains it has another
/// rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecognizedLocation {
    /// The path of the object.
    pub path: LosslessPath,
    /// The identifier of the rule, for example `caches.user_library`.
    pub rule: String,
    /// The label of the rule.
    pub label: String,
    /// The category of the rule.
    pub category: StorageCategory,
    /// The confidence of the rule.
    pub confidence: Confidence,
    /// The logical size of the counted objects at and below the path.
    pub logical_bytes: Bytes,
    /// The allocated size of the counted objects at and below the path.
    pub allocated_bytes: Bytes,
    /// The counted names below the path. Zero for an object that is not a
    /// directory.
    pub entries: EntryCount,
    /// `partial` when a region at or below the path is missing.
    pub coverage: Coverage,
}

/// Why a scan has no category totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoryUnavailable {
    /// The request of the scan had no classifier context.
    NotRequested,
    /// A sum of the categories is not the total of the scan, for example
    /// after an overflow. The totals are not reported.
    Inconsistent,
}

/// The category totals of a scan, or why the scan has none. An unavailable
/// breakdown is not zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum CategoryBreakdown {
    /// The totals of each category, and the recognized locations.
    Available {
        /// The version of the category list.
        list_version: u32,
        /// The totals of each category of the list, in the order of the
        /// list. For each measure, their sum is the total of the scan.
        totals: Vec<CategoryTotal>,
        /// The largest recognized locations by allocated size, largest
        /// first.
        locations: Vec<RecognizedLocation>,
        /// The number of recognized locations that are not in `locations`.
        locations_omitted: EntryCount,
    },
    /// The scan has no category totals.
    Unavailable {
        /// The cause.
        cause: CategoryUnavailable,
    },
}

impl CategoryBreakdown {
    /// A breakdown of a scan whose request had no classifier context.
    pub const fn not_requested() -> Self {
        Self::Unavailable {
            cause: CategoryUnavailable::NotRequested,
        }
    }

    /// The totals of each category, when they are available.
    pub fn totals(&self) -> Option<&[CategoryTotal]> {
        match self {
            Self::Available { totals, .. } => Some(totals),
            Self::Unavailable { .. } => None,
        }
    }

    /// The recognized locations, when the totals are available.
    pub fn locations(&self) -> &[RecognizedLocation] {
        match self {
            Self::Available { locations, .. } => locations,
            Self::Unavailable { .. } => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KindTotal {
    pub kind: PersonalKind,
    pub logical_bytes: Bytes,
    pub allocated_bytes: Bytes,
    pub files: EntryCount,
    pub largest: Vec<LargeFile>,
    pub largest_omitted: EntryCount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KindUnavailable {
    NotRequested,
    Overflow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum KindBreakdown {
    Available { totals: Vec<KindTotal> },
    Unavailable { cause: KindUnavailable },
}

impl KindBreakdown {
    pub const fn not_requested() -> Self {
        Self::Unavailable {
            cause: KindUnavailable::NotRequested,
        }
    }

    pub fn totals(&self) -> Option<&[KindTotal]> {
        match self {
            Self::Available { totals } => Some(totals),
            Self::Unavailable { .. } => None,
        }
    }
}

/// The totals of a scan as observations of the `scan` scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanObservations {
    /// [`METRIC_SCAN_LOGICAL_BYTES`].
    pub logical_bytes: Observation<Bytes>,
    /// [`METRIC_SCAN_ALLOCATED_BYTES`].
    pub allocated_bytes: Observation<Bytes>,
    /// [`METRIC_SCAN_EXCLUSIVE_BYTES`], kind `estimate`: the private
    /// allocated bytes, or unavailable with the reason of their cause.
    pub exclusive_bytes: Observation<Bytes>,
    /// [`METRIC_SCAN_ENTRIES`].
    pub entries: Observation<EntryCount>,
}

impl ScanResult {
    /// The totals as observations with the scope of this scan.
    ///
    /// The caller gives the provenance and the acquisition context, because
    /// the worker identity and the host clock are not part of a scan. Each
    /// observation has the coverage of the scan.
    ///
    /// # Errors
    ///
    /// Returns a [`MetricIdError`] when a metric name of this module is not
    /// a valid metric name. A test checks each name.
    pub fn observations(
        &self,
        source: &Source,
        sample: &Sample,
    ) -> Result<ScanObservations, MetricIdError> {
        let scope: Scope = Scope::scan(self.scan_id.clone());
        let bytes = |name: &str, reading: Reading<Bytes>, kind: MetricKind| {
            Ok(Observation {
                metric_id: MetricId::new(name)?,
                scope: scope.clone(),
                reading,
                unit: Unit::Byte,
                kind,
                coverage: self.coverage.clone(),
                source: source.clone(),
                sample: sample.clone(),
            })
        };
        Ok(ScanObservations {
            logical_bytes: bytes(
                METRIC_SCAN_LOGICAL_BYTES,
                Reading::Available(self.totals.logical_bytes),
                MetricKind::Gauge,
            )?,
            allocated_bytes: bytes(
                METRIC_SCAN_ALLOCATED_BYTES,
                Reading::Available(self.totals.allocated_bytes),
                MetricKind::Gauge,
            )?,
            exclusive_bytes: bytes(
                METRIC_SCAN_EXCLUSIVE_BYTES,
                match self.private_allocation.bytes {
                    PrivateBytes::Available { bytes } => Reading::Available(bytes),
                    PrivateBytes::Unavailable { cause } => Reading::Unavailable(cause.reason()),
                },
                MetricKind::Estimate,
            )?,
            entries: Observation {
                metric_id: MetricId::new(METRIC_SCAN_ENTRIES)?,
                scope: scope.clone(),
                reading: Reading::Available(self.totals.entries),
                unit: Unit::Entry,
                kind: MetricKind::Gauge,
                coverage: self.coverage.clone(),
                source: source.clone(),
                sample: sample.clone(),
            },
        })
    }
}
