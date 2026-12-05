//! The traversal of one root directory.
//!
//! The traversal is a loop with an explicit stack of open directories. The
//! stack has one frame for each level, so its length is at most
//! `max_depth + 1`. The traversal keeps the totals of each open directory,
//! the set of hard-linked objects, and the bounded lists. It keeps no entry
//! after it examined the entry. With more than one worker, each open
//! directory holds a bounded batch of entries that a pool measured ahead
//! (`batch`).

use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::time::Instant;

use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath, PathError};
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::storage::{
    Classification, Classifier, FileKind, ItemLabel, LeafKind, PersonalKind, Placement, RuleId,
    StorageCategory,
};
use svalnir_core::time::WallTime;

use super::batch::{self, BATCH_ENTRIES, BatchPlan, Batches, MAX_PENDING_ENTRIES, Prepared, Probe};
use super::categories::{AboveRoot, Ancestry, AncestryProbe, CategoryTally};
use super::consent::{ConsentGate, GuardedArea};
use super::control::{CancellationToken, ScanClock, ScanObserver};
use super::index::{IndexBuilder, IndexCandidate};
use super::kinds::KindTally;
use super::model::{BaseChoice, ChangeBasis, IndexReuse, ScanBasis, SubtreeSums};
use super::model::{
    CategoryBreakdown, DirectoryIndexSummary, DirectoryRecord, EntryKind, EntryRecord,
    IndexedDirectory, KindBreakdown, LargeDirectory, LargeFile, MountBoundary, PrivateAllocation,
    PrivateSizeUnavailable, RecognizedLocation, RegionCause, SCAN_RESULT_SCHEMA_VERSION,
    ScanCompletion, ScanError, ScanLimits, ScanPhase, ScanRegion, ScanRequest, ScanResult,
    ScanTimestamp, ScanTotals, ScanVolumeEvidence, SharedStorageEvidence,
};
use super::native::{self, DirectoryListing, Listing, PrivateAttributes, RawMetadata};
use super::private::{
    FilePart, MAX_CLONE_FAMILIES, PrivateTally, cause_of_error, file_part, is_unsupported_request,
};
use super::reuse::{ReusePlan, classifier_digest, finished, raw_since, shared_plus, sums_since};
use super::top::TopList;

/// The unit of `st_blocks`, in bytes. This is not `st_blksize` and not the
/// block size of the filesystem.
const STAT_BLOCK_BYTES: u64 = 512;

/// A test changes the metadata of an entry before the scan uses it. This
/// injects a mount boundary, a replaced object, or metadata that is not
/// valid, which a temporary directory cannot make.
#[cfg(test)]
pub(super) type MetadataHook = Box<dyn FnMut(&Path, &mut RawMetadata)>;

/// A test changes the private-size attributes of a file before the scan
/// uses them. This injects a volume that does not report the private size,
/// or a failed call. The flag tells whether the call asked for the clone
/// count.
#[cfg(test)]
pub(super) type PrivateHook = Box<dyn FnMut(&Path, bool, &mut io::Result<PrivateAttributes>)>;

/// The injection points of a scan. A build that is not a test has none.
#[derive(Default)]
pub(super) struct Injection {
    #[cfg(test)]
    pub(super) metadata: Option<MetadataHook>,
    /// Replaces the descriptor budget that the scan derives from the limit
    /// of the process.
    #[cfg(test)]
    pub(super) descriptor_budget: Option<usize>,
    /// Changes the metadata of an opened directory, which a test uses to
    /// show a directory that is already open on the stack.
    #[cfg(test)]
    pub(super) opened: Option<MetadataHook>,
    /// Changes the result of the private-size call of a file.
    #[cfg(test)]
    pub(super) private: Option<PrivateHook>,
    /// Replaces [`MAX_CLONE_FAMILIES`].
    #[cfg(test)]
    pub(super) clone_family_limit: Option<usize>,
}

fn valid_bytes(value: i64) -> Option<Bytes> {
    u64::try_from(value).ok().map(Bytes::new)
}

fn allocated_from_blocks(blocks: i64) -> Option<Bytes> {
    u64::try_from(blocks)
        .ok()?
        .checked_mul(STAT_BLOCK_BYTES)
        .map(Bytes::new)
}

/// The logical size and the allocated size of an entry. A kind that has no
/// such size gives `None` for it. Returns `None` when a size that the kind
/// has is negative or too large.
fn sizes_of(metadata: &RawMetadata) -> Option<(Option<Bytes>, Option<Bytes>)> {
    match metadata.kind {
        EntryKind::File | EntryKind::Symlink => Some((
            Some(valid_bytes(metadata.size)?),
            Some(allocated_from_blocks(metadata.blocks)?),
        )),
        EntryKind::Directory => Some((None, Some(allocated_from_blocks(metadata.blocks)?))),
        EntryKind::Other => Some((None, None)),
    }
}

fn cause_of(error: &io::Error) -> RegionCause {
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => RegionCause::PermissionDenied,
        Some(libc::ENOENT) => RegionCause::Disappeared,
        Some(libc::ENOTDIR | libc::ELOOP) => RegionCause::IdentityChanged,
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM) => RegionCause::ResourceLimit,
        // With materialization off for the thread, the kernel gives this
        // error for a call that needs the content of a dataless object.
        Some(libc::EDEADLK) => RegionCause::NotHydrated,
        _ => RegionCause::ReadFailed,
    }
}

/// Adds one to a count. Each count of the scan is at most the number of
/// examined names, which is a `u64`, so the addition cannot overflow.
fn bump(count: &mut EntryCount) {
    if let Some(next) = count.checked_add(EntryCount::new(1)) {
        *count = next;
    }
}

fn as_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

/// Sets the path buffer to the path of `name` in the directory whose path is
/// the first `directory_len` bytes of the buffer. `name` is the bytes that
/// `readdir` gave, with or without the NUL terminator. The bytes are kept
/// as they are: a name that is not valid UTF-8 is not changed.
pub(super) fn join_name(path: &mut Vec<u8>, directory_len: usize, name: &[u8]) {
    path.truncate(directory_len);
    if path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(name.strip_suffix(&[0]).unwrap_or(name));
}

fn coverage_of(partial: bool) -> Coverage {
    if partial {
        Coverage::Partial
    } else {
        Coverage::Complete
    }
}

/// How an entry takes part in hard-link deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HardLink {
    /// The object has one name, or is a directory.
    Single,
    /// The first name that the scan found of an object with several names.
    FirstName,
    /// A later name of an object that is in the totals.
    LaterName,
    /// A name of an object that the scan cannot track.
    NotTracked,
}

/// The totals of the names below one directory.
#[derive(Debug, Clone, Copy, Default)]
struct Subtree {
    logical: Bytes,
    allocated: Bytes,
    entries: EntryCount,
}

impl Subtree {
    /// Adds each field of `other` to the field of `self`. A field whose sum
    /// overflows keeps its earlier value, and the other fields still get
    /// their addition. The flag tells whether one field overflowed.
    fn plus(self, other: Self) -> (Self, bool) {
        let logical: Option<Bytes> = self.logical.checked_add(other.logical);
        let allocated: Option<Bytes> = self.allocated.checked_add(other.allocated);
        let entries: Option<EntryCount> = self.entries.checked_add(other.entries);
        let overflow: bool = logical.is_none() || allocated.is_none() || entries.is_none();
        (
            Self {
                logical: logical.unwrap_or(self.logical),
                allocated: allocated.unwrap_or(self.allocated),
                entries: entries.unwrap_or(self.entries),
            },
            overflow,
        )
    }
}

/// One open directory of the traversal.
struct Frame {
    stream: Listing,
    /// The length of the path of this directory in the path buffer.
    path_len: usize,
    depth: u32,
    object: FileObjectEvidence,
    /// The allocation of the directory object. The frame of the parent
    /// already has this value in its subtree.
    own_allocated: Bytes,
    subtree: Subtree,
    /// Whether a region below this directory is missing.
    partial: bool,
    /// The storage classification of the directory, when the scan has a
    /// classifier.
    placement: Option<Placement>,
    /// The rule of a recognized location at this directory.
    recognized: Option<RuleId>,
    /// `st_mtime` of the directory object.
    modified: Option<WallTime>,
    /// The entries of the last batch that the traversal did not examine
    /// yet, in the sequence of the listing. Empty with one worker.
    pending: VecDeque<Prepared>,
    /// Whether the listing gave its last entry to a batch.
    listing_ended: bool,
    /// The read error of the listing after the entries of `pending`.
    listing_error: Option<io::Error>,
    /// The totals of the direct names that are not directories.
    files: Subtree,
    /// The number of direct names that are directories.
    subdirectories: EntryCount,
    /// Whether a deferred directory is below this directory (first phase).
    holds_deferred: bool,
    /// For a frame of the second phase that the scan opened again only to
    /// reach the deferred directories: the position of its record in
    /// `held`. The traversal does not read the names of such a frame, and
    /// its subtree is the addition of the second phase.
    held: Option<usize>,
    bundle: Option<ItemLabel>,
    start: Option<SubtreeSums>,
}

/// A child directory of a deferred folder, which the first phase did not
/// open.
struct DeferredDirectory {
    /// The path of the deferred folder.
    folder: Vec<u8>,
    /// The name, as the listing gave it.
    name: Vec<u8>,
    metadata: RawMetadata,
    object: FileObjectEvidence,
    depth: u32,
    own_allocated: Bytes,
    addition: Subtree,
    /// The category of the directory object, as the classifier places a
    /// directory that the scan does not open. A directory that the second
    /// phase never opens adds its own object to it, as one phase does.
    unopened_category: Option<StorageCategory>,
    /// The rule of a recognized location at the directory, for the same
    /// case.
    unopened_location: Option<RuleId>,
}

/// A directory above a deferred directory. The scan gives its record to
/// the observer, the lists, and the index after the second phase, with the
/// final totals.
struct HeldDirectory {
    path: Vec<u8>,
    depth: u32,
    object: FileObjectEvidence,
    own_allocated: Bytes,
    subtree: Subtree,
    files: Subtree,
    subdirectories: EntryCount,
    partial: bool,
    placement: Option<Placement>,
    recognized: Option<RuleId>,
    modified: Option<WallTime>,
    sums: Option<SubtreeSums>,
}

/// The fields of a result that do not come from the traversal.
struct ResultBase {
    scan_id: ScanId,
    root: LosslessPath,
    volume: ScanVolumeEvidence,
    started: ScanTimestamp,
    finished: ScanTimestamp,
    elapsed: Option<Nanoseconds>,
}

/// The totals of a directory that the scan left.
struct FinishedDirectory {
    depth: u32,
    object: FileObjectEvidence,
    logical: Bytes,
    allocated: Bytes,
    entries: EntryCount,
    partial: bool,
    files: Subtree,
    subdirectories: EntryCount,
    category: Option<StorageCategory>,
    recognized: Option<RuleId>,
    modified: Option<WallTime>,
    is_root: bool,
    bundle: Option<ItemLabel>,
    sums: Option<SubtreeSums>,
}

/// The path bytes with no `/` at the end, except for the path `/`.
fn trimmed(path: &[u8]) -> &[u8] {
    match path.strip_suffix(b"/") {
        Some(rest) if !rest.is_empty() => trimmed(rest),
        _ => path,
    }
}

/// Whether the directory `above` is `path` or a directory above it.
fn is_at_or_above(above: &[u8], path: &[u8]) -> bool {
    let above: &[u8] = trimmed(above);
    let path: &[u8] = trimmed(path);
    path == above
        || (path.starts_with(above)
            && (above.ends_with(b"/") || path.get(above.len()) == Some(&b'/')))
}

/// The region cause of a scan that stopped, or `None` for a finished scan.
const fn stop_cause(completion: ScanCompletion) -> Option<RegionCause> {
    match completion {
        ScanCompletion::Finished => None,
        ScanCompletion::Cancelled => Some(RegionCause::Cancelled),
        ScanCompletion::EntryLimitReached => Some(RegionCause::EntryLimit),
        ScanCompletion::DeadlineReached => Some(RegionCause::Deadline),
    }
}

/// The directories of the stack for a marker question of the classifier.
struct WalkAncestry<'a> {
    /// The candidate directory (level 0), when it is open.
    child: Option<BorrowedFd<'a>>,
    /// The open directories above the candidate, the root first.
    frames: &'a [Frame],
    /// The root, from which the directories above the root are opened.
    root: BorrowedFd<'a>,
    above: &'a mut AboveRoot,
}

impl Ancestry for WalkAncestry<'_> {
    fn with_level(&mut self, level: usize, check: &mut dyn FnMut(BorrowedFd<'_>) -> bool) -> bool {
        if level == 0 {
            return match self.child {
                Some(descriptor) => check(descriptor),
                None => false,
            };
        }
        if level <= self.frames.len() {
            return self
                .frames
                .get(self.frames.len() - level)
                .is_some_and(|frame| check(frame.stream.descriptor()));
        }
        match self.above.level(self.root, level - self.frames.len()) {
            Some(descriptor) => check(descriptor),
            None => false,
        }
    }
}

/// The longest duration of a scan ([`ScanLimits::max_duration`]).
struct Deadline<'a> {
    clock: &'a dyn ScanClock,
    /// The time of the clock at the start of the scan.
    started: ScanTimestamp,
    /// The process clock at the start, for a clock that gives no time.
    begun: Instant,
    limit: Nanoseconds,
}

impl Deadline<'_> {
    /// Whether the scan duration is at or above the limit.
    fn passed(&self) -> bool {
        elapsed_on_clock(&self.started, &self.clock.now(), self.begun) >= self.limit
    }
}

/// The duration from `started` to `now` on the scan clock: on the monotonic
/// timeline when the clock gives it at both times, else on the wall clock of
/// the clock, else on the process clock from `begun`. A time that goes back
/// gives zero.
fn elapsed_on_clock(started: &ScanTimestamp, now: &ScanTimestamp, begun: Instant) -> Nanoseconds {
    if let (Some(started), Some(now)) = (started.monotonic_ns, now.monotonic_ns) {
        return now
            .checked_duration_since(started)
            .unwrap_or(Nanoseconds::ZERO);
    }
    if let (Some(started), Some(now)) = (started.wall, now.wall) {
        let nanoseconds = |time: WallTime| -> i128 {
            i128::from(time.unix_seconds()) * 1_000_000_000
                + i128::from(time.subsecond_nanoseconds())
        };
        let elapsed: i128 = nanoseconds(now) - nanoseconds(started);
        return u64::try_from(elapsed.max(0)).map_or(Nanoseconds::new(u64::MAX), Nanoseconds::new);
    }
    u64::try_from(begun.elapsed().as_nanos()).map_or(Nanoseconds::new(u64::MAX), Nanoseconds::new)
}

/// The totals of the root, after the traversal left it.
#[derive(Debug, Clone, Copy)]
struct RootSummary {
    logical: Bytes,
    allocated: Bytes,
    entries: EntryCount,
    partial: bool,
}

struct Walker<'a> {
    limits: ScanLimits,
    root_device: DeviceNumber,
    cancel: &'a CancellationToken,
    /// The longest duration of the scan, with the clock that measures it.
    deadline: Option<Deadline<'a>>,
    observer: &'a mut dyn ScanObserver,
    injection: Injection,
    /// The most open directories (stack frames) at one time.
    descriptor_budget: usize,
    stack: Vec<Frame>,
    /// The path of the entry or directory that the traversal works on.
    path: Vec<u8>,
    /// The name that the listing gave, with its NUL terminator.
    name: Vec<u8>,
    /// The metadata of the name from a bulk listing, when the listing
    /// describes the entry exactly; else the scan measures it with
    /// `fstatat`.
    listed: Option<RawMetadata>,
    /// How the scan reads the entries of a directory.
    listing: DirectoryListing,
    /// The pool, the bound, and the measurements of the current name of a
    /// scan with more than one worker.
    batches: Batches,
    examined: EntryCount,
    kinds: ScanTotals,
    shared: SharedStorageEvidence,
    /// The inode numbers of the hard-linked objects that are in the totals.
    /// Each is on the device of the root.
    hard_links: HashSet<u64>,
    /// The private allocated bytes of the root.
    private: PrivateTally,
    /// Whether the kernel accepts `ATTR_CMNEXT_CLONE_REFCNT`.
    clone_count_supported: bool,
    largest_files: TopList<LargeFile>,
    largest_directories: TopList<LargeDirectory>,
    boundaries: Vec<MountBoundary>,
    boundaries_omitted: EntryCount,
    regions: Vec<ScanRegion>,
    regions_omitted: EntryCount,
    root: Option<RootSummary>,
    /// The storage classifier, when the request has a context.
    classifier: Option<Classifier>,
    /// The category sums.
    tally: CategoryTally,
    /// The largest recognized locations.
    locations: TopList<RecognizedLocation>,
    /// The number of recognized locations.
    recognized: u64,
    personal: Option<KindTally>,
    /// The directories above the root that a marker question opened.
    above_root: AboveRoot,
    /// The consent gate of the request.
    consent: Option<ConsentGate>,
    /// The root as given and with each symbolic link resolved, when the two
    /// differ: the gate compares the resolved path, so that a symbolic
    /// link in the root path does not hide a gated area.
    consent_root: Option<(Vec<u8>, Vec<u8>)>,
    /// The bounded directory index, when the request asks for one.
    index: Option<IndexBuilder>,
    /// The deferred folders of the request, with no `/` at the end.
    deferred_folders: Vec<Vec<u8>>,
    /// The deferred directories that the first phase found, in the
    /// sequence of the traversal.
    deferred: Vec<DeferredDirectory>,
    /// The directories above a deferred directory, in the sequence in which
    /// the first phase left them.
    held: Vec<HeldDirectory>,
    /// Whether the scan is in its second phase.
    second_phase: bool,
    /// A descriptor of the root for the second phase, when the request has
    /// a deferred folder.
    root_descriptor: Option<OwnedFd>,
    reuse: Option<ReusePlan>,
    reused_directories: EntryCount,
    reused_entries: EntryCount,
    reused_logical: Bytes,
    reused_allocated: Bytes,
    reused_largest: TopList<LargeDirectory>,
}

impl Walker<'_> {
    /// The path of the current entry for the consent gate: the path with
    /// the resolved root in place of the root, when the two differ.
    fn consent_path(&self) -> std::borrow::Cow<'_, [u8]> {
        match &self.consent_root {
            Some((root, resolved)) => match self.path.strip_prefix(root.as_slice()) {
                Some(rest) => {
                    let mut path: Vec<u8> = resolved.clone();
                    path.extend_from_slice(rest);
                    std::borrow::Cow::Owned(path)
                }
                None => std::borrow::Cow::Borrowed(&self.path),
            },
            None => std::borrow::Cow::Borrowed(&self.path),
        }
    }

    /// Opens the walk at the root: places the root, adds its object to the
    /// totals, and makes it the current directory.
    fn push_root(&mut self, stream: Listing, metadata: &RawMetadata, object: FileObjectEvidence) {
        self.observer.directory_opened(as_path(&self.path));
        let own_allocated: Option<Bytes> = allocated_from_blocks(metadata.blocks);
        let placement: Option<Placement> = self.classifier.as_ref().map(|classifier| {
            place_root(
                classifier,
                &self.path,
                stream.descriptor(),
                &mut self.above_root,
            )
        });
        if let (Some(placement), Some(own)) = (&placement, own_allocated) {
            self.tally
                .add(placement.category(), Bytes::ZERO, own, EntryCount::ZERO);
        }
        let recognized: Option<RuleId> = placement.as_ref().and_then(Placement::matched);
        let start: Option<SubtreeSums> = self.snapshot();
        self.stack.push(Frame {
            stream,
            path_len: self.path.len(),
            depth: 0,
            object,
            own_allocated: own_allocated.unwrap_or(Bytes::ZERO),
            subtree: Subtree::default(),
            partial: false,
            placement,
            recognized,
            modified: wall_time_of(metadata.modified),
            pending: VecDeque::new(),
            listing_ended: false,
            listing_error: None,
            files: Subtree::default(),
            subdirectories: EntryCount::ZERO,
            holds_deferred: false,
            held: None,
            bundle: None,
            start,
        });
        if !self.deferred_folders.is_empty() {
            // A new open of the root has its own offset. A failure leaves
            // the second phase with no root: each deferred directory is
            // then a region.
            self.root_descriptor = self
                .stack
                .last()
                .and_then(|frame| native::open_child(frame.stream.descriptor(), c".").ok());
        }
        if let Some(own) = own_allocated {
            self.private.add_allocated(own);
        }
        if own_allocated.is_none() {
            // The allocation of the root object is not in the totals, and the
            // region makes the coverage partial.
            self.record(RegionCause::InconsistentMetadata, None);
        }
    }

    /// Records the path of the path buffer as a region and marks the
    /// current directory as partial.
    fn record(&mut self, cause: RegionCause, error: Option<&io::Error>) {
        self.record_area(cause, error, None);
    }

    /// Records the path of the path buffer as a region of `cause`, with the
    /// consent-gated area of the cause `consent_required`.
    fn record_area(
        &mut self,
        cause: RegionCause,
        error: Option<&io::Error>,
        area: Option<GuardedArea>,
    ) {
        if let Some(frame) = self.stack.last_mut() {
            frame.partial = true;
        }
        if self.regions.len() < self.limits.max_recorded_regions
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            self.regions.push(ScanRegion {
                path,
                cause,
                native_errno: error.and_then(io::Error::raw_os_error),
                area,
            });
        } else {
            bump(&mut self.regions_omitted);
        }
    }

    fn record_boundary(&mut self, device: Option<DeviceNumber>) {
        if self.boundaries.len() < self.limits.max_recorded_boundaries
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            self.boundaries.push(MountBoundary { path, device });
        } else {
            bump(&mut self.boundaries_omitted);
        }
    }

    fn current_name(&self) -> io::Result<&CStr> {
        CStr::from_bytes_with_nul(&self.name)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }

    fn stat_current(&mut self) -> io::Result<RawMetadata> {
        if let Some(stat) = self.batches.stat.take() {
            #[cfg(test)]
            batch::test_support::used();
            return stat;
        }
        let frame: &Frame = self
            .stack
            .last()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        // A record of another device is not used: an entry that is not a
        // directory is on the device of its directory, and `fstatat` gives
        // the device that the scan compares (`st_dev`).
        if let Some(metadata) = self.listed
            && metadata.device == Some(self.root_device)
        {
            return Ok(metadata);
        }
        native::stat_child(frame.stream.descriptor(), self.current_name()?)
    }

    /// Opens the current name as a directory, relative to the current
    /// directory, and checks that the open object is the measured object.
    fn open_current(
        &mut self,
        measured: &RawMetadata,
    ) -> Result<Listing, (RegionCause, Option<io::Error>)> {
        let failed = |error: io::Error| (cause_of(&error), Some(error));
        let frame: &Frame = self.stack.last().ok_or((RegionCause::ReadFailed, None))?;
        let name: &CStr = self.current_name().map_err(failed)?;
        let descriptor = native::open_child(frame.stream.descriptor(), name).map_err(failed)?;
        let opened: RawMetadata = native::stat_descriptor(descriptor.as_fd()).map_err(failed)?;
        #[cfg(test)]
        let opened: RawMetadata = {
            let mut opened: RawMetadata = opened;
            if let Some(hook) = self.injection.opened.as_mut() {
                hook(as_path(&self.path), &mut opened);
            }
            opened
        };
        if opened.kind != EntryKind::Directory
            || opened.device != measured.device
            || opened.inode != measured.inode
        {
            return Err((RegionCause::IdentityChanged, None));
        }
        if opened.dataless {
            // The directory became a placeholder after the measurement.
            return Err((RegionCause::NotHydrated, None));
        }
        Listing::open(descriptor, self.listing).map_err(failed)
    }

    #[cfg(test)]
    fn inject(&mut self, mut metadata: RawMetadata) -> RawMetadata {
        if let Some(hook) = self.injection.metadata.as_mut() {
            hook(as_path(&self.path), &mut metadata);
        }
        metadata
    }

    #[cfg(not(test))]
    fn inject(&mut self, metadata: RawMetadata) -> RawMetadata {
        let Injection {} = self.injection;
        metadata
    }

    /// Reads the private-size attributes of the current name. When the
    /// kernel refuses `ATTR_CMNEXT_CLONE_REFCNT`, the call is sent again
    /// without it, and no later call of the scan asks for it. With a pool,
    /// the other entries of the batch of the refused entry were already
    /// sent with it; each of them is refused and sent again by its worker,
    /// with the same answer.
    fn query_private(&mut self) -> io::Result<PrivateAttributes> {
        if let Some(probe) = self.take_probe() {
            #[cfg(test)]
            batch::test_support::used();
            // The answer of the worker is the answer that the call below
            // gives: the same request, and the same change of
            // `clone_count_supported` at a refusal.
            if probe.refused_clone_count && self.clone_count_supported {
                self.clone_count_supported = false;
                return probe.result;
            }
            let asked: bool = probe.asked_clone_count && !probe.refused_clone_count;
            if asked == self.clone_count_supported {
                return probe.result;
            }
        }
        let first: io::Result<PrivateAttributes> =
            self.query_private_once(self.clone_count_supported);
        match first {
            Err(error) if self.clone_count_supported && is_unsupported_request(&error) => {
                self.clone_count_supported = false;
                self.query_private_once(false)
            }
            result => result,
        }
    }

    /// The private-size attributes of the current name that its batch
    /// read. A test hook of the private-size attributes sees each request,
    /// so with a hook the scan sends the requests itself.
    fn take_probe(&mut self) -> Option<Probe> {
        let probe: Option<Probe> = self.batches.probe.take();
        #[cfg(test)]
        let probe: Option<Probe> = probe.filter(|_| self.injection.private.is_none());
        probe
    }

    fn query_private_once(&mut self, with_clone_count: bool) -> io::Result<PrivateAttributes> {
        let result: io::Result<PrivateAttributes> = match self.stack.last() {
            Some(frame) => native::private_attributes(
                frame.stream.descriptor(),
                self.current_name()?,
                with_clone_count,
            ),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        };
        #[cfg(test)]
        let result: io::Result<PrivateAttributes> = {
            let mut result: io::Result<PrivateAttributes> = result;
            if let Some(hook) = self.injection.private.as_mut() {
                hook(as_path(&self.path), with_clone_count, &mut result);
            }
            result
        };
        result
    }

    /// Adds a counted entry to the private allocated bytes. `allocated` is
    /// the allocated size of the entry, which a kind without one does not
    /// have.
    fn tally_private(
        &mut self,
        metadata: &RawMetadata,
        hard_link: HardLink,
        allocated: Option<Bytes>,
    ) {
        if hard_link == HardLink::NotTracked {
            return;
        }
        let Some(allocated) = allocated else {
            // A device, a socket, or a FIFO.
            self.private.add_without_size();
            return;
        };
        match (metadata.kind, hard_link) {
            // A later name of a link or a directory adds nothing again.
            (_, HardLink::NotTracked)
            | (EntryKind::Other, _)
            | (EntryKind::Directory | EntryKind::Symlink, HardLink::LaterName) => {}
            (EntryKind::File, HardLink::LaterName) => self.private.add_later_link(metadata.inode),
            (EntryKind::Directory | EntryKind::Symlink, _) => self.private.add_allocated(allocated),
            (EntryKind::File, HardLink::Single | HardLink::FirstName) => {
                let part: FilePart = if metadata.dataless {
                    // A dataless file has no local data to read.
                    FilePart::Allocated(allocated)
                } else if !self.private.is_available() {
                    return;
                } else {
                    let attributes: io::Result<PrivateAttributes> = self.query_private();
                    match file_part(attributes, metadata.inode, allocated, metadata.compressed) {
                        Ok(part) => part,
                        Err(cause) => {
                            self.private.fail(cause);
                            return;
                        }
                    }
                };
                if hard_link == HardLink::FirstName {
                    self.private
                        .add_first_link(metadata.inode, metadata.link_count, part);
                } else {
                    self.private.add_file(part);
                }
            }
        }
    }

    /// How the entry takes part in hard-link deduplication. The call
    /// changes nothing: `entry` updates the set and the counts only after
    /// the entry is in the totals.
    fn hard_link_of(&self, metadata: &RawMetadata) -> HardLink {
        if metadata.kind == EntryKind::Directory || metadata.link_count <= 1 {
            HardLink::Single
        } else if self.hard_links.contains(&metadata.inode) {
            HardLink::LaterName
        } else if self.hard_links.len() >= self.limits.max_hard_link_objects {
            HardLink::NotTracked
        } else {
            HardLink::FirstName
        }
    }

    /// Examines the current name. Returns a value when the scan stops.
    fn entry(&mut self) -> Option<ScanCompletion> {
        let (directory_len, depth): (usize, u32) = match self.stack.last() {
            Some(frame) => (frame.path_len, frame.depth),
            None => return Some(ScanCompletion::Finished),
        };
        if self.examined >= self.limits.max_entries {
            return Some(self.stop(ScanCompletion::EntryLimitReached));
        }
        bump(&mut self.examined);
        join_name(&mut self.path, directory_len, &self.name);
        self.observer.entry_listed(as_path(&self.path));

        let metadata: RawMetadata = match self.stat_current() {
            Ok(metadata) => self.inject(metadata),
            Err(error) => {
                self.record(cause_of(&error), Some(&error));
                return None;
            }
        };
        if metadata.device != Some(self.root_device) {
            self.record_boundary(metadata.device);
            return None;
        }
        let object = FileObjectEvidence {
            device: self.root_device,
            inode: InodeNumber::new(metadata.inode),
        };
        let Some((logical, allocated)) = sizes_of(&metadata) else {
            self.record(RegionCause::InconsistentMetadata, None);
            return None;
        };
        let hard_link: HardLink = self.hard_link_of(&metadata);
        if hard_link == HardLink::NotTracked {
            bump(&mut self.shared.hard_link_names_not_tracked);
            self.record(RegionCause::HardLinkLimit, None);
            return None;
        }
        let counted_in_totals: bool = hard_link != HardLink::LaterName;

        let addition = Subtree {
            logical: logical.filter(|_| counted_in_totals).unwrap_or(Bytes::ZERO),
            allocated: allocated
                .filter(|_| counted_in_totals)
                .unwrap_or(Bytes::ZERO),
            entries: EntryCount::new(1),
        };
        let Some(frame) = self.stack.last_mut() else {
            return Some(ScanCompletion::Finished);
        };
        // A field that overflows keeps its earlier value. The entry stays in
        // the other totals, in the hard-link set, and in the counts.
        let (sum, overflow) = frame.subtree.plus(addition);
        frame.subtree = sum;
        if metadata.kind == EntryKind::Directory {
            bump(&mut frame.subdirectories);
        } else {
            frame.files = frame.files.plus(addition).0;
        }
        if overflow {
            self.record(RegionCause::Overflow, None);
        }
        match hard_link {
            HardLink::FirstName => {
                self.hard_links.insert(metadata.inode);
                bump(&mut self.shared.hard_linked_objects);
            }
            HardLink::LaterName => bump(&mut self.shared.hard_link_names_not_counted_again),
            HardLink::Single | HardLink::NotTracked => {}
        }
        self.tally_private(&metadata, hard_link, allocated);

        bump(match metadata.kind {
            EntryKind::File => &mut self.kinds.files,
            EntryKind::Directory => &mut self.kinds.directories,
            EntryKind::Symlink => &mut self.kinds.symlinks,
            EntryKind::Other => &mut self.kinds.other_entries,
        });
        let child_depth: u32 = depth.saturating_add(1);
        self.observer.entry_measured(&EntryRecord {
            path: as_path(&self.path),
            kind: metadata.kind,
            depth: child_depth,
            logical_bytes: logical,
            allocated_bytes: allocated,
            link_count: metadata.link_count,
            object,
            counted_in_totals,
            owner: Uid::new(metadata.owner),
            modified: wall_time_of(metadata.modified),
            changed: wall_time_of(metadata.changed),
        });

        match (metadata.kind, logical, allocated) {
            (EntryKind::Directory, _, Some(allocated)) => {
                self.descend(&metadata, object, child_depth, allocated, addition);
            }
            (kind, logical, allocated) => {
                self.classify_leaf(kind, addition, counted_in_totals);
                if let (EntryKind::File, Some(logical), Some(allocated)) =
                    (kind, logical, allocated)
                    && counted_in_totals
                {
                    self.counted_file(&metadata, object, logical, allocated);
                }
            }
        }
        None
    }

    /// Adds the current name, which is not a directory, to its category, and
    /// offers it as a recognized location when a rule names it.
    fn classify_leaf(&mut self, kind: EntryKind, addition: Subtree, counted: bool) {
        let (Some(classifier), Some(parent)) = (
            self.classifier.as_ref(),
            self.stack.last().and_then(|frame| frame.placement.as_ref()),
        ) else {
            return;
        };
        let leaf: LeafKind = match kind {
            EntryKind::File => LeafKind::File,
            EntryKind::Symlink => LeafKind::Symlink,
            EntryKind::Directory | EntryKind::Other => LeafKind::Other,
        };
        let name: &[u8] = self.name.strip_suffix(&[0]).unwrap_or(&self.name);
        let class: Classification = classifier.place_leaf(parent, name, leaf);
        let recognized: Option<RuleId> = class
            .matched
            .filter(|rule| counted && Some(*rule) != parent.location());
        self.tally.add(
            class.category,
            addition.logical,
            addition.allocated,
            addition.entries,
        );
        if let Some(rule) = recognized {
            self.offer_location(
                rule,
                addition.logical,
                addition.allocated,
                EntryCount::ZERO,
                Coverage::Complete,
            );
        }
    }

    /// The placement of the current name, a directory below the current
    /// directory. `child` is the open directory, when the scan opened it.
    fn place_child(&mut self, child: Option<BorrowedFd<'_>>) -> Option<Placement> {
        let classifier: &Classifier = self.classifier.as_ref()?;
        let parent: &Placement = self.stack.last()?.placement.as_ref()?;
        let root: BorrowedFd<'_> = self.stack.first()?.stream.descriptor();
        let mut ancestry = WalkAncestry {
            child,
            frames: &self.stack,
            root,
            above: &mut self.above_root,
        };
        Some(classifier.place_directory(parent, &self.path, &mut AncestryProbe(&mut ancestry)))
    }

    /// Offers the object at the path of the path buffer as a recognized
    /// location of `rule`.
    fn offer_location(
        &mut self,
        rule: RuleId,
        logical: Bytes,
        allocated: Bytes,
        entries: EntryCount,
        coverage: Coverage,
    ) {
        self.recognized = self.recognized.saturating_add(1);
        let Some(spec) = self
            .classifier
            .as_ref()
            .and_then(|classifier| classifier.rule(rule))
        else {
            return;
        };
        if self.locations.admits((allocated, logical), &self.path)
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            self.locations.offer(RecognizedLocation {
                path,
                rule: spec.id.to_string(),
                label: spec.label.to_string(),
                category: spec.category,
                confidence: spec.confidence,
                logical_bytes: logical,
                allocated_bytes: allocated,
                entries,
                coverage,
            });
        }
    }

    fn counted_file(
        &mut self,
        metadata: &RawMetadata,
        object: FileObjectEvidence,
        logical: Bytes,
        allocated: Bytes,
    ) {
        if metadata.compressed {
            bump(&mut self.shared.compressed_files);
        }
        if allocated < logical {
            bump(&mut self.shared.files_allocated_below_logical);
        }
        if self.in_bundle() {
            return;
        }
        let name: &[u8] = self.name.strip_suffix(&[0]).unwrap_or(&self.name);
        let file = || {
            LosslessPath::from_bytes(self.path.as_slice())
                .ok()
                .map(|path| LargeFile {
                    path,
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    link_count: EntryCount::new(metadata.link_count),
                    object,
                    kind: FileKind::from_name(name),
                    modified: wall_time_of(metadata.modified),
                    accessed: wall_time_of(metadata.accessed),
                    label: ItemLabel::of_file(name),
                    entries: None,
                })
        };
        if let Some(tally) = self.personal.as_mut()
            && let Some(kind) = PersonalKind::from_name(name)
        {
            tally.add(kind, (allocated, logical), &self.path, file);
        }
        if self.largest_files.admits((allocated, logical), &self.path)
            && let Some(file) = file()
        {
            self.largest_files.offer(file);
        }
    }

    fn in_bundle(&self) -> bool {
        self.stack.iter().any(|frame| frame.bundle.is_some())
    }

    fn bundle_label(&self) -> Option<ItemLabel> {
        if self.in_bundle() {
            return None;
        }
        let name: &[u8] = self.name.strip_suffix(&[0]).unwrap_or(&self.name);
        ItemLabel::of_directory(name).or_else(|| {
            ItemLabel::is_application_name(name)
                .then(|| crate::apps::bundle::read_info(as_path(&self.path)))
                .and_then(|info| info.identifier().and_then(ItemLabel::of_bundle_identifier))
        })
    }

    /// Opens the current name, which is a directory on the device of the
    /// root, and makes it the current directory. A directory that the scan
    /// does not open becomes a region. In each case, `addition` (the sizes
    /// and the name of the directory object) goes to the category of the
    /// directory.
    #[expect(
        clippy::too_many_lines,
        reason = "the deferral of the first phase and the open of one directory"
    )]
    fn descend(
        &mut self,
        measured: &RawMetadata,
        object: FileObjectEvidence,
        depth: u32,
        own_allocated: Bytes,
        addition: Subtree,
    ) {
        if self.reuse_current(measured, object, depth, own_allocated, addition) {
            return;
        }
        if !self.second_phase && self.defers_current_directory() {
            let folder_len: usize = self.stack.last().map_or(0, |frame| frame.path_len);
            let unopened: Option<Placement> = self.place_child(None);
            let unopened_location: Option<RuleId> = unopened.as_ref().and_then(|placement| {
                let rule: RuleId = placement.matched()?;
                let parent: Option<RuleId> = self
                    .stack
                    .last()
                    .and_then(|frame| frame.placement.as_ref())
                    .and_then(Placement::location);
                (Some(rule) != parent).then_some(rule)
            });
            self.deferred.push(DeferredDirectory {
                folder: self.path[..folder_len].to_vec(),
                name: self.name.clone(),
                metadata: *measured,
                object,
                depth,
                own_allocated,
                addition,
                unopened_category: unopened.as_ref().map(Placement::category),
                unopened_location,
            });
            for frame in &mut self.stack {
                frame.holds_deferred = true;
            }
            return;
        }
        // A closed gate is checked first: the scan does not open a gated
        // area, so macOS shows no prompt.
        let gate_path: std::borrow::Cow<'_, [u8]> = self.consent_path();
        let closed: Option<GuardedArea> = self
            .consent
            .as_ref()
            .and_then(|gate| gate.closed_area(&gate_path));
        // A guarded folder that the choice leaves out is not opened either.
        let left_out: Option<GuardedArea> = self
            .consent
            .as_ref()
            .and_then(|gate| gate.left_out_area(&gate_path));
        drop(gate_path);
        let gated: Option<GuardedArea> = closed.or(left_out);
        let opened: Result<Listing, (RegionCause, Option<io::Error>)> = if closed.is_some() {
            Err((RegionCause::ConsentRequired, None))
        } else if left_out.is_some() {
            Err((RegionCause::LeftOut, None))
        } else if measured.dataless {
            Err((RegionCause::NotHydrated, None))
        } else if depth > self.limits.max_depth {
            Err((RegionCause::DepthLimit, None))
        } else if self.stack.len() >= self.descriptor_budget {
            Err((RegionCause::ResourceLimit, None))
        } else {
            // A bind mount can show a directory below itself on the same
            // device. The inode of an open directory on the stack means a
            // cycle.
            self.open_current(measured).and_then(|stream| {
                if self.stack.iter().any(|frame| frame.object == object) {
                    Err((RegionCause::IdentityChanged, None))
                } else {
                    Ok(stream)
                }
            })
        };
        let placement: Option<Placement> =
            self.place_child(opened.as_ref().ok().map(Listing::descriptor));
        let recognized: Option<RuleId> = placement.as_ref().and_then(|placement| {
            let rule: RuleId = placement.matched()?;
            let parent: Option<RuleId> = self
                .stack
                .last()
                .and_then(|frame| frame.placement.as_ref())
                .and_then(Placement::location);
            (Some(rule) != parent).then_some(rule)
        });
        if let Some(placement) = &placement {
            self.tally.add(
                placement.category(),
                addition.logical,
                addition.allocated,
                addition.entries,
            );
        }
        let stream: Listing = match opened {
            Ok(stream) => stream,
            Err((cause, error)) => {
                self.record_area(cause, error.as_ref(), gated);
                if let Some(rule) = recognized {
                    self.offer_location(
                        rule,
                        Bytes::ZERO,
                        own_allocated,
                        EntryCount::ZERO,
                        Coverage::Partial,
                    );
                }
                return;
            }
        };
        self.observer.directory_opened(as_path(&self.path));
        let bundle: Option<ItemLabel> = self.bundle_label();
        let start: Option<SubtreeSums> = self.snapshot();
        self.stack.push(Frame {
            stream,
            path_len: self.path.len(),
            depth,
            object,
            own_allocated,
            subtree: Subtree::default(),
            partial: false,
            placement,
            recognized,
            modified: wall_time_of(measured.modified),
            pending: VecDeque::new(),
            listing_ended: false,
            listing_error: None,
            files: Subtree::default(),
            subdirectories: EntryCount::ZERO,
            holds_deferred: false,
            held: None,
            bundle,
            start,
        });
    }

    fn snapshot(&self) -> Option<SubtreeSums> {
        self.index.as_ref()?;
        let listed: u64 = u64::try_from(self.boundaries.len()).unwrap_or(u64::MAX);
        Some(SubtreeSums {
            totals: self.kinds,
            shared: self.shared,
            recognized: EntryCount::new(self.recognized),
            boundaries: EntryCount::new(listed.saturating_add(self.boundaries_omitted.get())),
            categories: match &self.classifier {
                Some(_) => self.tally.totals()?,
                None => Vec::new(),
            },
            kinds: match &self.personal {
                Some(tally) => tally.sums()?,
                None => Vec::new(),
            },
        })
    }

    fn add_sums(&mut self, sums: &SubtreeSums) {
        let plus = |left: EntryCount, right: EntryCount| {
            EntryCount::new(left.get().saturating_add(right.get()))
        };
        self.kinds.files = plus(self.kinds.files, sums.totals.files);
        self.kinds.directories = plus(self.kinds.directories, sums.totals.directories);
        self.kinds.symlinks = plus(self.kinds.symlinks, sums.totals.symlinks);
        self.kinds.other_entries = plus(self.kinds.other_entries, sums.totals.other_entries);
        self.shared = shared_plus(&self.shared, &sums.shared);
        self.recognized = self.recognized.saturating_add(sums.recognized.get());
        self.boundaries_omitted = plus(self.boundaries_omitted, sums.boundaries);
        if self.classifier.is_some() {
            for total in &sums.categories {
                self.tally.add(
                    total.category,
                    total.logical_bytes,
                    total.allocated_bytes,
                    total.entries,
                );
            }
        }
        if let Some(tally) = self.personal.as_mut() {
            for sum in &sums.kinds {
                tally.add_sum(sum);
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one reuse of a directory, in the order of a measured directory"
    )]
    fn reuse_current(
        &mut self,
        measured: &RawMetadata,
        object: FileObjectEvidence,
        depth: u32,
        own_allocated: Bytes,
        addition: Subtree,
    ) -> bool {
        let Some(entry) = self.reuse.as_ref().and_then(|plan| {
            plan.candidate(&self.path, object.inode)
                .and_then(|position| plan.row(position).map(|row| (position, row.row.clone())))
        }) else {
            return false;
        };
        let (position, row) = entry;
        let Some(sums) = row.sums.clone() else {
            return false;
        };
        let gate_path: std::borrow::Cow<'_, [u8]> = self.consent_path();
        let gated: bool = self.consent.as_ref().is_some_and(|gate| {
            gate.closed_area(&gate_path).is_some()
                || gate.left_out_area(&gate_path).is_some()
                || gate.gates_below(&gate_path)
        });
        drop(gate_path);
        if gated
            || measured.dataless
            || depth > self.limits.max_depth
            || self.stack.len() >= self.descriptor_budget
            || self.stack.iter().any(|frame| frame.object == object)
        {
            return false;
        }
        let Ok(stream) = self.open_current(measured) else {
            return false;
        };
        let placement: Option<Placement> = self.place_child(Some(stream.descriptor()));
        drop(stream);
        let recognized: Option<RuleId> = placement.as_ref().and_then(|placement| {
            let rule: RuleId = placement.matched()?;
            let parent: Option<RuleId> = self
                .stack
                .last()
                .and_then(|frame| frame.placement.as_ref())
                .and_then(Placement::location);
            (Some(rule) != parent).then_some(rule)
        });
        if let Some(placement) = &placement {
            self.tally.add(
                placement.category(),
                addition.logical,
                addition.allocated,
                addition.entries,
            );
        }
        self.add_sums(&sums);
        let below = Subtree {
            logical: row.logical_bytes,
            allocated: sums.totals.allocated_bytes,
            entries: row.entries,
        };
        let overflow: bool = match self.stack.last_mut() {
            Some(parent) => {
                let (sum, overflow) = parent.subtree.plus(below);
                parent.subtree = sum;
                overflow
            }
            None => false,
        };
        if overflow {
            self.record(RegionCause::Overflow, None);
        }
        let allocated: Bytes = own_allocated
            .checked_add(below.allocated)
            .unwrap_or(below.allocated);
        let descendants: Vec<IndexCandidate> = self
            .reuse
            .as_ref()
            .map_or_default(|plan| plan.descendants(position));
        if let Some(index) = self.index.as_mut() {
            let kept: u64 = u64::try_from(descendants.len()).unwrap_or(u64::MAX);
            index.add_omitted(sums.totals.directories.get().saturating_sub(kept));
            for candidate in descendants {
                index.offer(candidate);
            }
        }
        let bundle: Option<ItemLabel> = self.bundle_label();
        let modified: Option<WallTime> = wall_time_of(measured.modified);
        self.publish_directory(&FinishedDirectory {
            depth,
            object,
            logical: below.logical,
            allocated,
            entries: below.entries,
            partial: overflow,
            files: Subtree {
                logical: row.file_logical_bytes,
                allocated: row.file_allocated_bytes,
                entries: row.files,
            },
            subdirectories: row.subdirectories,
            category: placement.as_ref().map(Placement::category),
            recognized,
            modified,
            is_root: false,
            bundle,
            sums: Some(sums),
        });
        bump(&mut self.reused_directories);
        self.reused_entries = EntryCount::new(
            self.reused_entries
                .get()
                .saturating_add(below.entries.get()),
        );
        self.reused_logical = Bytes::new(
            self.reused_logical
                .get()
                .saturating_add(below.logical.get()),
        );
        self.reused_allocated =
            Bytes::new(self.reused_allocated.get().saturating_add(allocated.get()));
        if let Ok(path) = LosslessPath::from_bytes(self.path.as_slice()) {
            self.reused_largest.offer(LargeDirectory {
                path,
                logical_bytes: below.logical,
                allocated_bytes: allocated,
                entries: below.entries,
                coverage: coverage_of(overflow),
                object,
                modified,
            });
        }
        if let Some(plan) = self.reuse.as_mut() {
            plan.reused.insert(trimmed(&self.path).to_vec());
        }
        true
    }

    fn merge_base_lists(&mut self) -> Option<(ScanId, ScanTimestamp)> {
        let plan: ReusePlan = self.reuse.take()?;
        let lists: &ScanResult = &plan.lists;
        let below = |path: &LosslessPath| plan.below_reused(path.as_bytes());
        for file in lists.largest_files.iter().filter(|file| below(&file.path)) {
            self.largest_files.offer(file.clone());
        }
        for directory in lists
            .largest_directories
            .iter()
            .filter(|directory| below(&directory.path))
        {
            self.largest_directories.offer(directory.clone());
        }
        if let (Some(totals), Some(tally)) = (lists.kinds.totals(), self.personal.as_mut()) {
            for total in totals {
                for file in total.largest.iter().filter(|file| below(&file.path)) {
                    tally.offer_listed(total.kind, file.clone());
                }
            }
        }
        for location in lists
            .categories
            .locations()
            .iter()
            .filter(|location| below(&location.path))
        {
            self.locations.offer(location.clone());
        }
        for boundary in lists
            .boundaries
            .iter()
            .filter(|boundary| below(&boundary.path))
        {
            if self.boundaries.len() < self.limits.max_recorded_boundaries
                && self.boundaries_omitted != EntryCount::ZERO
            {
                self.boundaries.push(boundary.clone());
                self.boundaries_omitted =
                    EntryCount::new(self.boundaries_omitted.get().saturating_sub(1));
            }
        }
        Some((plan.base.clone(), plan.base_finished))
    }

    /// Whether the current directory is a deferred folder of the request.
    fn defers_current_directory(&self) -> bool {
        let Some(frame) = self.stack.last() else {
            return false;
        };
        let current: &[u8] = trimmed(&self.path[..frame.path_len]);
        self.deferred_folders
            .iter()
            .any(|folder| folder.as_slice() == current)
    }

    /// Leaves the current directory: closes it, gives its totals to the
    /// observer and to the list of the largest directories, and adds its
    /// subtree to the directory above it.
    fn finish_directory(&mut self) {
        let Some(frame) = self.stack.pop() else {
            return;
        };
        self.batches.pending = self.batches.pending.saturating_sub(frame.pending.len());
        self.path.truncate(frame.path_len);
        let mut partial: bool = frame.partial;
        let allocated: Bytes = frame
            .own_allocated
            .checked_add(frame.subtree.allocated)
            .unwrap_or_else(|| {
                partial = true;
                self.record(RegionCause::Overflow, None);
                frame.subtree.allocated
            });
        let has_parent: bool = match self.stack.last_mut() {
            Some(parent) => {
                parent.partial |= partial;
                let (sum, overflow) = parent.subtree.plus(frame.subtree);
                parent.subtree = sum;
                if overflow {
                    self.record(RegionCause::Overflow, None);
                }
                true
            }
            None => false,
        };
        if frame.holds_deferred && !self.second_phase {
            if !has_parent {
                // The totals of the first phase, for the provisional result.
                self.root = Some(RootSummary {
                    logical: frame.subtree.logical,
                    allocated,
                    entries: frame.subtree.entries,
                    partial,
                });
            }
            self.held.push(HeldDirectory {
                path: self.path.clone(),
                depth: frame.depth,
                object: frame.object,
                own_allocated: frame.own_allocated,
                subtree: frame.subtree,
                files: frame.files,
                subdirectories: frame.subdirectories,
                partial,
                placement: frame.placement,
                recognized: frame.recognized,
                modified: frame.modified,
                sums: frame
                    .start
                    .as_ref()
                    .and_then(|start| raw_since(&self.snapshot()?, start)),
            });
            return;
        }
        let sums: Option<SubtreeSums> = if partial || frame.held.is_some() {
            None
        } else {
            frame.start.as_ref().and_then(|start| {
                let below = ScanTotals {
                    logical_bytes: frame.subtree.logical,
                    allocated_bytes: frame.subtree.allocated,
                    entries: frame.subtree.entries,
                    ..ScanTotals::default()
                };
                sums_since(&self.snapshot()?, start, below)
            })
        };
        self.publish_directory(&FinishedDirectory {
            depth: frame.depth,
            object: frame.object,
            logical: frame.subtree.logical,
            allocated,
            entries: frame.subtree.entries,
            partial,
            files: frame.files,
            subdirectories: frame.subdirectories,
            category: frame.placement.as_ref().map(Placement::category),
            recognized: frame.recognized,
            modified: frame.modified,
            is_root: !has_parent,
            bundle: frame.bundle,
            sums,
        });
    }

    /// Gives the totals of the directory at the path buffer to the list of
    /// recognized locations, the observer, the index, and the list of the
    /// largest directories, or makes them the totals of the root.
    fn publish_directory(&mut self, directory: &FinishedDirectory) {
        if let Some(rule) = directory.recognized {
            self.offer_location(
                rule,
                directory.logical,
                directory.allocated,
                directory.entries,
                coverage_of(directory.partial),
            );
        }
        self.observer.directory_finished(&DirectoryRecord {
            path: as_path(&self.path),
            depth: directory.depth,
            logical_bytes: directory.logical,
            allocated_bytes: directory.allocated,
            entries: directory.entries,
            coverage: coverage_of(directory.partial),
            object: directory.object,
        });
        if let Some(index) = self.index.as_mut() {
            index.offer(IndexCandidate {
                path: self.path.clone(),
                depth: directory.depth,
                logical_bytes: directory.logical,
                allocated_bytes: directory.allocated,
                entries: directory.entries,
                file_logical_bytes: directory.files.logical,
                file_allocated_bytes: directory.files.allocated,
                files: directory.files.entries,
                subdirectories: directory.subdirectories,
                modified: directory.modified,
                category: directory.category,
                partial: directory.partial,
                inode: Some(directory.object.inode),
                sums: directory.sums.clone(),
            });
        }
        if directory.is_root {
            self.root = Some(RootSummary {
                logical: directory.logical,
                allocated: directory.allocated,
                entries: directory.entries,
                partial: directory.partial,
            });
            return;
        }
        if let Some(label) = directory.bundle
            && self
                .largest_files
                .admits((directory.allocated, directory.logical), &self.path)
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            let name: &[u8] = self
                .path
                .rsplit(|byte| *byte == b'/')
                .next()
                .unwrap_or_default();
            self.largest_files.offer(LargeFile {
                path,
                logical_bytes: directory.logical,
                allocated_bytes: directory.allocated,
                link_count: EntryCount::new(1),
                object: directory.object,
                kind: FileKind::from_name(name),
                modified: directory.modified,
                accessed: None,
                label: Some(label),
                entries: Some(directory.entries),
            });
        }
        if self
            .largest_directories
            .admits((directory.allocated, directory.logical), &self.path)
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            self.largest_directories.offer(LargeDirectory {
                path,
                logical_bytes: directory.logical,
                allocated_bytes: directory.allocated,
                entries: directory.entries,
                coverage: coverage_of(directory.partial),
                object: directory.object,
                modified: directory.modified,
            });
        }
    }

    /// Stops the scan in the current directory. Each open directory keeps
    /// the totals that it has and becomes partial.
    fn stop(&mut self, completion: ScanCompletion) -> ScanCompletion {
        let Some(cause) = stop_cause(completion) else {
            return completion;
        };
        if let Some(frame) = self.stack.last() {
            self.path.truncate(frame.path_len);
        }
        self.record(cause, None);
        // A frame that the second phase opened again stays: the second
        // phase closes it and adds its subtree to its record.
        while self.stack.last().is_some_and(|frame| frame.held.is_none()) {
            self.finish_directory();
        }
        completion
    }

    /// Makes the next entry of the current directory the current name,
    /// from its batch, and reads a new batch when the last one is
    /// examined. Returns `false` at the end of the directory, and the read
    /// error of the listing after the entries that it gave.
    fn next_prepared(&mut self) -> io::Result<bool> {
        if self.stack.last().is_some_and(|frame| {
            frame.pending.is_empty() && !frame.listing_ended && frame.listing_error.is_none()
        }) {
            self.read_batch();
        }
        let Some(frame) = self.stack.last_mut() else {
            return Ok(false);
        };
        if let Some(entry) = frame.pending.pop_front() {
            self.batches.pending = self.batches.pending.saturating_sub(1);
            self.name = entry.name;
            self.listed = entry.listed;
            self.batches.stat = entry.stat;
            self.batches.probe = entry.probe;
            return Ok(true);
        }
        match frame.listing_error.take() {
            Some(error) => {
                frame.listing_ended = true;
                Err(error)
            }
            None => Ok(false),
        }
    }

    /// Reads the next batch of the current directory and has the pool
    /// measure it. The batch has no more entries than the entry limit lets
    /// the scan examine, plus the one at which the scan stops, and keeps
    /// the entries of all batches within [`MAX_PENDING_ENTRIES`].
    fn read_batch(&mut self) {
        let below_limit: u64 = self
            .limits
            .max_entries
            .get()
            .saturating_sub(self.examined.get())
            .saturating_add(1);
        let size: usize = BATCH_ENTRIES
            .min(MAX_PENDING_ENTRIES.saturating_sub(self.batches.pending))
            .min(usize::try_from(below_limit).unwrap_or(usize::MAX))
            .max(1);
        let plan = BatchPlan {
            root_device: self.root_device,
            probe: self
                .private
                .is_available()
                .then_some(self.clone_count_supported),
        };
        let Some(frame) = self.stack.last_mut() else {
            return;
        };
        let mut entries: Vec<Prepared> = Vec::with_capacity(size);
        while entries.len() < size {
            let mut name: Vec<u8> = Vec::new();
            let mut listed: Option<RawMetadata> = None;
            match frame.stream.next_entry(&mut name, &mut listed) {
                Ok(true) => entries.push(Prepared::listed(name, listed)),
                Ok(false) => {
                    frame.listing_ended = true;
                    break;
                }
                Err(error) => {
                    frame.listing_error = Some(error);
                    break;
                }
            }
        }
        batch::measure_batch(
            self.batches.pool.as_ref(),
            frame.stream.descriptor(),
            plan,
            &mut entries,
            self.cancel,
        );
        self.batches.pending = self.batches.pending.saturating_add(entries.len());
        frame.pending.extend(entries);
    }

    /// Records the deferred directory `directory` as a region of `cause`
    /// and makes each directory above it partial.
    fn record_deferred(&mut self, directory: &DeferredDirectory, cause: RegionCause) {
        self.path.clear();
        self.path.extend_from_slice(&directory.folder);
        join_name(&mut self.path, directory.folder.len(), &directory.name);
        self.record(cause, None);
        // As one phase does for a directory that it does not open: its own
        // object counts in its category and as a recognized location.
        if let Some(category) = directory.unopened_category {
            self.tally.add(
                category,
                directory.addition.logical,
                directory.addition.allocated,
                directory.addition.entries,
            );
        }
        if let Some(rule) = directory.unopened_location {
            self.offer_location(
                rule,
                Bytes::ZERO,
                directory.own_allocated,
                EntryCount::ZERO,
                Coverage::Partial,
            );
        }
        for held in &mut self.held {
            if is_at_or_above(&held.path, &directory.folder) {
                held.partial = true;
            }
        }
    }

    /// Measures the deferred directories: the second phase of the scan.
    fn run_second_phase(&mut self) -> ScanCompletion {
        self.second_phase = true;
        let mut groups: Vec<Vec<DeferredDirectory>> = Vec::new();
        for directory in std::mem::take(&mut self.deferred) {
            match groups.last_mut() {
                Some(group) if group[0].folder == directory.folder => group.push(directory),
                _ => groups.push(vec![directory]),
            }
        }
        let mut groups = groups.into_iter();
        while let Some(group) = groups.next() {
            let completion: ScanCompletion = self.measure_group(group);
            if let Some(cause) = stop_cause(completion) {
                for directory in groups.flatten() {
                    self.record_deferred(&directory, cause);
                }
                return completion;
            }
        }
        ScanCompletion::Finished
    }

    /// Opens the folder of `group` again from the root and measures each
    /// directory of the group.
    fn measure_group(&mut self, group: Vec<DeferredDirectory>) -> ScanCompletion {
        let Some(folder) = group.first().map(|directory| directory.folder.clone()) else {
            return ScanCompletion::Finished;
        };
        if let Err(cause) = self.reopen_folder(&folder) {
            self.close_reopened();
            for directory in &group {
                self.record_deferred(directory, cause);
            }
            return ScanCompletion::Finished;
        }
        let mut completion: ScanCompletion = ScanCompletion::Finished;
        let mut rest = group.into_iter();
        for directory in rest.by_ref() {
            let stopped: Option<ScanCompletion> = if self.cancel.is_cancelled() {
                Some(ScanCompletion::Cancelled)
            } else if self.deadline.as_ref().is_some_and(Deadline::passed) {
                Some(ScanCompletion::DeadlineReached)
            } else {
                None
            };
            if let Some(stopped) = stopped {
                completion = stopped;
                if let Some(cause) = stop_cause(stopped) {
                    self.record_deferred(&directory, cause);
                }
                break;
            }
            self.path.clear();
            self.path.extend_from_slice(&folder);
            join_name(&mut self.path, folder.len(), &directory.name);
            self.name.clone_from(&directory.name);
            self.descend(
                &directory.metadata,
                directory.object,
                directory.depth,
                directory.own_allocated,
                directory.addition,
            );
            completion = self.walk();
            if completion != ScanCompletion::Finished {
                break;
            }
        }
        if let Some(cause) = stop_cause(completion) {
            for directory in rest {
                self.record_deferred(&directory, cause);
            }
        }
        self.close_reopened();
        completion
    }

    /// Opens each directory from the root to `folder` again, one name at a
    /// time with no symbolic link followed, compares each with the object of
    /// the first phase, and puts each on the stack as a frame that the
    /// traversal does not read.
    fn reopen_folder(&mut self, folder: &[u8]) -> Result<(), RegionCause> {
        let failed = |error: io::Error| cause_of(&error);
        let mut chain: Vec<usize> = (0..self.held.len())
            .filter(|position| is_at_or_above(&self.held[*position].path, folder))
            .collect();
        chain.sort_by_key(|position| self.held[*position].depth);
        let starts_at_root: bool = chain
            .first()
            .is_some_and(|position| self.held[*position].depth == 0);
        let ends_at_folder: bool = chain
            .last()
            .is_some_and(|position| trimmed(&self.held[*position].path) == trimmed(folder));
        if !starts_at_root || !ends_at_folder {
            return Err(RegionCause::ReadFailed);
        }
        for (step, position) in chain.iter().copied().enumerate() {
            let descriptor: OwnedFd = match self.stack.last() {
                None if step == 0 => {
                    let root: &OwnedFd = self
                        .root_descriptor
                        .as_ref()
                        .ok_or(RegionCause::ReadFailed)?;
                    native::open_child(root.as_fd(), c".").map_err(failed)?
                }
                Some(parent) if step > 0 => {
                    let above: &[u8] = trimmed(&self.held[chain[step - 1]].path);
                    let mut name: &[u8] = trimmed(&self.held[position].path[above.len()..]);
                    while let Some(rest) = name.strip_prefix(b"/") {
                        name = rest;
                    }
                    // One name of the chain: a name with `/` would leave the
                    // open parent directory.
                    if name.is_empty() || name.contains(&b'/') {
                        return Err(RegionCause::ReadFailed);
                    }
                    let name: CString = CString::new(name).map_err(|_| RegionCause::ReadFailed)?;
                    native::open_child(parent.stream.descriptor(), &name).map_err(failed)?
                }
                _ => return Err(RegionCause::ReadFailed),
            };
            let opened: RawMetadata =
                native::stat_descriptor(descriptor.as_fd()).map_err(failed)?;
            let now: Option<SubtreeSums> = self.snapshot();
            let held: &HeldDirectory = &self.held[position];
            if opened.kind != EntryKind::Directory
                || opened.device != Some(held.object.device)
                || InodeNumber::new(opened.inode) != held.object.inode
            {
                return Err(RegionCause::IdentityChanged);
            }
            let stream: Listing = Listing::open(descriptor, self.listing).map_err(failed)?;
            let frame = Frame {
                stream,
                path_len: held.path.len(),
                depth: held.depth,
                object: held.object,
                own_allocated: Bytes::ZERO,
                subtree: Subtree::default(),
                partial: false,
                placement: held.placement.clone(),
                recognized: None,
                modified: held.modified,
                pending: VecDeque::new(),
                listing_ended: true,
                listing_error: None,
                files: Subtree::default(),
                subdirectories: EntryCount::ZERO,
                holds_deferred: false,
                held: Some(position),
                bundle: None,
                start: now
                    .zip(held.sums.as_ref())
                    .and_then(|(now, sums)| raw_since(&now, sums)),
            };
            self.stack.push(frame);
        }
        Ok(())
    }

    /// Closes the frames that the second phase opened again, and adds the
    /// subtree of each to its record and to the frame above it.
    fn close_reopened(&mut self) {
        while let Some(frame) = self.stack.pop() {
            if let Some(parent) = self.stack.last_mut() {
                parent.partial |= frame.partial;
                parent.subtree = parent.subtree.plus(frame.subtree).0;
            }
            let now: Option<SubtreeSums> = self.snapshot();
            let Some(held) = frame.held.and_then(|position| self.held.get_mut(position)) else {
                continue;
            };
            held.sums = now
                .zip(frame.start.as_ref())
                .and_then(|(now, start)| raw_since(&now, start));
            let (sum, overflow) = held.subtree.plus(frame.subtree);
            held.subtree = sum;
            held.partial |= frame.partial || overflow;
        }
    }

    /// Gives the records of the directories above the deferred directories
    /// to the observer, the lists, and the index, the deepest first, with
    /// their final totals.
    fn publish_held(&mut self) {
        let mut held: Vec<HeldDirectory> = std::mem::take(&mut self.held);
        held.sort_by_key(|directory| std::cmp::Reverse(directory.depth));
        let recognized: Vec<Vec<u8>> = held
            .iter()
            .filter(|directory| directory.recognized.is_some())
            .map(|directory| directory.path.clone())
            .collect();
        for directory in held {
            let recognized_below: u64 = u64::try_from(
                recognized
                    .iter()
                    .filter(|path| {
                        path.as_slice() != directory.path.as_slice()
                            && is_at_or_above(&directory.path, path)
                    })
                    .count(),
            )
            .unwrap_or(u64::MAX);
            self.path.clear();
            self.path.extend_from_slice(&directory.path);
            let mut partial: bool = directory.partial;
            let allocated: Bytes = directory
                .own_allocated
                .checked_add(directory.subtree.allocated)
                .unwrap_or_else(|| {
                    partial = true;
                    directory.subtree.allocated
                });
            self.publish_directory(&FinishedDirectory {
                depth: directory.depth,
                object: directory.object,
                logical: directory.subtree.logical,
                allocated,
                entries: directory.subtree.entries,
                partial,
                files: directory.files,
                subdirectories: directory.subdirectories,
                category: directory.placement.as_ref().map(Placement::category),
                recognized: directory.recognized,
                modified: directory.modified,
                is_root: directory.depth == 0,
                bundle: None,
                sums: directory.sums.filter(|_| !partial).map(|mut sums| {
                    sums.recognized =
                        EntryCount::new(sums.recognized.get().saturating_add(recognized_below));
                    finished(
                        sums,
                        ScanTotals {
                            logical_bytes: directory.subtree.logical,
                            allocated_bytes: directory.subtree.allocated,
                            entries: directory.subtree.entries,
                            ..ScanTotals::default()
                        },
                    )
                }),
            });
        }
    }

    /// The provisional result of the first phase: the totals so far, the
    /// directories above the deferred directories with their totals so far,
    /// and one region with the cause `deferred` for each deferred
    /// directory. The walker does not change.
    #[expect(
        clippy::too_many_lines,
        reason = "one assembly of the result, as at the end of the scan"
    )]
    fn provisional_result(&self, base: ResultBase) -> ScanResult {
        let mut largest_directories: TopList<LargeDirectory> = self.largest_directories.clone();
        let mut locations: TopList<RecognizedLocation> = self.locations.clone();
        let mut recognized: u64 = self.recognized;
        for held in self.held.iter().filter(|held| held.depth > 0) {
            let partial: bool = held.partial;
            let Some(allocated) = held.own_allocated.checked_add(held.subtree.allocated) else {
                continue;
            };
            let Ok(path) = LosslessPath::from_bytes(held.path.as_slice()) else {
                continue;
            };
            if let Some(rule) = held.recognized {
                recognized = recognized.saturating_add(1);
                if locations.admits((allocated, held.subtree.logical), &held.path)
                    && let Some(spec) = self
                        .classifier
                        .as_ref()
                        .and_then(|classifier| classifier.rule(rule))
                {
                    locations.offer(RecognizedLocation {
                        path: path.clone(),
                        rule: spec.id.to_string(),
                        label: spec.label.to_string(),
                        category: spec.category,
                        confidence: spec.confidence,
                        logical_bytes: held.subtree.logical,
                        allocated_bytes: allocated,
                        entries: held.subtree.entries,
                        coverage: coverage_of(partial),
                    });
                }
            }
            if largest_directories.admits((allocated, held.subtree.logical), &held.path) {
                largest_directories.offer(LargeDirectory {
                    path,
                    logical_bytes: held.subtree.logical,
                    allocated_bytes: allocated,
                    entries: held.subtree.entries,
                    coverage: coverage_of(partial),
                    object: held.object,
                    modified: held.modified,
                });
            }
        }
        let mut regions: Vec<ScanRegion> = self.regions.clone();
        let mut regions_omitted: EntryCount = self.regions_omitted;
        let mut path: Vec<u8> = Vec::new();
        for directory in &self.deferred {
            path.clear();
            path.extend_from_slice(&directory.folder);
            join_name(&mut path, directory.folder.len(), &directory.name);
            match LosslessPath::from_bytes(path.as_slice()) {
                Ok(path) if regions.len() < self.limits.max_recorded_regions => {
                    regions.push(ScanRegion {
                        path,
                        cause: RegionCause::Deferred,
                        native_errno: None,
                        area: None,
                    });
                }
                _ => bump(&mut regions_omitted),
            }
        }
        let root: RootSummary = self.root.unwrap_or(RootSummary {
            logical: Bytes::ZERO,
            allocated: Bytes::ZERO,
            entries: EntryCount::ZERO,
            partial: true,
        });
        let categories: CategoryBreakdown = if self.classifier.is_some() {
            // The objects of the deferred directories are in the totals, so
            // each counts in its category, as for a directory that a scan
            // does not open.
            let mut tally: CategoryTally = self.tally.clone();
            for directory in &self.deferred {
                if let Some(category) = directory.unopened_category {
                    tally.add(
                        category,
                        directory.addition.logical,
                        directory.addition.allocated,
                        directory.addition.entries,
                    );
                }
            }
            finish_categories(tally, locations, recognized, &root)
        } else {
            CategoryBreakdown::not_requested()
        };
        ScanResult {
            schema_version: SCAN_RESULT_SCHEMA_VERSION,
            scan_id: base.scan_id,
            root: base.root,
            volume: base.volume,
            started: base.started,
            finished: base.finished,
            elapsed: base.elapsed,
            completion: ScanCompletion::Finished,
            coverage: Coverage::Partial,
            limits: self.limits,
            entries_examined: self.examined,
            totals: ScanTotals {
                logical_bytes: root.logical,
                allocated_bytes: root.allocated,
                entries: root.entries,
                ..self.kinds
            },
            shared_storage: self.shared,
            private_allocation: self.private.clone().finish(),
            largest_files: self.largest_files.clone().into_largest_first(),
            largest_directories: largest_directories.into_largest_first(),
            boundaries: self.boundaries.clone(),
            boundaries_omitted: self.boundaries_omitted,
            regions,
            regions_omitted,
            categories,
            kinds: self
                .personal
                .clone()
                .map_or_else(KindBreakdown::not_requested, KindTally::finish),
            phase: ScanPhase::Provisional,
            directory_index: None,
            change_basis: None,
            index_reuse: IndexReuse::NotRequested,
            index: Vec::new(),
        }
    }

    fn walk(&mut self) -> ScanCompletion {
        loop {
            if self.stack.last().is_none_or(|frame| frame.held.is_some()) {
                return ScanCompletion::Finished;
            }
            if self.cancel.is_cancelled() {
                return self.stop(ScanCompletion::Cancelled);
            }
            if self.deadline.as_ref().is_some_and(Deadline::passed) {
                return self.stop(ScanCompletion::DeadlineReached);
            }
            let next: io::Result<bool> = if self.batches.pool.is_some() {
                self.next_prepared()
            } else {
                let Some(frame) = self.stack.last_mut() else {
                    return ScanCompletion::Finished;
                };
                frame.stream.next_entry(&mut self.name, &mut self.listed)
            };
            match next {
                Ok(true) => {
                    if let Some(completion) = self.entry() {
                        return completion;
                    }
                }
                Ok(false) => self.finish_directory(),
                Err(error) => {
                    if let Some(frame) = self.stack.last() {
                        self.path.truncate(frame.path_len);
                    }
                    self.record(cause_of(&error), Some(&error));
                    self.finish_directory();
                }
            }
        }
    }
}

fn root_error(error: io::Error) -> ScanError {
    if error.raw_os_error() == Some(libc::ENOTDIR) {
        ScanError::RootNotDirectory
    } else {
        ScanError::RootUnavailable(error)
    }
}

/// The wall-clock time of a `stat` time, as seconds and nanoseconds.
/// `None` when the nanoseconds are not below one second, or when the time
/// is outside the range of [`WallTime`].
fn wall_time_of((seconds, nanoseconds): (i64, i64)) -> Option<WallTime> {
    WallTime::from_unix(seconds, u32::try_from(nanoseconds).ok()?).ok()
}

/// Scans one root directory and returns the result.
///
/// The call blocks until the scan finishes, stops at a limit, or is
/// cancelled. Run it on a worker thread that the caller owns, not on an
/// event thread. The scan reads metadata only: it reads no file content, it
/// follows no symbolic link below the root, and it changes nothing.
///
/// # Errors
///
/// Returns a [`ScanError`] when the scan cannot start: a limit is not
/// valid, the root cannot be opened or is not a directory, or the volume
/// identity of the request is for another device. A failure below the root
/// is not an error; it is a region of the result.
pub fn run_scan(
    request: &ScanRequest,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
) -> Result<ScanResult, ScanError> {
    run_scan_with_listing(
        request,
        DirectoryListing::default(),
        cancel,
        clock,
        observer,
    )
}

pub fn run_scan_with_basis(
    request: &ScanRequest,
    basis: ScanBasis,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
) -> Result<ScanResult, ScanError> {
    scan_listing_with(
        request,
        DirectoryListing::default(),
        cancel,
        clock,
        observer,
        basis,
        Injection::default(),
    )
}

/// [`run_scan`] with a chosen [`DirectoryListing`]. The result does not
/// depend on the listing: the parity tool of `svalnir-bench` compares the
/// digests of the two listings (`docs/VALIDATION.md` section 10).
///
/// # Errors
///
/// The errors of [`run_scan`].
pub fn run_scan_with_listing(
    request: &ScanRequest,
    listing: DirectoryListing,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
) -> Result<ScanResult, ScanError> {
    scan_listing_with(
        request,
        listing,
        cancel,
        clock,
        observer,
        ScanBasis::default(),
        Injection::default(),
    )
}

/// The open root with its metadata and its filesystem evidence.
struct OpenRoot {
    stream: Listing,
    metadata: RawMetadata,
    volume: ScanVolumeEvidence,
}

fn open_root(request: &ScanRequest, listing: DirectoryListing) -> Result<OpenRoot, ScanError> {
    // A root in a closed gated area is not opened, so macOS shows no prompt.
    if let Some(area) = request.consent.as_ref().and_then(|gate| {
        gate.closed_area_containing(request.root.as_bytes())
            .or_else(|| {
                ConsentGate::resolved_root(request.root.as_bytes())
                    .and_then(|resolved| gate.closed_area_containing(&resolved))
            })
    }) {
        return Err(ScanError::RootConsentRequired { area });
    }
    let root: CString = CString::new(request.root.as_bytes())
        .map_err(|_| ScanError::RootPath(PathError::ContainsNul))?;
    let descriptor = native::open_root(&root).map_err(root_error)?;
    let metadata: RawMetadata =
        native::stat_descriptor(descriptor.as_fd()).map_err(ScanError::RootUnavailable)?;
    if metadata.kind != EntryKind::Directory {
        return Err(ScanError::RootNotDirectory);
    }
    if metadata.dataless {
        return Err(ScanError::RootNotHydrated);
    }
    let device: DeviceNumber = metadata.device.ok_or(ScanError::RootDeviceUnsupported)?;
    if request
        .volume
        .as_ref()
        .is_some_and(|volume| volume.device != device)
    {
        return Err(ScanError::VolumeMismatch);
    }
    let root_object = FileObjectEvidence {
        device,
        inode: InodeNumber::new(metadata.inode),
    };
    let filesystem = native::filesystem_evidence(descriptor.as_fd()).ok();
    let volume = ScanVolumeEvidence {
        device,
        root_object,
        filesystem_type: filesystem
            .as_ref()
            .and_then(|evidence| String::from_utf8(evidence.type_name.clone()).ok()),
        mount_point: filesystem
            .and_then(|evidence| LosslessPath::from_bytes(evidence.mount_point).ok()),
        identity: request.volume.clone(),
    };
    let stream: Listing = Listing::open(descriptor, listing).map_err(ScanError::RootUnavailable)?;
    Ok(OpenRoot {
        stream,
        metadata,
        volume,
    })
}

/// The descriptor budget used when the soft limit cannot be read.
const FALLBACK_DESCRIPTOR_BUDGET: usize = 32;

/// The most directories that a scan keeps open at one time. The scan leaves
/// at least three quarters of the soft descriptor limit to the rest of the
/// process, and it never needs more than `max_depth + 1`.
pub(super) fn budget_from_limit(max_depth: u32, soft_limit: Option<u64>) -> usize {
    let needed: usize =
        usize::try_from(max_depth).map_or(usize::MAX, |depth| depth.saturating_add(1));
    let allowed: usize = soft_limit.map_or(FALLBACK_DESCRIPTOR_BUDGET, |limit| {
        usize::try_from(limit / 4).unwrap_or(usize::MAX)
    });
    needed.min(allowed).max(1)
}

#[cfg(test)]
fn descriptor_budget(max_depth: u32, injection: &Injection) -> usize {
    injection
        .descriptor_budget
        .unwrap_or_else(|| budget_from_limit(max_depth, native::soft_descriptor_limit()))
}

#[cfg(not(test))]
fn descriptor_budget(max_depth: u32, _injection: &Injection) -> usize {
    budget_from_limit(max_depth, native::soft_descriptor_limit())
}

#[cfg(test)]
fn clone_family_limit(injection: &Injection) -> usize {
    injection.clone_family_limit.unwrap_or(MAX_CLONE_FAMILIES)
}

#[cfg(not(test))]
fn clone_family_limit(_injection: &Injection) -> usize {
    MAX_CLONE_FAMILIES
}

/// The placement of the open scan root at `path`. The directories above the
/// root are opened on request for a marker question.
fn place_root(
    classifier: &Classifier,
    path: &[u8],
    root: BorrowedFd<'_>,
    above: &mut AboveRoot,
) -> Placement {
    let mut ancestry = WalkAncestry {
        child: Some(root),
        frames: &[],
        root,
        above,
    };
    classifier.place_root(path, &mut AncestryProbe(&mut ancestry))
}

/// The category breakdown at the end of the scan.
fn finish_categories(
    tally: CategoryTally,
    locations: TopList<RecognizedLocation>,
    recognized: u64,
    root: &RootSummary,
) -> CategoryBreakdown {
    let locations: Vec<RecognizedLocation> = locations.into_largest_first();
    let kept: u64 = u64::try_from(locations.len()).unwrap_or(u64::MAX);
    tally.finish(
        root.logical,
        root.allocated,
        root.entries,
        locations,
        EntryCount::new(recognized.saturating_sub(kept)),
    )
}

/// A scan with the default listing and the injection of a test.
#[cfg(test)]
pub(super) fn scan_with(
    request: &ScanRequest,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
    injection: Injection,
) -> Result<ScanResult, ScanError> {
    scan_listing_with(
        request,
        DirectoryListing::default(),
        cancel,
        clock,
        observer,
        ScanBasis::default(),
        injection,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "the setup of the walker, its two phases, and the assembly of the result"
)]
pub(super) fn scan_listing_with(
    request: &ScanRequest,
    listing: DirectoryListing,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
    basis: ScanBasis,
    injection: Injection,
) -> Result<ScanResult, ScanError> {
    request.limits.validate()?;
    let started: ScanTimestamp = clock.now();
    let begun: Instant = Instant::now();
    // The guard is in effect until this function returns.
    let _no_materialization = native::MaterializationOff::for_this_thread();
    let OpenRoot {
        stream,
        metadata,
        volume,
    } = open_root(request, listing)?;
    let classifier: Option<Classifier> = request.categories.as_ref().map(Classifier::new);
    let levels: usize = classifier.as_ref().map_or(0, Classifier::marker_levels);
    let (reuse, mut index_reuse): (Option<ReusePlan>, IndexReuse) = match basis.base {
        BaseChoice::NotRequested => (None, IndexReuse::NotRequested),
        BaseChoice::Full(reason) => (None, IndexReuse::Full { reason }),
        BaseChoice::Index(base) => match ReusePlan::new(*base, request, &volume, levels) {
            Ok(plan) => (Some(plan), IndexReuse::NotRequested),
            Err(reason) => (None, IndexReuse::Full { reason }),
        },
    };

    let family_limit: usize = clone_family_limit(&injection);
    let mut walker = Walker {
        limits: request.limits,
        root_device: volume.device,
        cancel,
        deadline: request.limits.max_duration.map(|limit| Deadline {
            clock,
            started,
            begun,
            limit,
        }),
        observer,
        descriptor_budget: descriptor_budget(request.limits.max_depth, &injection),
        injection,
        stack: Vec::new(),
        path: request.root.as_bytes().to_vec(),
        name: Vec::new(),
        listed: None,
        listing,
        batches: Batches::new(request.limits.workers),
        examined: EntryCount::ZERO,
        kinds: ScanTotals::default(),
        shared: SharedStorageEvidence::default(),
        hard_links: HashSet::new(),
        private: PrivateTally::new(family_limit),
        clone_count_supported: true,
        largest_files: TopList::new(request.limits.max_largest_files),
        largest_directories: TopList::new(request.limits.max_largest_directories),
        boundaries: Vec::new(),
        boundaries_omitted: EntryCount::ZERO,
        regions: Vec::new(),
        regions_omitted: EntryCount::ZERO,
        root: None,
        classifier,
        tally: CategoryTally::default(),
        locations: TopList::new(request.limits.max_recognized_locations),
        recognized: 0,
        personal: request.limits.kind_files.map(KindTally::new),
        above_root: AboveRoot::default(),
        consent: request.consent.clone(),
        consent_root: request.consent.as_ref().and_then(|_| {
            ConsentGate::resolved_root(request.root.as_bytes())
                .map(|resolved| (request.root.as_bytes().to_vec(), resolved))
        }),
        index: IndexBuilder::new(request.limits.max_indexed_directories),
        deferred_folders: request
            .deferred
            .iter()
            .map(|folder| trimmed(folder.as_bytes()).to_vec())
            .collect(),
        deferred: Vec::new(),
        held: Vec::new(),
        second_phase: false,
        root_descriptor: None,
        reuse,
        reused_directories: EntryCount::ZERO,
        reused_entries: EntryCount::ZERO,
        reused_logical: Bytes::ZERO,
        reused_allocated: Bytes::ZERO,
        reused_largest: TopList::new(request.limits.max_largest_directories),
    };
    walker.push_root(stream, &metadata, volume.root_object);
    let mut completion: ScanCompletion = walker.walk();
    if !walker.held.is_empty() {
        if completion == ScanCompletion::Finished {
            let provisional: ScanResult = walker.provisional_result(ResultBase {
                scan_id: request.scan_id.clone(),
                root: request.root.clone(),
                volume: volume.clone(),
                started,
                finished: clock.now(),
                elapsed: u64::try_from(begun.elapsed().as_nanos())
                    .ok()
                    .map(Nanoseconds::new),
            });
            walker.observer.provisional(&provisional);
            drop(provisional);
            completion = walker.run_second_phase();
        } else if let Some(cause) = stop_cause(completion) {
            for directory in std::mem::take(&mut walker.deferred) {
                walker.record_deferred(&directory, cause);
            }
        }
        walker.publish_held();
    }
    walker.root_descriptor = None;
    if let Some((base, base_finished)) = walker.merge_base_lists() {
        index_reuse = IndexReuse::Reused {
            base,
            base_finished,
            directories: walker.reused_directories,
            entries: walker.reused_entries,
            logical_bytes: walker.reused_logical,
            allocated_bytes: walker.reused_allocated,
            largest: std::mem::replace(&mut walker.reused_largest, TopList::new(0))
                .into_largest_first(),
        };
    }
    let private_allocation: PrivateAllocation = if walker.reused_directories == EntryCount::ZERO {
        walker.private.finish()
    } else {
        PrivateAllocation::unavailable(PrivateSizeUnavailable::FromIndex)
    };

    let finished: ScanTimestamp = clock.now();
    let elapsed: Option<Nanoseconds> = u64::try_from(begun.elapsed().as_nanos())
        .ok()
        .map(Nanoseconds::new);
    let (index, directory_index): (Vec<IndexedDirectory>, Option<DirectoryIndexSummary>) =
        match walker.index.take() {
            Some(builder) => {
                let (rows, summary) = builder.finish();
                (rows, Some(summary))
            }
            None => (Vec::new(), None),
        };
    let root: RootSummary = walker.root.take().unwrap_or(RootSummary {
        logical: Bytes::ZERO,
        allocated: Bytes::ZERO,
        entries: EntryCount::ZERO,
        partial: true,
    });
    let partial: bool = root.partial
        || completion != ScanCompletion::Finished
        || !walker.regions.is_empty()
        || walker.regions_omitted != EntryCount::ZERO;
    let categories: CategoryBreakdown = if walker.classifier.is_some() {
        finish_categories(walker.tally, walker.locations, walker.recognized, &root)
    } else {
        CategoryBreakdown::not_requested()
    };
    Ok(ScanResult {
        schema_version: SCAN_RESULT_SCHEMA_VERSION,
        scan_id: request.scan_id.clone(),
        root: request.root.clone(),
        volume,
        started,
        finished,
        elapsed,
        completion,
        coverage: coverage_of(partial),
        limits: request.limits,
        entries_examined: walker.examined,
        totals: ScanTotals {
            logical_bytes: root.logical,
            allocated_bytes: root.allocated,
            entries: root.entries,
            ..walker.kinds
        },
        shared_storage: walker.shared,
        private_allocation,
        largest_files: walker.largest_files.into_largest_first(),
        largest_directories: walker.largest_directories.into_largest_first(),
        boundaries: walker.boundaries,
        boundaries_omitted: walker.boundaries_omitted,
        regions: walker.regions,
        regions_omitted: walker.regions_omitted,
        categories,
        kinds: walker
            .personal
            .map_or_else(KindBreakdown::not_requested, KindTally::finish),
        phase: ScanPhase::Final,
        directory_index,
        change_basis: basis.event_id.map(|event_id| ChangeBasis {
            event_id,
            classifier: classifier_digest(request.categories.as_ref()),
        }),
        index_reuse,
        index,
    })
}

/// The private allocated bytes of the regular file at `path`, with the
/// rules of a scan (`docs/RESOURCE_MODEL.md` section 8), for a rule unit that
/// is one file.
///
/// The function opens the parent directory, reads the metadata of the name
/// relative to it with no symbolic link followed, and reads the
/// private-size attributes of the same name. `device` and `inode` are the
/// identity of the earlier measurement of the caller: a name with another
/// identity, or a name that is not a regular file, makes the quantities
/// unavailable with `identity_changed`. A file with more than one link has a name outside
/// the unit, so its private part is 0. A file with clones is a member of a
/// family that is not complete, so the complete-family shared bytes are 0.
/// The function does not materialize a dataless file.
pub fn file_private_allocation(path: &Path, device: DeviceNumber, inode: u64) -> PrivateAllocation {
    let _no_materialization = native::MaterializationOff::for_this_thread();
    let mut tally: PrivateTally = PrivateTally::new(MAX_CLONE_FAMILIES);
    match file_private_part(path, device, inode) {
        Ok((part, links)) if links > 1 => tally.add_first_link(inode, links, part),
        Ok((part, _)) => tally.add_file(part),
        Err(cause) => tally.fail(cause),
    }
    tally.finish()
}

/// The private allocated bytes and the clone family of one regular file,
/// for the accounting of a duplicate group (`docs/RESOURCE_MODEL.md`
/// section 8, "Duplicate files").
///
/// `device` and `inode` are the identity of the earlier measurement of the
/// caller, as for [`file_private_allocation`]. A compressed file whose
/// clone count the volume did not report adds zero, as in a scan. The
/// function does not materialize a dataless file.
pub(crate) fn file_sharing(
    path: &Path,
    device: DeviceNumber,
    inode: u64,
) -> Result<(Bytes, Option<u64>), PrivateSizeUnavailable> {
    let _no_materialization = native::MaterializationOff::for_this_thread();
    match file_private_part(path, device, inode)? {
        (FilePart::Private { private, clone }, _) => Ok((private, clone.map(|clone| clone.family))),
        (FilePart::Allocated(allocated), _) => Ok((allocated, None)),
        (FilePart::UnknownSharing, _) => Ok((Bytes::ZERO, None)),
    }
}

/// The part of the file at `path` and its link count.
fn file_private_part(
    path: &Path,
    device: DeviceNumber,
    inode: u64,
) -> Result<(FilePart, u64), PrivateSizeUnavailable> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(PrivateSizeUnavailable::IdentityChanged);
    };
    let to_c = |text: &OsStr| CString::new(text.as_bytes()).ok();
    let (Some(parent_text), Some(name_text)) = (to_c(parent.as_os_str()), to_c(name)) else {
        return Err(PrivateSizeUnavailable::IdentityChanged);
    };
    let directory = native::open_root(&parent_text).map_err(|error| cause_of_error(&error))?;
    let metadata: RawMetadata = native::stat_child(directory.as_fd(), &name_text)
        .map_err(|error| cause_of_error(&error))?;
    if metadata.kind != EntryKind::File
        || metadata.device != Some(device)
        || metadata.inode != inode
    {
        return Err(PrivateSizeUnavailable::IdentityChanged);
    }
    let allocated: Bytes =
        allocated_from_blocks(metadata.blocks).ok_or(PrivateSizeUnavailable::InconsistentValue)?;
    if metadata.dataless {
        return Ok((FilePart::Allocated(allocated), metadata.link_count));
    }
    let attributes: io::Result<PrivateAttributes> =
        match native::private_attributes(directory.as_fd(), &name_text, true) {
            Err(error) if is_unsupported_request(&error) => {
                native::private_attributes(directory.as_fd(), &name_text, false)
            }
            result => result,
        };
    let part: FilePart = file_part(attributes, metadata.inode, allocated, metadata.compressed)?;
    Ok((part, metadata.link_count))
}
