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
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::time::Instant;

use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath, PathError};
use svalnir_core::observation::Coverage;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::storage::{Classification, Classifier, FileKind, LeafKind, Placement, RuleId};
use svalnir_core::time::WallTime;

use super::batch::{self, BATCH_ENTRIES, BatchPlan, Batches, MAX_PENDING_ENTRIES, Prepared, Probe};
use super::categories::{AboveRoot, Ancestry, AncestryProbe, CategoryTally};
use super::consent::{ConsentGate, GuardedArea};
use super::control::{CancellationToken, ScanClock, ScanObserver};
use super::model::{
    CategoryBreakdown, DirectoryRecord, EntryKind, EntryRecord, LargeDirectory, LargeFile,
    MountBoundary, PrivateAllocation, PrivateSizeUnavailable, RecognizedLocation, RegionCause,
    SCAN_RESULT_SCHEMA_VERSION, ScanCompletion, ScanError, ScanLimits, ScanRegion, ScanRequest,
    ScanResult, ScanTimestamp, ScanTotals, ScanVolumeEvidence, SharedStorageEvidence,
};
use super::native::{self, DirectoryListing, Listing, PrivateAttributes, RawMetadata};
use super::private::{
    FilePart, MAX_CLONE_FAMILIES, PrivateTally, cause_of_error, file_part, is_unsupported_request,
};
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
    /// The directories above the root that a marker question opened.
    above_root: AboveRoot,
    /// The consent gate of the request.
    consent: Option<ConsentGate>,
}

impl Walker<'_> {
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
        });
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
        if self.largest_files.admits((allocated, logical), &self.path)
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            let name: &[u8] = self.name.strip_suffix(&[0]).unwrap_or(&self.name);
            self.largest_files.offer(LargeFile {
                path,
                logical_bytes: logical,
                allocated_bytes: allocated,
                link_count: EntryCount::new(metadata.link_count),
                object,
                kind: FileKind::from_name(name),
                modified: wall_time_of(metadata.modified),
                accessed: wall_time_of(metadata.accessed),
            });
        }
    }

    /// Opens the current name, which is a directory on the device of the
    /// root, and makes it the current directory. A directory that the scan
    /// does not open becomes a region. In each case, `addition` (the sizes
    /// and the name of the directory object) goes to the category of the
    /// directory.
    fn descend(
        &mut self,
        measured: &RawMetadata,
        object: FileObjectEvidence,
        depth: u32,
        own_allocated: Bytes,
        addition: Subtree,
    ) {
        // A closed gate is checked first: the scan does not open a gated
        // area, so macOS shows no prompt.
        let closed: Option<GuardedArea> = self
            .consent
            .as_ref()
            .and_then(|gate| gate.closed_area(&self.path));
        // A guarded folder that the choice leaves out is not opened either.
        let left_out: Option<GuardedArea> = self
            .consent
            .as_ref()
            .and_then(|gate| gate.left_out_area(&self.path));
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
        });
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
        if let Some(rule) = frame.recognized {
            self.offer_location(
                rule,
                frame.subtree.logical,
                allocated,
                frame.subtree.entries,
                coverage_of(partial),
            );
        }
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
        self.observer.directory_finished(&DirectoryRecord {
            path: as_path(&self.path),
            depth: frame.depth,
            logical_bytes: frame.subtree.logical,
            allocated_bytes: allocated,
            entries: frame.subtree.entries,
            coverage: coverage_of(partial),
            object: frame.object,
        });
        if !has_parent {
            self.root = Some(RootSummary {
                logical: frame.subtree.logical,
                allocated,
                entries: frame.subtree.entries,
                partial,
            });
            return;
        }
        if self
            .largest_directories
            .admits((allocated, frame.subtree.logical), &self.path)
            && let Ok(path) = LosslessPath::from_bytes(self.path.as_slice())
        {
            self.largest_directories.offer(LargeDirectory {
                path,
                logical_bytes: frame.subtree.logical,
                allocated_bytes: allocated,
                entries: frame.subtree.entries,
                coverage: coverage_of(partial),
                object: frame.object,
                modified: frame.modified,
            });
        }
    }

    /// Stops the scan in the current directory. Each open directory keeps
    /// the totals that it has and becomes partial.
    fn stop(&mut self, completion: ScanCompletion) -> ScanCompletion {
        let cause: RegionCause = match completion {
            ScanCompletion::Finished => return completion,
            ScanCompletion::Cancelled => RegionCause::Cancelled,
            ScanCompletion::EntryLimitReached => RegionCause::EntryLimit,
            ScanCompletion::DeadlineReached => RegionCause::Deadline,
        };
        if let Some(frame) = self.stack.last() {
            self.path.truncate(frame.path_len);
        }
        self.record(cause, None);
        while !self.stack.is_empty() {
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

    fn walk(&mut self) -> ScanCompletion {
        loop {
            if self.stack.is_empty() {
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
    if let Some(area) = request
        .consent
        .as_ref()
        .and_then(|gate| gate.closed_area_containing(request.root.as_bytes()))
    {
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
        injection,
    )
}

pub(super) fn scan_listing_with(
    request: &ScanRequest,
    listing: DirectoryListing,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn ScanObserver,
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
        classifier: request.categories.as_ref().map(Classifier::new),
        tally: CategoryTally::default(),
        locations: TopList::new(request.limits.max_recognized_locations),
        recognized: 0,
        above_root: AboveRoot::default(),
        consent: request.consent.clone(),
    };
    walker.push_root(stream, &metadata, volume.root_object);
    let completion: ScanCompletion = walker.walk();

    let finished: ScanTimestamp = clock.now();
    let elapsed: Option<Nanoseconds> = u64::try_from(begun.elapsed().as_nanos())
        .ok()
        .map(Nanoseconds::new);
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
        private_allocation: walker.private.finish(),
        largest_files: walker.largest_files.into_largest_first(),
        largest_directories: walker.largest_directories.into_largest_first(),
        boundaries: walker.boundaries,
        boundaries_omitted: walker.boundaries_omitted,
        regions: walker.regions,
        regions_omitted: walker.regions_omitted,
        categories,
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
