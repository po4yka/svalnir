//! The stages of a duplicate detection (`docs/RESOURCE_MODEL.md` section 8,
//! "Duplicate files").

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use svalnir_core::digest::ContentDigest;
use svalnir_core::duplicate::{
    ByteFigure, DUPLICATE_RESULT_SCHEMA_VERSION, DuplicateCompletion, DuplicateCounts,
    DuplicateGroup, DuplicateLimits, DuplicateMember, DuplicateRegion, DuplicateResult,
    DuplicateSource, group_reclaim, has_clones,
};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{DuplicateResultId, ScanId};
use svalnir_core::plan::ExcludedPaths;
use svalnir_core::policy::ProtectionFact;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount};
use thiserror::Error;

use super::read::{self, OpenFile, ReadProblem, Stamp};
use crate::protection::ProtectedLocations;
use crate::scan::{
    CancellationToken, ConsentGate, EntryKind, EntryRecord, ScanClock, ScanCompletion, ScanError,
    ScanLimits, ScanObserver, ScanRequest, ScanResult,
};

/// The largest number of regions of the walk in a result.
const MAX_REGIONS: usize = 1_000;

/// The largest number of directories whose repository fact the detection
/// keeps. Above it, the fact is read again for each file.
const MAX_REPOSITORY_CACHE: usize = 1_000_000;

/// The files that a detection examines.
#[derive(Debug, Clone, Copy)]
pub enum DetectionSource<'a> {
    /// The files below a root directory that the user names.
    Root {
        /// The root.
        root: &'a LosslessPath,
    },
    /// The large files of a saved scan.
    Scan(&'a ScanResult),
}

/// The inputs of [`find_duplicates`].
#[derive(Debug, Clone, Copy)]
pub struct DetectionRequest<'a> {
    /// The identity of the result.
    pub result_id: &'a DuplicateResultId,
    /// The files to examine.
    pub source: DetectionSource<'a>,
    pub consent: &'a ConsentGate,
    /// The bounds.
    pub limits: DuplicateLimits,
    /// The catalog of protected file locations.
    pub locations: &'a ProtectedLocations,
    /// The resolved `[protections].excluded_paths`.
    pub excluded: &'a ExcludedPaths,
}

/// A stage of a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectionStage {
    /// The walk, or the measurement of the large files of a scan.
    Candidates,
    /// The digests of the samples.
    Samples,
    /// The digests of the full content.
    Content,
    /// The measurement of each member again.
    Confirmation,
}

/// Receives the stages of a detection. Each method runs on the thread of
/// the detection.
pub trait DetectionObserver {
    /// A stage starts. `files` is the number of files of the stage; the
    /// walk does not know it.
    fn stage(&mut self, stage: DetectionStage, files: Option<u64>) {
        let _ = (stage, files);
    }

    /// The detection finished one file of a stage.
    fn file_done(&mut self, stage: DetectionStage) {
        let _ = stage;
    }
}

/// An observer that does nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDetectionObserver;

impl DetectionObserver for NoDetectionObserver {}

/// Why a detection did not start.
#[derive(Debug, Error)]
pub enum DetectionError {
    /// A bound is zero.
    #[error("a bound of the detection is zero")]
    Limits,
    /// The root is not a directory, or cannot be read.
    #[error("the root is not a directory that can be read")]
    Root,
    /// The saved scan does not describe the current state.
    #[error("the root of the saved scan is a different directory than at the scan")]
    Stale,
    /// The identity of the walk cannot be made from the result identity.
    #[error("the identity of the walk cannot be made")]
    Identity,
    /// The walk did not start.
    #[error(transparent)]
    Scan(#[from] ScanError),
}

/// One candidate file.
#[derive(Debug, Clone)]
struct Candidate {
    path: PathBuf,
    lossless: LosslessPath,
    object: FileObjectEvidence,
    size: u64,
    excluded: bool,
}

/// The stop conditions of the stages after the walk.
struct Stops<'a> {
    cancel: &'a CancellationToken,
    deadline: Option<Instant>,
}

impl Stops<'_> {
    fn reason(&self) -> Option<DuplicateCompletion> {
        if self.cancel.is_cancelled() {
            Some(DuplicateCompletion::Cancelled)
        } else if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Some(DuplicateCompletion::DeadlineReached)
        } else {
            None
        }
    }
}

/// Collects the candidates of a walk.
struct Collector<'a> {
    request: &'a DetectionRequest<'a>,
    cancel: &'a CancellationToken,
    walk: &'a CancellationToken,
    candidates: Vec<Candidate>,
    counts: DuplicateCounts,
    repositories: HashMap<PathBuf, bool>,
    limit_reached: bool,
}

impl Collector<'_> {
    /// Whether a directory from the parent of `path` to `/` is a Git
    /// directory or holds a `.git` entry.
    fn in_repository(&mut self, path: &Path) -> bool {
        let mut found: bool = false;
        let mut unknown: Vec<PathBuf> = Vec::new();
        for directory in path.ancestors().skip(1) {
            if let Some(known) = self.repositories.get(directory) {
                found = *known;
                break;
            }
            let here: bool = directory.file_name().is_some_and(|name| name == ".git")
                || std::fs::symlink_metadata(directory.join(".git")).is_ok();
            unknown.push(directory.to_path_buf());
            if here {
                found = true;
                break;
            }
        }
        if self.repositories.len() < MAX_REPOSITORY_CACHE {
            // A directory below a repository is in it also.
            for directory in unknown {
                self.repositories.insert(directory, found);
            }
        }
        found
    }

    /// Whether a path of `[protections].excluded_paths` covers the path or
    /// its resolved form.
    fn is_excluded(&self, lossless: &LosslessPath, path: &Path) -> bool {
        self.request.excluded.overlaps(lossless)
            || std::fs::canonicalize(path)
                .ok()
                .and_then(|resolved| LosslessPath::from_path(&resolved).ok())
                .is_some_and(|resolved| self.request.excluded.overlaps(&resolved))
    }

    /// Examines one regular file.
    fn examine(&mut self, path: &Path, object: FileObjectEvidence, size: u64, links: u64) {
        self.counts.files_examined = self.counts.files_examined.saturating_add(1);
        if size < self.request.limits.min_size.get() {
            self.counts.below_minimum_size = self.counts.below_minimum_size.saturating_add(1);
            return;
        }
        if links > 1 {
            self.counts.hard_linked = self.counts.hard_linked.saturating_add(1);
            return;
        }
        let Ok(lossless) = LosslessPath::from_path(path) else {
            self.counts.not_readable = self.counts.not_readable.saturating_add(1);
            return;
        };
        if super::in_trash(path)
            || self.request.locations.of_entry(path) != ProtectionFact::NotProtected
        {
            self.counts.protected = self.counts.protected.saturating_add(1);
            return;
        }
        if self.in_repository(path) {
            self.counts.in_repository = self.counts.in_repository.saturating_add(1);
            return;
        }
        if self.counts.candidates >= self.request.limits.max_candidates {
            self.limit_reached = true;
            self.walk.cancel();
            return;
        }
        let excluded: bool = self.is_excluded(&lossless, path);
        self.counts.candidates = self.counts.candidates.saturating_add(1);
        self.candidates.push(Candidate {
            path: path.to_path_buf(),
            lossless,
            object,
            size,
            excluded,
        });
    }
}

impl ScanObserver for Collector<'_> {
    fn entry_listed(&mut self, _path: &Path) {
        if self.cancel.is_cancelled() {
            self.walk.cancel();
        }
    }

    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        if entry.kind != EntryKind::File {
            return;
        }
        let Some(size) = entry.logical_bytes else {
            return;
        };
        self.examine(entry.path, entry.object, size.get(), entry.link_count);
    }
}

/// The stable name of a cause of a scan region.
fn cause_name<T: serde::Serialize>(cause: &T) -> String {
    serde_json::to_value(cause)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The candidates of the walk of a root, the completion of the walk, and
/// its regions.
struct Walked {
    candidates: Vec<Candidate>,
    counts: DuplicateCounts,
    completion: Option<DuplicateCompletion>,
    regions: Vec<DuplicateRegion>,
    regions_omitted: u64,
    root_object: FileObjectEvidence,
}

/// Walks `root` with the scanner and collects the candidates.
fn walk_root(
    request: &DetectionRequest<'_>,
    root: &LosslessPath,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> Result<Walked, DetectionError> {
    let metadata = std::fs::metadata(root.to_path_buf()).map_err(|_| DetectionError::Root)?;
    if !metadata.is_dir() {
        return Err(DetectionError::Root);
    }
    let walk: CancellationToken = CancellationToken::new();
    let scan_request = ScanRequest {
        scan_id: ScanId::new(request.result_id.as_str()).map_err(|_| DetectionError::Identity)?,
        root: root.clone(),
        limits: ScanLimits {
            max_entries: request.limits.max_entries,
            max_duration: request.limits.max_duration,
            max_largest_files: 1,
            max_largest_directories: 1,
            ..ScanLimits::default()
        },
        volume: None,
        categories: None,
        consent: Some(request.consent.clone()),
        deferred: Vec::new(),
    };
    let mut collector = Collector {
        request,
        cancel,
        walk: &walk,
        candidates: Vec::new(),
        counts: DuplicateCounts::default(),
        repositories: HashMap::new(),
        limit_reached: false,
    };
    let scan: ScanResult = crate::scan::run_scan(&scan_request, &walk, clock, &mut collector)?;
    let completion: Option<DuplicateCompletion> = match scan.completion {
        _ if cancel.is_cancelled() => Some(DuplicateCompletion::Cancelled),
        _ if collector.limit_reached => Some(DuplicateCompletion::LimitReached),
        ScanCompletion::Finished => None,
        ScanCompletion::Cancelled => Some(DuplicateCompletion::Cancelled),
        ScanCompletion::EntryLimitReached => Some(DuplicateCompletion::LimitReached),
        ScanCompletion::DeadlineReached => Some(DuplicateCompletion::DeadlineReached),
    };
    let regions: Vec<DuplicateRegion> = scan
        .regions
        .iter()
        .take(MAX_REGIONS)
        .map(|region| DuplicateRegion {
            path: region.path.clone(),
            cause: cause_name(&region.cause),
        })
        .collect();
    let omitted: u64 = scan.regions_omitted.get().saturating_add(
        u64::try_from(scan.regions.len().saturating_sub(MAX_REGIONS)).unwrap_or(u64::MAX),
    );
    Ok(Walked {
        candidates: collector.candidates,
        counts: collector.counts,
        completion,
        regions,
        regions_omitted: omitted,
        root_object: scan.volume.root_object,
    })
}

/// Measures the large files of a saved scan again and collects the
/// candidates.
fn examine_scan(
    request: &DetectionRequest<'_>,
    scan: &ScanResult,
    stops: &Stops<'_>,
) -> Result<Walked, DetectionError> {
    let cancel = stops.cancel;
    if let Some(area) = request.consent.closed_area_containing(scan.root.as_bytes()) {
        return Err(ScanError::RootConsentRequired { area }.into());
    }
    let root = scan.root.to_path_buf();
    let canonical_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let blocked = |path: &LosslessPath| {
        use std::os::unix::ffi::OsStrExt as _;
        let gate = request.consent;
        let check = |path: &Path, root: &Path| {
            gate.closed_area_containing(path.as_os_str().as_bytes())
                .or_else(|| {
                    path.ancestors()
                        .take_while(|above| *above != root)
                        .find_map(|above| gate.left_out_area(above.as_os_str().as_bytes()))
                })
        };
        let candidate = path.to_path_buf();
        check(&candidate, &root).or_else(|| {
            std::fs::canonicalize(&candidate)
                .ok()
                .filter(|canonical| canonical != &candidate)
                .and_then(|canonical| check(&canonical, &canonical_root))
        })
    };
    if let Some(area) = blocked(&scan.root) {
        return Err(ScanError::RootConsentRequired { area }.into());
    }
    let mut regions = Vec::new();
    let mut omitted = 0_u64;
    let metadata =
        std::fs::symlink_metadata(scan.root.to_path_buf()).map_err(|_| DetectionError::Stale)?;
    if !metadata.is_dir() || read::object_of(&metadata) != Some(scan.volume.root_object) {
        return Err(DetectionError::Stale);
    }
    let walk: CancellationToken = CancellationToken::new();
    let mut collector = Collector {
        request,
        cancel,
        walk: &walk,
        candidates: Vec::new(),
        counts: DuplicateCounts::default(),
        repositories: HashMap::new(),
        limit_reached: false,
    };
    for file in &scan.largest_files {
        if stops.reason().is_some() || walk.is_cancelled() {
            break;
        }
        if blocked(&file.path).is_some() {
            if regions.len() < MAX_REGIONS {
                regions.push(DuplicateRegion {
                    path: file.path.clone(),
                    cause: "consent_required".to_owned(),
                });
            } else {
                omitted = omitted.saturating_add(1);
            }
            continue;
        }
        let path: PathBuf = file.path.to_path_buf();
        match read::stamp_at(&path) {
            Ok(stamp) if stamp.object == file.object => {
                collector.examine(&path, stamp.object, stamp.size, stamp.links);
            }
            Ok(_) | Err(ReadProblem::Absent | ReadProblem::Changed) => {
                collector.counts.changed = collector.counts.changed.saturating_add(1);
            }
            Err(ReadProblem::Dataless) => {
                collector.counts.dataless = collector.counts.dataless.saturating_add(1);
            }
            Err(ReadProblem::NotRegular) => {}
            Err(ReadProblem::Failed | ReadProblem::Stopped) => {
                collector.counts.not_readable = collector.counts.not_readable.saturating_add(1);
            }
        }
    }
    let completion: Option<DuplicateCompletion> = if cancel.is_cancelled() {
        Some(DuplicateCompletion::Cancelled)
    } else if collector.limit_reached {
        Some(DuplicateCompletion::LimitReached)
    } else {
        None
    };
    Ok(Walked {
        candidates: collector.candidates,
        counts: collector.counts,
        completion,
        regions,
        regions_omitted: omitted,
        root_object: scan.volume.root_object,
    })
}

/// One file of the stages after the walk.
#[derive(Debug, Clone)]
struct Examined {
    candidate: Candidate,
    stamp: Stamp,
}

/// A file after the sample stage: its sample digest, whether that digest
/// is of the full content, and the file.
type Sampled = (ContentDigest, bool, Examined);

/// Counts a read problem of a file of the sample stage.
fn count_problem(counts: &mut DuplicateCounts, problem: &ReadProblem) {
    match problem {
        ReadProblem::Absent | ReadProblem::Changed | ReadProblem::NotRegular => {
            counts.changed = counts.changed.saturating_add(1);
        }
        ReadProblem::Dataless => counts.dataless = counts.dataless.saturating_add(1),
        ReadProblem::Failed => counts.not_readable = counts.not_readable.saturating_add(1),
        ReadProblem::Stopped => {}
    }
}

/// Reads the samples of `candidate`. The file must be the object and the
/// size that the walk measured, with one link, and must not change during
/// the read.
fn sample(candidate: &Candidate) -> Result<(Stamp, ContentDigest, u64, bool), ReadProblem> {
    let file: OpenFile = read::open(&candidate.path)?;
    if file.stamp.object != candidate.object
        || file.stamp.size != candidate.size
        || file.stamp.links != 1
    {
        return Err(ReadProblem::Changed);
    }
    let (digest, read, full) = file.sample_digest()?;
    if file.stamp_now()? != file.stamp {
        return Err(ReadProblem::Changed);
    }
    Ok((file.stamp, digest, read, full))
}

/// Reads the full content of `examined`. The file must have the stamp of
/// its sample read, before and after this read.
fn full_content(
    examined: &Examined,
    stop: &dyn Fn() -> bool,
) -> Result<(ContentDigest, u64), ReadProblem> {
    let file: OpenFile = read::open(&examined.candidate.path)?;
    if file.stamp != examined.stamp {
        return Err(ReadProblem::Changed);
    }
    let (digest, read) = file.content_digest(stop)?;
    if file.stamp_now()? != examined.stamp {
        return Err(ReadProblem::Changed);
    }
    Ok((digest, read))
}

/// The member record of a confirmed file.
fn member_of(examined: &Examined) -> DuplicateMember {
    let stamp: &Stamp = &examined.stamp;
    let (private_bytes, clone_id) = sharing(&examined.candidate.path, stamp);
    DuplicateMember {
        path: examined.candidate.lossless.clone(),
        object: stamp.object,
        owner: Uid::new(stamp.owner),
        modified: stamp.modified,
        changed: stamp.changed,
        allocated_bytes: Bytes::new(stamp.allocated),
        private_bytes,
        clone_family: clone_id.is_some(),
        clone_id,
        excluded_path: examined.candidate.excluded,
    }
}

/// The private allocated bytes and the clone family of one file.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sharing(path: &Path, stamp: &Stamp) -> (ByteFigure, Option<u64>) {
    match crate::scan::file_sharing(path, stamp.object.device, stamp.object.inode.get()) {
        Ok((bytes, clone)) => (ByteFigure::Available { bytes }, clone),
        Err(cause) => (
            ByteFigure::Unavailable {
                cause: cause_name(&cause),
            },
            None,
        ),
    }
}

/// This build has no private-size reading for the host system.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn sharing(_path: &Path, _stamp: &Stamp) -> (ByteFigure, Option<u64>) {
    (
        ByteFigure::Unavailable {
            cause: "not_reported".to_owned(),
        },
        None,
    )
}

/// Groups the files by a key, and keeps the groups of two files or more.
fn groups_of<K: Ord>(files: Vec<(K, Examined)>) -> Vec<(K, Vec<Examined>)> {
    let mut groups: BTreeMap<K, Vec<Examined>> = BTreeMap::new();
    for (key, file) in files {
        groups.entry(key).or_default().push(file);
    }
    groups
        .into_iter()
        .filter(|(_, group)| group.len() >= 2)
        .collect()
}

/// Finds the groups of regular files with the same content in the source
/// of `request` (`docs/RESOURCE_MODEL.md` section 8, "Duplicate files").
///
/// The detection is read-only. Run it on a worker thread, and keep a clone
/// of `cancel` to stop it from another thread: a stopped detection gives
/// no group, because no group completed the confirmation. `clock` is the clock of
/// the walk.
///
/// # Errors
///
/// Returns a [`DetectionError`] when the detection does not start: a bound
/// is zero, the root is not a readable directory, the root of a saved scan
/// changed, or the walk does not start.
#[expect(
    clippy::too_many_lines,
    reason = "the stages are one sequence that shares the counts and the stop conditions"
)]
pub fn find_duplicates(
    request: &DetectionRequest<'_>,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
    observer: &mut dyn DetectionObserver,
) -> Result<DuplicateResult, DetectionError> {
    let limits: &DuplicateLimits = &request.limits;
    if limits.min_size == Bytes::ZERO
        || limits.max_entries == EntryCount::ZERO
        || limits.max_candidates == 0
        || limits.max_groups == 0
        || limits.max_members < 2
    {
        return Err(DetectionError::Limits);
    }
    let _no_materialization = read::materialization_off();
    let start: Instant = Instant::now();
    let started = clock.now().wall;
    let stops = Stops {
        cancel,
        deadline: limits
            .max_duration
            .and_then(|duration| start.checked_add(Duration::from_nanos(duration.get()))),
    };

    observer.stage(DetectionStage::Candidates, None);
    let (root, source): (LosslessPath, DuplicateSource) = match request.source {
        DetectionSource::Root { root } => (root.clone(), DuplicateSource::Root),
        DetectionSource::Scan(scan) => (
            scan.root.clone(),
            DuplicateSource::Scan {
                scan_id: scan.scan_id.clone(),
            },
        ),
    };
    let walked: Walked = match request.source {
        DetectionSource::Root { root } => walk_root(request, root, cancel, clock)?,
        DetectionSource::Scan(scan) => examine_scan(request, scan, &stops)?,
    };
    let mut counts: DuplicateCounts = walked.counts;
    let mut stopped: Option<DuplicateCompletion> = walked
        .completion
        .filter(|completion| {
            matches!(
                completion,
                DuplicateCompletion::Cancelled | DuplicateCompletion::DeadlineReached
            )
        })
        .or_else(|| stops.reason());

    // Stage 1: the candidates by logical size.
    let mut by_size: BTreeMap<u64, Vec<Candidate>> = BTreeMap::new();
    for candidate in walked.candidates {
        by_size.entry(candidate.size).or_default().push(candidate);
    }
    let sized: Vec<Candidate> = by_size
        .into_values()
        .filter(|group| group.len() >= 2)
        .flatten()
        .collect();

    // Stage 2: the samples.
    let mut sampled: Vec<(u64, ContentDigest, bool, Examined)> = Vec::new();
    if stopped.is_none() {
        observer.stage(
            DetectionStage::Samples,
            Some(u64::try_from(sized.len()).unwrap_or(u64::MAX)),
        );
        for candidate in sized {
            if let Some(reason) = stops.reason() {
                stopped = Some(reason);
                break;
            }
            match sample(&candidate) {
                Ok((stamp, digest, bytes, full)) => {
                    counts.sampled = counts.sampled.saturating_add(1);
                    counts.bytes_read = Bytes::new(counts.bytes_read.get().saturating_add(bytes));
                    if full {
                        counts.read_in_full = counts.read_in_full.saturating_add(1);
                    }
                    sampled.push((stamp.size, digest, full, Examined { candidate, stamp }));
                }
                Err(problem) => count_problem(&mut counts, &problem),
            }
            observer.file_done(DetectionStage::Samples);
        }
    }

    // Stage 3: the full content of each sample group. A file that was read
    // in full in stage 2 has its content digest already.
    let sample_groups: Vec<Vec<Sampled>> = {
        let mut keyed: BTreeMap<(u64, ContentDigest), Vec<Sampled>> = BTreeMap::new();
        for (size, digest, full, examined) in sampled {
            keyed
                .entry((size, digest.clone()))
                .or_default()
                .push((digest, full, examined));
        }
        keyed
            .into_values()
            .filter(|group| group.len() >= 2)
            .collect()
    };
    let mut groups_dropped: u64 = 0;
    let mut confirmed: Vec<(ContentDigest, Vec<Examined>)> = Vec::new();
    if stopped.is_none() {
        let files: usize = sample_groups.iter().map(Vec::len).sum();
        observer.stage(
            DetectionStage::Content,
            Some(u64::try_from(files).unwrap_or(u64::MAX)),
        );
        let stop = || stops.reason().is_some();
        'groups: for group in sample_groups {
            let mut digests: Vec<(ContentDigest, Examined)> = Vec::with_capacity(group.len());
            for (digest, full, examined) in group {
                if full {
                    digests.push((digest, examined));
                    observer.file_done(DetectionStage::Content);
                    continue;
                }
                match full_content(&examined, &stop) {
                    Ok((digest, bytes)) => {
                        counts.read_in_full = counts.read_in_full.saturating_add(1);
                        counts.bytes_read =
                            Bytes::new(counts.bytes_read.get().saturating_add(bytes));
                        digests.push((digest, examined));
                        observer.file_done(DetectionStage::Content);
                    }
                    Err(ReadProblem::Stopped) => {
                        stopped = stops.reason().or(Some(DuplicateCompletion::Cancelled));
                        break 'groups;
                    }
                    Err(_) => {
                        // A member of the group changed or is not
                        // readable: the group is not in the result.
                        groups_dropped = groups_dropped.saturating_add(1);
                        continue 'groups;
                    }
                }
            }
            confirmed.extend(groups_of(digests));
        }
    }

    // Stage 4: each member of each group, measured again by its name.
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    if stopped.is_none() {
        let files: usize = confirmed.iter().map(|(_, group)| group.len()).sum();
        observer.stage(
            DetectionStage::Confirmation,
            Some(u64::try_from(files).unwrap_or(u64::MAX)),
        );
        for (digest, mut group) in confirmed {
            let unchanged: bool = group.iter().all(|examined| {
                if stops.reason().is_some() { return false; }
                observer.file_done(DetectionStage::Confirmation);
                matches!(read::stamp_at(&examined.candidate.path), Ok(stamp) if stamp == examined.stamp)
            });
            if let Some(reason) = stops.reason() {
                stopped = Some(reason);
                break;
            }
            if !unchanged {
                groups_dropped = groups_dropped.saturating_add(1);
                continue;
            }
            group.sort_by(|left, right| left.candidate.lossless.cmp(&right.candidate.lossless));
            let mut members: Vec<DuplicateMember> = group.iter().map(member_of).collect();
            let reclaim: ByteFigure = group_reclaim(&members);
            let clones: bool = has_clones(&members);
            let bound: usize = usize::try_from(limits.max_members).unwrap_or(usize::MAX);
            let omitted: usize = members.len().saturating_sub(bound);
            members.truncate(bound);
            let Some(first) = group.first() else {
                continue;
            };
            groups.push(DuplicateGroup {
                digest,
                logical_bytes: Bytes::new(first.stamp.size),
                members,
                members_omitted: u64::try_from(omitted).unwrap_or(u64::MAX),
                reclaim,
                clones,
            });
        }
    }
    finish(
        request,
        Finish {
            source,
            root,
            root_object: walked.root_object,
            started,
            finished: clock.now().wall,
            completion: stops
                .reason()
                .or(stopped)
                .or(walked.completion)
                .or_else(|| {
                    (!walked.regions.is_empty() || walked.regions_omitted > 0)
                        .then_some(DuplicateCompletion::Partial)
                })
                .unwrap_or(DuplicateCompletion::Complete),
            counts,
            regions: walked.regions,
            regions_omitted: walked.regions_omitted,
            groups,
            groups_dropped,
        },
    )
}

/// The parts of a result that the stages give.
struct Finish {
    source: DuplicateSource,
    root: LosslessPath,
    root_object: FileObjectEvidence,
    started: Option<svalnir_core::time::WallTime>,
    finished: Option<svalnir_core::time::WallTime>,
    completion: DuplicateCompletion,
    counts: DuplicateCounts,
    regions: Vec<DuplicateRegion>,
    regions_omitted: u64,
    groups: Vec<DuplicateGroup>,
    groups_dropped: u64,
}

/// Sorts and bounds the groups, and makes the result.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the result of the stages has the same type as the result of a detection"
)]
fn finish(
    request: &DetectionRequest<'_>,
    parts: Finish,
) -> Result<DuplicateResult, DetectionError> {
    let mut groups: Vec<DuplicateGroup> = parts.groups;
    // The larger reclaim first; a group with no reclaim figure last.
    groups.sort_by(|left, right| {
        let key = |group: &DuplicateGroup| group.reclaim.value().map(Bytes::get);
        key(right)
            .cmp(&key(left))
            .then_with(|| left.digest.cmp(&right.digest))
    });
    let mut reclaim_total: Bytes = Bytes::ZERO;
    let mut reclaim_unavailable: u64 = 0;
    for group in &groups {
        match group.reclaim.value() {
            Some(bytes) => {
                reclaim_total = Bytes::new(reclaim_total.get().saturating_add(bytes.get()));
            }
            None => reclaim_unavailable = reclaim_unavailable.saturating_add(1),
        }
    }
    let bound: usize = usize::try_from(request.limits.max_groups).unwrap_or(usize::MAX);
    let groups_omitted: u64 = u64::try_from(groups.len().saturating_sub(bound)).unwrap_or(u64::MAX);
    groups.truncate(bound);
    Ok(DuplicateResult {
        schema_version: DUPLICATE_RESULT_SCHEMA_VERSION,
        result_id: request.result_id.clone(),
        source: parts.source,
        root: parts.root,
        root_object: parts.root_object,
        started: parts.started,
        finished: parts.finished,
        completion: parts.completion,
        limits: request.limits,
        counts: parts.counts,
        regions: parts.regions,
        regions_omitted: parts.regions_omitted,
        groups,
        groups_dropped: parts.groups_dropped,
        groups_omitted,
        reclaim_total,
        reclaim_unavailable,
    })
}
