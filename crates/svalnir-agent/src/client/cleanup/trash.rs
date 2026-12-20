//! The manual plan of entries of a saved scan in the `trash` or the
//! `permanent` mode (`docs/INTERFACES.md` section 4, `clean plan --scan`).
//! `svalnir clean plan --mode trash|permanent --scan SCAN_ID --entry PATH`
//! and the Trash plan of the Storage screen use these functions, so both
//! clients make the same plan of the same selection.
//!
//! The candidates are the entries that the saved scan record names: its
//! largest files and its largest directories below the scan root. Each
//! named entry is measured again; an entry that is absent or is a
//! different object than at the scan is not a candidate. The plan builder
//! applies the catalog of protected file locations and `[protections]` to
//! each entry. These functions change no file and record nothing.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{FileObjectType, Principal, WorkCharge};
use svalnir_core::authority::AuthorityBinding;
use svalnir_core::config::ValidatedConfig;
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
use svalnir_core::id::{PlanId, PolicyRevisionId, RootId, StepId, TargetId};
use svalnir_core::plan::{
    CleanupEntry, CleanupLimits, CleanupRequest, DuplicateSelection, ModeSelection, OmissionReason,
    PlanBuildError, PlanContext, PlanExplanation, PlanOutcome, SelectionPreset, SizeEstimate,
    TargetExplanation, build_cleanup_plan, build_duplicate_plan, manual_plan_lifetime,
};
use svalnir_core::policy::EvaluationClock;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::time::WallTime;
use svalnir_core::volume::VolumeIdentity;

use crate::platform::volume;
use crate::protection::ProtectedLocations;
use crate::rules::root_id_of;
use crate::scan::{LargeFile, ScanResult};

/// The work ceiling of one manual cleanup plan. A manual plan is bounded by
/// its selection; these values only keep the arithmetic in range.
const PLAN_WORK_BYTES: u64 = 1 << 50;
const PLAN_WORK_ITEMS: u64 = 4_000_000;
/// The work ceiling of one batch of a manual cleanup plan.
const BATCH_WORK_ITEMS: EntryCount = crate::executor::fs::ExecutorLimits::TREE_ITEMS;

/// The cleanup root of a scan: the scan root, with its current identity
/// and its volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRoot {
    /// The identity of the root.
    pub root_id: RootId,
    /// The path of the root.
    pub path: LosslessPath,
    /// The object of the root now, which is the object at the scan.
    pub object: FileObjectEvidence,
    /// The volume of the root, read again.
    pub volume: VolumeIdentity,
}

/// Why a scan has no cleanup root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanRootError {
    /// The root is `/`, which is not an approved root of the plan rule and
    /// of the executor.
    RootWithoutComponent,
    /// The saved scan does not describe the current state; the text says
    /// why.
    Stale(&'static str),
    /// The volume of the root has no identity that a plan can bind.
    VolumeIdentity,
    /// No identity of the root can be made.
    Identity,
}

/// The device and inode of a file, when the device number fits.
fn object_of(metadata: &std::fs::Metadata) -> Option<FileObjectEvidence> {
    Some(FileObjectEvidence {
        device: DeviceNumber::new(i32::try_from(metadata.dev()).ok()?),
        inode: InodeNumber::new(metadata.ino()),
    })
}

/// The cleanup root of `scan`. The root must be the directory that the
/// scan read.
///
/// # Errors
///
/// Returns why the scan has no cleanup root.
pub fn scan_root(scan: &ScanResult) -> Result<ScanRoot, ScanRootError> {
    let path: PathBuf = scan.root.to_path_buf();
    if path
        .components()
        .all(|part| matches!(part, std::path::Component::RootDir))
    {
        return Err(ScanRootError::RootWithoutComponent);
    }
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| ScanRootError::Stale("the scan root is not readable"))?;
    let object: FileObjectEvidence = object_of(&metadata)
        .filter(|_| metadata.is_dir())
        .ok_or(ScanRootError::Stale("the scan root is not a directory"))?;
    if object != scan.volume.root_object {
        return Err(ScanRootError::Stale(
            "the scan root is a different directory than at the scan",
        ));
    }
    // The volume identity is read again, so a volume that was mounted again
    // has its current mount generation.
    let volume: VolumeIdentity = volume::volume_at(&path)
        .map(|mounted| mounted.identity)
        .map_err(|_| ScanRootError::VolumeIdentity)?;
    Ok(ScanRoot {
        root_id: root_id_of(&scan.root, object, &volume).ok_or(ScanRootError::Identity)?,
        path: scan.root.clone(),
        object,
        volume,
    })
}

/// An entry of the scan record that is not a candidate now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaleEntry {
    /// The path of the entry.
    pub path: LosslessPath,
    /// `absent`, `changed_since_scan`, `outside_scan_root`,
    /// `incomplete_coverage`, `type_not_supported`, or `not_readable`.
    pub reason: &'static str,
}

/// The candidates of a selection and the entries that are not candidates.
#[derive(Debug, Clone)]
pub struct EntrySelection {
    /// The entries of the plan, in the sequence of the scan record.
    pub entries: Vec<CleanupEntry>,
    /// The named entries that are not candidates now.
    pub stale: Vec<StaleEntry>,
}

/// The paths of the entries that the scan record names, in the sequence
/// of [`select_entries`]: the largest directories, then the largest files.
pub fn recorded_paths(scan: &ScanResult) -> impl Iterator<Item = &LosslessPath> {
    scan.largest_directories
        .iter()
        .map(|directory| &directory.path)
        .chain(bundle_free_files(scan).map(|file| &file.path))
}

fn bundle_free_files(scan: &ScanResult) -> impl Iterator<Item = &LargeFile> {
    scan.largest_files.iter().filter(|file| {
        file.entries.is_none()
            || !scan
                .largest_directories
                .iter()
                .any(|directory| directory.path == file.path)
    })
}

/// The type of a file object that a plan can bind.
fn object_type_of(metadata: &std::fs::Metadata) -> Option<FileObjectType> {
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        Some(FileObjectType::Directory)
    } else if file_type.is_file() {
        Some(FileObjectType::RegularFile)
    } else if file_type.is_symlink() {
        Some(FileObjectType::SymbolicLink)
    } else {
        None
    }
}

/// The entry relative to the scan root, whose path with a last `/` is
/// `prefix`. `None` for a path that is not below the root.
fn relative_entry(path: &LosslessPath, prefix: &[u8]) -> Option<LosslessPath> {
    path.as_bytes()
        .strip_prefix(prefix)
        .filter(|relative| !relative.is_empty())
        .and_then(|relative| LosslessPath::from_bytes(relative.to_vec()).ok())
}

/// One recorded entry of a scan.
struct Recorded<'a> {
    path: &'a LosslessPath,
    object: FileObjectEvidence,
    logical: Bytes,
    allocated: Bytes,
    complete: bool,
    modified: Option<WallTime>,
    links: Option<u64>,
    /// The number of entries below a directory.
    entries: Option<EntryCount>,
}

impl Recorded<'_> {
    fn matches(&self, metadata: &std::fs::Metadata, started: Option<WallTime>) -> bool {
        let (Some(started), Some(modified)) = (started, self.modified) else {
            return false;
        };
        object_of(metadata) == Some(self.object)
            && metadata.is_dir() == self.entries.is_some()
            && (metadata.mtime(), metadata.mtime_nsec())
                == (
                    modified.unix_seconds(),
                    i64::from(modified.subsecond_nanoseconds()),
                )
            && (metadata.ctime(), metadata.ctime_nsec())
                <= (
                    started.unix_seconds(),
                    i64::from(started.subsecond_nanoseconds()),
                )
            && self.links.is_none_or(|links| {
                links == metadata.nlink()
                    && metadata.len() == self.logical.get()
                    && metadata.blocks().checked_mul(512) == Some(self.allocated.get())
            })
    }
}

/// The entries that the scan record names, in the sequence of
/// [`recorded_paths`].
fn recorded(scan: &ScanResult) -> impl Iterator<Item = Recorded<'_>> {
    scan.largest_directories
        .iter()
        .map(|directory| Recorded {
            path: &directory.path,
            object: directory.object,
            logical: directory.logical_bytes,
            allocated: directory.allocated_bytes,
            entries: Some(directory.entries),
            modified: directory.modified,
            links: None,
            complete: directory.coverage == svalnir_core::observation::Coverage::Complete,
        })
        .chain(bundle_free_files(scan).map(|file| Recorded {
            path: &file.path,
            object: file.object,
            logical: file.logical_bytes,
            allocated: file.allocated_bytes,
            entries: file.entries,
            modified: file.modified,
            links: file.entries.is_none().then_some(file.link_count.get()),
            complete: file.entries.is_none()
                || scan.coverage == svalnir_core::observation::Coverage::Complete,
        }))
}

/// The inputs of [`select_entries`].
#[derive(Debug, Clone, Copy)]
pub struct SelectionInputs<'a> {
    /// The cleanup root of the scan.
    pub root: &'a ScanRoot,
    /// `true` for the `permanent` mode, `false` for the `trash` mode.
    pub permanent: bool,
    /// The text from which the target and step identities are made.
    pub plan_text: &'a str,
    /// The home directory, with no symbolic link.
    pub home: Option<&'a Path>,
    /// The state directory of Svalnir, with no symbolic link. With `None`,
    /// an entry that no other rule protects has an unknown protection.
    pub state_directory: Option<&'a Path>,
    /// The entries that the user named, as paths of the scan record. With
    /// `None`, each recorded entry is a candidate.
    pub named: Option<&'a BTreeSet<LosslessPath>>,
}

/// Makes the candidates of a plan from the entries that the scan record
/// names, or only from those of `inputs.named`. Each entry is measured
/// again with `lstat`; an entry that is absent or is a different object
/// than at the scan is not a candidate. A move to Trash has no reclaim
/// estimate: it reclaims nothing.
///
/// # Errors
///
/// Returns [`ScanRootError::Identity`] when no target or step identity can
/// be made.
pub fn select_entries(
    scan: &ScanResult,
    inputs: &SelectionInputs<'_>,
) -> Result<EntrySelection, ScanRootError> {
    let root: &ScanRoot = inputs.root;
    let locations: ProtectedLocations = ProtectedLocations::from_resolved(
        inputs.home.map(Path::to_path_buf),
        inputs.state_directory.map(Path::to_path_buf),
    );
    let mut prefix: Vec<u8> = scan.root.as_bytes().to_vec();
    if prefix.last() != Some(&b'/') {
        prefix.push(b'/');
    }
    let mut selection = EntrySelection {
        entries: Vec::new(),
        stale: Vec::new(),
    };
    for (index, entry) in recorded(scan).enumerate() {
        if inputs
            .named
            .is_some_and(|named| !named.contains(entry.path))
        {
            continue;
        }
        let mut stale = |reason: &'static str| {
            selection.stale.push(StaleEntry {
                path: entry.path.clone(),
                reason,
            });
        };
        // The scan root itself is the cleanup root; it is never a target.
        if entry.path == &scan.root {
            continue;
        }
        let Some(relative) = relative_entry(entry.path, &prefix) else {
            stale("outside_scan_root");
            continue;
        };
        if !entry.complete {
            stale("incomplete_coverage");
            continue;
        }
        let path: PathBuf = entry.path.to_path_buf();
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                stale("absent");
                continue;
            }
            Err(_) => {
                stale("not_readable");
                continue;
            }
        };
        if !entry.matches(&metadata, scan.started.wall) {
            stale("changed_since_scan");
            continue;
        }
        let Some(object_type) = object_type_of(&metadata) else {
            stale("type_not_supported");
            continue;
        };
        let work_bytes: Bytes = entry.logical.max(entry.allocated);
        let below: Option<u64> = entry.entries.map(EntryCount::get);
        let items: EntryCount = EntryCount::new(below.map_or(1, |count| count.saturating_add(1)));
        let identity = |kind: char| format!("{}-{kind}{index:04}", inputs.plan_text);
        selection.entries.push(CleanupEntry {
            target_id: TargetId::new(identity('t')).map_err(|_| ScanRootError::Identity)?,
            step_id: StepId::new(identity('s')).map_err(|_| ScanRootError::Identity)?,
            path: entry.path.clone(),
            root_id: root.root_id.clone(),
            root_path: root.path.clone(),
            root_object: root.object,
            relative_entry: relative,
            volume_id: root.volume.volume_id.clone(),
            mount_id: root.volume.mount_id.clone(),
            object_type,
            owner: Some(Uid::new(metadata.uid())),
            object: Some(entry.object),
            // The entry was measured again above, so this is the number of
            // names of the object that the plan binds.
            link_count: Some(EntryCount::new(metadata.nlink())),
            charge: Some(WorkCharge::new(work_bytes, items)),
            estimate: SizeEstimate {
                logical_bytes: Some(entry.logical),
                allocated_bytes: Some(entry.allocated),
                // A move to Trash reclaims nothing. For a permanent removal
                // the allocated size is the estimate; shared storage can
                // make the reclaimed size smaller.
                estimated_reclaimable_bytes: inputs.permanent.then_some(entry.allocated),
            },
            hard_protection: locations.of_entry(&path),
            resolved_paths: crate::protection::resolved_forms(&path),
            rule: None,
            repositories: Vec::new(),
        });
    }
    Ok(selection)
}

/// The inputs of the plan builder of a scan selection.
#[derive(Debug, Clone, Copy)]
pub struct ScanPlanInputs<'a> {
    /// The identity of the plan.
    pub plan_id: &'a PlanId,
    /// The principal of the client that makes the plan.
    pub principal: &'a Principal,
    /// The revision in effect.
    pub policy_revision: &'a PolicyRevisionId,
    /// The configuration of the revision in effect.
    pub config: &'a ValidatedConfig,
    /// The clock of the plan.
    pub clock: &'a EvaluationClock,
    /// The wall-clock time of the plan.
    pub created_wall: WallTime,
    /// The home directory, with no symbolic link.
    pub home: Option<&'a LosslessPath>,
    /// `true` for the `permanent` mode, `false` for the `trash` mode.
    pub permanent: bool,
    /// The entries of [`select_entries`].
    pub entries: &'a [CleanupEntry],
    /// The selection preset, when the user named one.
    pub preset: Option<&'a SelectionPreset>,
}

/// Builds the sealed plan of a scan selection with the plan builder of the
/// core. Nothing is recorded.
///
/// # Errors
///
/// Returns the error of the plan builder.
pub fn build_scan_plan(
    inputs: &ScanPlanInputs<'_>,
    started: Option<WallTime>,
) -> Result<PlanOutcome, PlanBuildError> {
    let mode = ModeSelection::Scanned {
        permanent: inputs.permanent,
        started: started.ok_or(PlanBuildError::ScanChanged)?,
        measure: crate::executor::fs::scanned_tree_digest,
    };
    build(inputs, mode, None)
}

/// Builds the sealed `trash` plan of copies of duplicate groups with the
/// plan builder of the core ([`build_duplicate_plan`]), with the kept copy
/// of each target sealed. `inputs.permanent` must be `false`. Nothing is
/// recorded.
///
/// # Errors
///
/// Returns the error of the plan builder.
pub fn build_duplicate_scan_plan(
    inputs: &ScanPlanInputs<'_>,
    selection: &DuplicateSelection<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    if inputs.permanent {
        return Err(PlanBuildError::Plan(
            svalnir_core::action::PlanError::Binding,
        ));
    }
    build(inputs, ModeSelection::DuplicateTrash, Some(selection))
}

fn build(
    inputs: &ScanPlanInputs<'_>,
    mode: ModeSelection<'_>,
    duplicates: Option<&DuplicateSelection<'_>>,
) -> Result<PlanOutcome, PlanBuildError> {
    let lifetime: Nanoseconds =
        manual_plan_lifetime(inputs.config).ok_or(PlanBuildError::Lifetime)?;
    let context = PlanContext {
        plan_id: inputs.plan_id.clone(),
        principal: inputs.principal.clone(),
        authority: AuthorityBinding {
            policy_revision: inputs.policy_revision.clone(),
            action_grants: Vec::new(),
            privilege_grant: None,
        },
        clock: inputs.clock,
        created_wall: inputs.created_wall,
        lifetime,
        protections: inputs.config.protections(),
        home_directory: inputs.home,
    };
    let request = CleanupRequest {
        mode,
        entries: inputs.entries,
        preset: inputs.preset,
        limits: CleanupLimits {
            plan: WorkCharge::new(
                Bytes::new(PLAN_WORK_BYTES),
                EntryCount::new(PLAN_WORK_ITEMS),
            ),
            batch: WorkCharge::new(Bytes::new(PLAN_WORK_BYTES), BATCH_WORK_ITEMS),
            execution_deadline: super::EXECUTION_DEADLINE,
            verification_window: super::VERIFICATION_WINDOW,
        },
    };
    match duplicates {
        None => build_cleanup_plan(&context, &request),
        Some(selection) => build_duplicate_plan(&context, &request, selection),
    }
}

/// Why a plan of named entries is refused: a protection covers a named
/// entry, or its protection is not known. Nothing is recorded before this
/// check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionRefusal {
    /// A hard protection covers a named entry (`target_protected`).
    HardProtected,
    /// A path of `[protections].excluded_paths` covers a named entry
    /// (`target_protected`).
    ExcludedPath,
    /// The protection of a named entry is not known
    /// (`target_protection_unknown`).
    Unknown,
}

impl ProtectionRefusal {
    /// The stable error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::HardProtected | Self::ExcludedPath => "target_protected",
            Self::Unknown => "target_protection_unknown",
        }
    }
}

/// The refusal of `outcome`, when a protection covers a named entry or the
/// protection of one is not known.
#[must_use]
pub fn protection_refusal(outcome: &PlanOutcome) -> Option<ProtectionRefusal> {
    let reasons = || {
        outcome
            .preview
            .omitted
            .iter()
            .flat_map(|omission| omission.reasons.iter())
    };
    if reasons().any(|reason| *reason == OmissionReason::HardProtected) {
        return Some(ProtectionRefusal::HardProtected);
    }
    if reasons().any(|reason| *reason == OmissionReason::ExcludedPath) {
        return Some(ProtectionRefusal::ExcludedPath);
    }
    reasons()
        .any(|reason| {
            matches!(
                reason,
                OmissionReason::ProtectionUnknown | OmissionReason::HomeDirectoryUnknown
            )
        })
        .then_some(ProtectionRefusal::Unknown)
}

/// A selected entry of a manual plan that holds a Git repository, or that
/// the check for one could not examine completely. The plan does not
/// refuse it: the user selected the entry (`docs/CLEANUP_RULES.md`
/// section 6, "Repositories in a unit").
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepositoryWarning {
    /// The selected entry.
    pub entry: LosslessPath,
    /// `nested_repository`, or the reason that the check is not complete.
    pub code: &'static str,
    /// The repository, or the directory that the check could not read,
    /// relative to the entry, when the code has one.
    pub path: Option<LosslessPath>,
}

/// The largest number of selected entries that are examined for a
/// repository.
pub const MAX_REPOSITORY_CHECKS: usize = 256;

/// The repository warnings of the directory targets of a manual plan. The
/// check is a read-only walk of each selected directory.
#[must_use]
pub fn repository_warnings(explanation: &PlanExplanation) -> Vec<RepositoryWarning> {
    let entries = explanation
        .targets
        .iter()
        .filter_map(|target| match target {
            TargetExplanation::File {
                path: Some(path), ..
            } => Some(path),
            _ => None,
        });
    repository_refusals(entries.take(MAX_REPOSITORY_CHECKS))
}

/// The entries of `entries` that are a directory with a Git repository, or
/// a directory that the repository check could not examine in full, each
/// with the reason. The check is a read-only walk of each directory.
pub fn repository_refusals<'a>(
    entries: impl Iterator<Item = &'a LosslessPath>,
) -> Vec<RepositoryWarning> {
    use crate::rules::git::GitToolProblem;
    use crate::rules::nested_git::{self, DetectionLimits, Verdict};
    let limits: DetectionLimits = DetectionLimits {
        max_duration: std::time::Duration::from_secs(10),
        ..DetectionLimits::default()
    };
    let mut warnings: Vec<RepositoryWarning> = Vec::new();
    for entry in entries {
        let path: PathBuf = entry.to_path_buf();
        if !std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            continue;
        }
        // The walk opens a path with no symbolic link; the warning is
        // advice, so the resolved path of the entry is walked.
        let verdict: Verdict = match std::fs::canonicalize(&path) {
            Ok(resolved) => nested_git::check_unit(
                &resolved,
                None,
                Err(GitToolProblem::NotInstalled),
                &limits,
                None,
            ),
            Err(_) => Verdict::Refused(nested_git::RepositoryRefusal {
                reason: nested_git::RefusalReason::UnitUnavailable,
                path: None,
            }),
        };
        if let Verdict::Refused(refusal) = verdict {
            warnings.push(RepositoryWarning {
                entry: entry.clone(),
                code: refusal.reason.as_str(),
                path: refusal
                    .path
                    .and_then(|path| LosslessPath::from_path(&path).ok()),
            });
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use svalnir_core::file::LosslessPath;
    use svalnir_core::id::ScanId;

    use super::{ScanRootError, scan_root};
    use crate::scan::{
        CancellationToken, NoObserver, ScanLimits, ScanRequest, ScanResult, WallScanClock, run_scan,
    };

    #[test]
    fn a_bundle_without_its_directory_row_requires_complete_scan_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        std::fs::create_dir(path.join("Machine.utm")).unwrap();
        std::fs::write(path.join("Machine.utm/disk.img"), b"contents").unwrap();
        let mut scan = run_scan(
            &ScanRequest {
                scan_id: ScanId::new("bundle_scan").unwrap(),
                root: LosslessPath::from_path(&path).unwrap(),
                limits: ScanLimits::default(),
                volume: None,
                categories: None,
                consent: None,
                deferred: Vec::new(),
            },
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        let root = scan_root(&scan).unwrap();
        scan.largest_directories.clear();
        let inputs = super::SelectionInputs {
            root: &root,
            permanent: false,
            plan_text: "plan_bundle",
            home: Some(&path),
            state_directory: None,
            named: None,
        };
        let complete = super::select_entries(&scan, &inputs).unwrap();
        assert_eq!(complete.entries.len(), 1);
        assert_eq!(
            complete.entries[0].path.to_path_buf(),
            path.join("Machine.utm")
        );
        scan.coverage = svalnir_core::observation::Coverage::Partial;
        let partial = super::select_entries(&scan, &inputs).unwrap();
        assert_eq!(partial.entries.len(), 0);
        assert_eq!(partial.stale[0].reason, "incomplete_coverage");
    }

    #[test]
    fn incomplete_directories_cannot_enter_a_scan_plan() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        std::fs::create_dir(path.join("folder")).unwrap();
        std::fs::write(path.join("folder/data"), b"data").unwrap();
        std::fs::write(path.join("file"), b"kept").unwrap();
        let request = ScanRequest {
            scan_id: ScanId::new("partial_scan").unwrap(),
            root: LosslessPath::from_path(&path).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        };
        let mut scan = run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        let root = scan_root(&scan).unwrap();
        scan.coverage = svalnir_core::observation::Coverage::Partial;
        scan.largest_directories[0].coverage = scan.coverage.clone();
        for permanent in [true, false] {
            let result = super::select_entries(
                &scan,
                &super::SelectionInputs {
                    root: &root,
                    permanent,
                    plan_text: "plan_partial",
                    home: Some(&path),
                    state_directory: None,
                    named: None,
                },
            )
            .unwrap();
            assert_eq!(result.stale.len(), 1);
            assert_eq!(result.stale[0].reason, "incomplete_coverage");
            assert_eq!(result.entries.len(), 2);
        }
    }

    /// The path `/` is not an approved root of the plan rule and of the
    /// executor, so a scan of it gives no cleanup root, before anything is
    /// read.
    #[test]
    fn the_path_of_the_file_system_root_is_refused_as_a_cleanup_root() {
        let directory = tempfile::tempdir().unwrap();
        let request = ScanRequest {
            scan_id: ScanId::new("scan_root_test").unwrap(),
            root: LosslessPath::from_path(directory.path()).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        };
        let mut result: ScanResult = run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        assert!(scan_root(&result).is_ok());
        result.root = LosslessPath::from_bytes(b"/".to_vec()).unwrap();
        assert_eq!(
            scan_root(&result).err(),
            Some(ScanRootError::RootWithoutComponent)
        );
    }
}
