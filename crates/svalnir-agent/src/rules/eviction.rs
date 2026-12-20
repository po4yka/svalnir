//! The discovery of the reviewed rules for an eviction.
//!
//! Owning specifications: `docs/CLEANUP_RULES.md` sections 4, 6, 8, and
//! 11, and `docs/INTERFACES.md` section 4. The `discover` function of a
//! rule examines one bound root. This module does the work around it, one
//! time for the agent and for a client:
//!
//! 1. It resolves the approved roots of each rule declaration against the
//!    home directory and the state directory of the user, and binds each
//!    root that exists to its object, its volume, and its mount generation
//!    ([`resolve_roots`]). No root comes from user input.
//! 2. It makes the evidence that a rule takes from its caller: the process
//!    inventory of `xcode.inactive-derived-data` with its observation time
//!    ([`xcode_evidence`]).
//! 3. It runs each discovery under one set of bounds and one cancellation
//!    flag, in the full mode or for known candidates only.
//! 4. It gives the candidates of all rules to the overlap resolution of
//!    the registry.
//! 5. It makes the use check of `docs/CLEANUP_RULES.md` section 6 for each
//!    candidate, with one process inventory whose scope is the bound
//!    roots ([`super::in_use`]). A unit that a process of the user uses, or
//!    whose use is not known, is a skipped unit with the reason
//!    `unit_in_use` or `unit_use_unknown`.
//! 6. It applies the catalog of protected file locations to each candidate
//!    and sets the three eligibility predicates that a rule leaves
//!    `unknown` (3, 9, and 10).
//!
//! A discovery reads the filesystem and the process table. It changes
//! nothing.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use svalnir_core::action::{AdmittedRepository, WorkCharge};
use svalnir_core::config::{UserLayout, ValidatedConfig};
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
use svalnir_core::id::{RootId, RuleId, StepId, TargetId, VolumeId};
use svalnir_core::plan::{CleanupEntry, RuleEvidence, SizeEstimate};
use svalnir_core::policy::{ForegroundStatus, ProtectionFact};
use svalnir_core::process::{Pid, ProcessIdentity, Uid};
use svalnir_core::quantity::EntryCount;
use svalnir_core::rule::{
    ApprovedRoot as DeclaredRoot, CandidateEligibility, Fact, RootBase, Rule, RuleCandidate,
    RuleCandidateRecord, RuleMode, RuleRef, RuleRegistry,
};
use svalnir_core::time::{MonotonicNanos, WallTime};
use svalnir_core::volume::VolumeIdentity;

use super::caches::{CacheLocationEntry, cache_locations};
use super::clear::{self, ClearDiscoveryInput, ClearRootEntry, ClearRule, ProducerEvidence};
use super::expired_temporary::{EXPIRED_TEMPORARY_RULE_ID, TemporaryEvidence, UseLeases};
use super::in_use::{UnitScope, UnitUse, inventory_of, uses_of};
use super::model::{
    DiscoveredCandidate, Discovery, DiscoveryCompletion, DiscoveryControl, DiscoveryError,
    DiscoveryLimits, DiscoveryMode, DiscoveryScope, RootBinding, SkipReason, SkippedUnit,
};
use super::overlap::{OverlapConflict, OverlapResolution};
use super::projects::{
    AgentsRead, BuildProcesses, PROJECT_EVIDENCE_EXPIRY, PROJECT_RULE_ID, ProjectDiscoveryInput,
    ProjectRequest, RecheckInput, SearchRootReport, UnitRecheck, examined_for,
    inventory as project_inventory, recheck_unit,
};
use super::registry::ReviewedRules;
use super::xcode::{
    ProducerProcesses, XCODE_DERIVED_DATA_RULE_ID, XCODE_ORPHAN_LAYOUT, XcodeEvidence,
};
use crate::executor::fs::{ApprovedRoot, ApprovedRoots};
use crate::platform::process::{
    NO_CURRENT_NAME, PathInventory, ProcessSource, QueryFailure, RawVnode, RunningApplication,
    refused_process_passes_platform_gate,
};
use crate::platform::volume::volume_at;
use crate::protection::ProtectedLocations;
use crate::scan::{CancellationToken, FullDiskAccess, ScanClock};

/// The user and the locations of one discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryHost {
    /// The user that the discovery acts for.
    pub principal: Uid,
    /// The home directory and the state directory, with their symbolic
    /// links resolved.
    pub locations: ProtectedLocations,
    /// The exclusions of the user configuration, as absolute paths.
    pub user_exclusions: Vec<PathBuf>,
    /// The configured cache locations of `[cleanup.caches]`, which add a
    /// root to a clear rule.
    pub cache_locations: Vec<CacheLocationEntry>,
    /// The directory that the absolute default roots of a clear rule (the
    /// Ruby of Homebrew) are below: `/` on a host, a directory of a fixture
    /// in a test.
    pub system_root: PathBuf,
    /// The state of Full Disk Access of the process. A root in a location
    /// that macOS guards is examined only with `granted`.
    pub full_disk_access: FullDiskAccess,
}

/// The stable reason of a root in a location that macOS guards when the
/// process does not have Full Disk Access (`docs/CLEANUP_RULES.md`
/// section 4).
pub(crate) const ACCESS_NOT_GRANTED: &str = "access_not_granted";

/// The state of Full Disk Access of a discovery host. A test build has
/// `unknown`, so that no test probes the protected locations of the host;
/// a test that examines a guarded root sets the state.
fn host_full_disk_access() -> FullDiskAccess {
    if cfg!(any(test, feature = "test-support")) {
        FullDiskAccess::Unknown
    } else {
        crate::capability::full_disk_access()
    }
}

/// Whether the path `path` is in a location that macOS guards below
/// `home` ([`svalnir_core::rule::is_guarded_home_path`]) while `access`
/// does not open such a location. A path outside the home directory is
/// not guarded.
#[must_use]
pub(crate) fn access_refused(path: &Path, home: Option<&Path>, access: FullDiskAccess) -> bool {
    if access.opens_gated_areas() {
        return false;
    }
    home.and_then(|home| path.strip_prefix(home).ok())
        .is_some_and(|relative| {
            svalnir_core::rule::is_guarded_home_path(relative.as_os_str().as_encoded_bytes())
        })
}

/// The folders of the home directory that macOS opens to a process only
/// with the consent of the user or with Full Disk Access, and that
/// [`svalnir_core::rule::GUARDED_HOME_LOCATIONS`] does not have, because a
/// scan opens them as `[scan].guarded_folders` chooses
/// (`docs/RESOURCE_MODEL.md` section 8). A plan of the request queue with
/// a target in one of them is refused ([`in_guarded_location`]).
pub(crate) const CONSENT_FOLDERS: [&str; 3] = ["Desktop", "Documents", "Downloads"];

/// Whether the path `path` is in a location that macOS guards below `home`
/// for a process with no Full Disk Access, compared by the text of the path
/// and by the identity of each directory above it.
///
/// [`access_refused`] compares the text of the path with the text of the
/// home directory. A path with a different spelling of the same directory
/// (a different case on a volume that ignores case, or the firmlink form
/// below `/System/Volumes/Data`) does not have the home directory as its
/// prefix. This function also compares the device and the inode of each
/// directory above the path with the guarded locations that exist below
/// `home`, so a different spelling of a guarded location is still guarded.
/// A name below `Pictures` that is not ASCII is treated as a photo library.
///
/// The folders of [`CONSENT_FOLDERS`] are guarded too: macOS asks the user
/// for each of them, and Full Disk Access opens them (owner decision of
/// 2026-12-04).
///
/// # Errors
///
/// The error of a metadata read of a guarded location or of a directory
/// above the path that failed for a reason other than its absence. The
/// caller treats it as guarded.
pub(crate) fn in_guarded_location(path: &Path, home: &Path) -> std::io::Result<bool> {
    if access_refused(path, Some(home), FullDiskAccess::NotGranted) {
        return Ok(true);
    }
    if let Ok(relative) = path.strip_prefix(home)
        && let Some(std::path::Component::Normal(first)) = relative.components().next()
        && CONSENT_FOLDERS.iter().any(|folder| {
            first
                .as_encoded_bytes()
                .eq_ignore_ascii_case(folder.as_bytes())
        })
    {
        return Ok(true);
    }
    let mut fixed: Vec<(u64, u64)> = Vec::new();
    for folder in CONSENT_FOLDERS {
        if let Some(identity) = directory_identity(&home.join(folder))? {
            fixed.push(identity);
        }
    }
    let mut wildcards: Vec<((u64, u64), &[u8])> = Vec::new();
    for location in svalnir_core::rule::GUARDED_HOME_LOCATIONS {
        match location.rsplit_once('/') {
            Some((parent, last)) if last.starts_with('*') => {
                if let Some(identity) = directory_identity(&home.join(parent))? {
                    wildcards.push((identity, &last.as_bytes()[1..]));
                }
            }
            _ => {
                if let Some(identity) = directory_identity(&home.join(location))? {
                    fixed.push(identity);
                }
            }
        }
    }
    for ancestor in path.ancestors() {
        let Some(identity) = directory_identity(ancestor)? else {
            continue;
        };
        if fixed.contains(&identity) {
            return Ok(true);
        }
        let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name()) else {
            continue;
        };
        let name: &[u8] = name.as_encoded_bytes();
        for (parent_identity, extension) in &wildcards {
            let matches: bool = !name.is_ascii()
                || (name.len() > extension.len()
                    && name
                        .get(name.len() - extension.len()..)
                        .is_some_and(|tail| tail.eq_ignore_ascii_case(extension)));
            if matches && directory_identity(parent)? == Some(*parent_identity) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The device and the inode of the object at `path`, with no symbolic link
/// followed. `None` when the object does not exist.
fn directory_identity(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The directory that the absolute default roots of a clear rule are
/// below. A test build has a directory that does not exist, so that no
/// test of a client discovers a root of the host outside its fixture home
/// directory (the Ruby of Homebrew); a test that examines such a root sets
/// [`DiscoveryHost::system_root`] to a directory of its fixture.
fn host_system_root() -> PathBuf {
    if cfg!(any(test, feature = "test-support")) {
        PathBuf::from("/nonexistent-svalnir-system-root")
    } else {
        PathBuf::from("/")
    }
}

impl DiscoveryHost {
    /// The host of a manual discovery: the paths of
    /// `[protections].excluded_paths` are the exclusions.
    #[must_use]
    pub fn manual(principal: Uid, locations: ProtectedLocations, config: &ValidatedConfig) -> Self {
        let user_exclusions: Vec<PathBuf> = expand(
            locations.home_directory(),
            config.protections().excluded_paths.iter(),
        );
        let cache_locations: Vec<CacheLocationEntry> =
            cache_locations(config, locations.home_directory());
        Self {
            principal,
            locations,
            user_exclusions,
            cache_locations,
            system_root: host_system_root(),
            full_disk_access: host_full_disk_access(),
        }
    }

    /// The host of an automatic discovery: the paths of
    /// `[protections].excluded_paths` and of `[disk_guard.exclusions].paths`
    /// are the exclusions.
    #[must_use]
    pub fn automatic(
        principal: Uid,
        locations: ProtectedLocations,
        config: &ValidatedConfig,
    ) -> Self {
        let user_exclusions: Vec<PathBuf> = expand(
            locations.home_directory(),
            config
                .protections()
                .excluded_paths
                .iter()
                .chain(&config.disk_guard().exclusions.paths),
        );
        let cache_locations: Vec<CacheLocationEntry> =
            cache_locations(config, locations.home_directory());
        Self {
            principal,
            locations,
            user_exclusions,
            cache_locations,
            system_root: host_system_root(),
            full_disk_access: host_full_disk_access(),
        }
    }
}

/// The absolute form of each configuration path. A path that needs a home
/// directory that is not known has no absolute form here; the plan builder
/// then leaves each entry out (`home_directory_unknown`).
fn expand<'a>(
    home: Option<&Path>,
    paths: impl Iterator<Item = &'a svalnir_core::config::ConfigPath>,
) -> Vec<PathBuf> {
    let Some(home) = home else {
        return Vec::new();
    };
    paths.filter_map(|path| path.expand(home).ok()).collect()
}

/// One approved root of a rule declaration that exists on the host, with
/// its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundRoot {
    /// The binding that a discovery takes.
    pub binding: RootBinding,
    /// The device and the inode of the root directory.
    pub object: FileObjectEvidence,
    /// The volume of the root.
    pub volume: VolumeIdentity,
}

impl BoundRoot {
    /// The root record of the filesystem executor.
    ///
    /// # Errors
    ///
    /// Returns [`RootProblem::NotRepresentable`] when the path is not a
    /// lossless path.
    pub fn approved(&self) -> Result<ApprovedRoot, RootProblem> {
        Ok(ApprovedRoot {
            root_id: self.binding.root_id.clone(),
            path: LosslessPath::from_path(&self.binding.path)
                .map_err(|_| RootProblem::NotRepresentable)?,
            object: self.object,
            volume_id: self.binding.volume_id.clone(),
            mount_id: self.binding.mount_id.clone(),
        })
    }
}

/// The reason an approved root of a declaration has no binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootProblem {
    /// The directory does not exist. The rule then has no data at this
    /// root; that is not an error.
    Absent,
    /// The home directory or the state directory of the user is not known.
    BaseUnknown,
    /// The object at the path is not a directory. A symbolic link is not a
    /// directory.
    NotDirectory,
    /// The object cannot be read.
    NotReadable,
    /// The volume of the root has no identity that a plan can bind.
    VolumeIdentityUnavailable,
    /// A value of the root does not fit its type.
    NotRepresentable,
    /// The root is in a location that macOS guards, and the process does
    /// not have Full Disk Access (`docs/CLEANUP_RULES.md` section 4). The
    /// root was not opened.
    AccessNotGranted,
}

impl RootProblem {
    /// The stable name of the problem.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "root_absent",
            Self::BaseUnknown => "root_base_unknown",
            Self::NotDirectory => "root_not_directory",
            Self::NotReadable => "root_not_readable",
            Self::VolumeIdentityUnavailable => "volume_identity_unavailable",
            Self::NotRepresentable => "root_not_representable",
            Self::AccessNotGranted => ACCESS_NOT_GRANTED,
        }
    }
}

/// The identity of a cleanup root: a digest of its path, its device and
/// inode, its volume, and its mount generation.
///
/// The sealed plan binds this identity, the root path, and the root object
/// of each target. A root record with a different path or a different
/// object has a different identity.
#[must_use]
pub fn root_id_of(
    path: &LosslessPath,
    object: FileObjectEvidence,
    volume: &VolumeIdentity,
) -> Option<RootId> {
    let digest = svalnir_core::digest::ContentDigest::of_json(&(
        path,
        object,
        &volume.volume_id,
        &volume.mount_id,
    ))
    .ok()?;
    let text: &str = digest.as_str();
    RootId::new(format!(
        "root-{}",
        text.strip_prefix("sha256:").unwrap_or(text)
    ))
    .ok()
}

/// Binds the directory at `path` as a root: its object, its volume, and
/// its mount generation as they are now.
///
/// # Errors
///
/// Returns a [`RootProblem`].
pub fn bind_root(path: &Path) -> Result<BoundRoot, RootProblem> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            RootProblem::Absent
        } else {
            RootProblem::NotReadable
        }
    })?;
    if !metadata.is_dir() {
        return Err(RootProblem::NotDirectory);
    }
    let object: FileObjectEvidence = FileObjectEvidence {
        device: DeviceNumber::new(
            i32::try_from(metadata.dev()).map_err(|_| RootProblem::NotRepresentable)?,
        ),
        inode: InodeNumber::new(metadata.ino()),
    };
    let volume: VolumeIdentity = volume_at(path)
        .map(|mounted| mounted.identity)
        .map_err(|_| RootProblem::VolumeIdentityUnavailable)?;
    let lossless: LosslessPath =
        LosslessPath::from_path(path).map_err(|_| RootProblem::NotRepresentable)?;
    let root_id: RootId =
        root_id_of(&lossless, object, &volume).ok_or(RootProblem::NotRepresentable)?;
    Ok(BoundRoot {
        binding: RootBinding {
            root_id,
            path: path.to_path_buf(),
            volume_id: volume.volume_id.clone(),
            mount_id: volume.mount_id.clone(),
            device: object.device,
        },
        object,
        volume,
    })
}

/// The path of one approved root of a declaration on this host.
///
/// A root is relative to the home directory of the user or to the state
/// directory of Svalnir. For a root of the base `producer_configuration`,
/// the discovery for an eviction reads no configuration of the producer
/// (the inspection of a cache rule does, [`super::caches::resolve`]): the
/// path is the
/// default location below the home directory, which the declaration gives
/// as a discovery hint. A producer that is configured for a different
/// location has no root here, and the rule finds nothing for it. A root of
/// the base `user_selected` or `producer_installation` has no path here.
fn declared_path(root: &DeclaredRoot, locations: &ProtectedLocations) -> Option<PathBuf> {
    let base: &Path = match root.base {
        RootBase::UserHome | RootBase::ProducerConfiguration => locations.home_directory()?,
        RootBase::SvalnirState => locations.state_directory()?,
        // A root in a project that the user selects has no fixed path, and
        // the discovery for an eviction has no selected project. A base
        // that this build does not know gives no path.
        RootBase::UserSelected | RootBase::ProducerInstallation | RootBase::Unrecognized(_) => {
            return None;
        }
    };
    Some(base.join(root.relative.to_path_buf()))
}

/// Resolves and binds each approved root of `rule` on this host.
///
/// The result has one item for each root of the declaration, in the
/// sequence of the declaration.
#[must_use]
pub fn resolve_roots(
    rule: &Rule,
    locations: &ProtectedLocations,
) -> Vec<Result<BoundRoot, RootProblem>> {
    rule.roots
        .iter()
        .map(|root| resolve_root(root, locations))
        .collect()
}

/// Resolves and binds one approved root on this host.
fn resolve_root(
    root: &DeclaredRoot,
    locations: &ProtectedLocations,
) -> Result<BoundRoot, RootProblem> {
    let path: PathBuf = declared_path(root, locations).ok_or(RootProblem::BaseUnknown)?;
    bind_root(&path)
}

/// The approved roots of this process for an automatic operation: each
/// root of each rule revision of `registry` that permits automatic
/// eviction for a layout and that `approved` names, as it is on the host
/// now.
///
/// A root that is absent or that cannot be bound is not in the set, so an
/// automatic operation has no place to act there. Two rules with one root
/// give one record.
#[must_use]
pub fn automatic_roots(
    registry: &dyn RuleRegistry,
    approved: &[RuleId],
    locations: &ProtectedLocations,
) -> ApprovedRoots {
    let mut roots: Vec<ApprovedRoot> = Vec::new();
    for rule in registry.rules() {
        // The rule of the project directories and the clear rules are for
        // a manual eviction only, whatever their lifecycle state.
        let permits: bool = rule.reference.id.as_str() != PROJECT_RULE_ID
            && !clear::is_clear_rule(rule.reference.id.as_str())
            && approved.contains(&rule.reference.id)
            && rule
                .layouts
                .iter()
                .any(|layout| layout.permits(&RuleMode::AutomaticEviction));
        if !permits {
            continue;
        }
        // A root that macOS guards is not in the set: the agent binds no
        // such root without a probe of Full Disk Access, so no metadata of
        // it is read (`docs/CLEANUP_RULES.md` section 4).
        let open = rule
            .roots
            .iter()
            .filter(|root| !root.needs_full_disk_access());
        for bound in open.filter_map(|root| resolve_root(root, locations).ok()) {
            let Ok(root) = bound.approved() else {
                continue;
            };
            if !roots.iter().any(|known| known.root_id == root.root_id) {
                roots.push(root);
            }
        }
    }
    // The set has a bound on its size. A registry with more roots than the
    // bound is a defect of the build; no root is then approved.
    ApprovedRoots::new(roots).unwrap_or_default()
}

/// The process evidence of `xcode.inactive-derived-data`: whether a
/// process of the producer runs for `principal`, and the monotonic time of
/// the inventory.
///
/// The inventory reads the process table one time. It is complete only
/// when each process of the user gave its executable path, or, for an
/// executable with no current name (`ENOENT`), the path of its text image.
/// A process that exited during the reading is not a process of the
/// inventory. A query
/// that failed for a different cause makes the inventory not complete, and
/// the evidence is then [`ProducerProcesses::Unknown`]: a process whose
/// executable is not known can be a process of the producer.
///
/// The observation time is the time before the first query, so the
/// evidence is never newer than its time says.
///
/// For a denied identity query, the owner query decides: a process of a
/// different user is out of the scope, and a process of the user is out
/// of the inventory only when it passes the platform gate of
/// `docs/CLEANUP_RULES.md` section 6. Each other such process makes the
/// evidence [`ProducerProcesses::Unknown`].
pub fn xcode_evidence<S: ProcessSource>(source: &S, principal: Uid) -> XcodeEvidence {
    let (observed_at, names) = executable_names(source, principal);
    XcodeEvidence {
        producer_processes: names.map_or(ProducerProcesses::Unknown, |names| {
            ProducerProcesses::from_complete_inventory(names.iter().map(String::as_str))
        }),
        observed_at,
    }
}

/// Whether a process of `principal` runs an executable whose file name is
/// in `names`, from one complete inventory of the process table, as
/// [`xcode_evidence`] reads it. A name that ends with `*` matches each
/// file name with the text before it as a prefix. An inventory that is not
/// complete, or that has no process, gives [`ProducerProcesses::Unknown`].
pub fn producer_processes<S: ProcessSource>(
    source: &S,
    principal: Uid,
    names: &[&str],
) -> ProducerProcesses {
    let (_, found) = executable_names(source, principal);
    match found {
        None => ProducerProcesses::Unknown,
        Some(found) if found.is_empty() => ProducerProcesses::Unknown,
        Some(found) => {
            if found.iter().any(|name| matches_any(name, names)) {
                ProducerProcesses::Running
            } else {
                ProducerProcesses::NotRunning
            }
        }
    }
}

/// Whether the file name `name` is one of `names`, with a trailing `*` as
/// a prefix match.
fn matches_any(name: &str, names: &[&str]) -> bool {
    names.iter().any(|wanted| match wanted.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == *wanted,
    })
}

/// The file names of the executables of the processes of `principal`, with
/// the time before the first query. `None` when the inventory is not
/// complete; see [`xcode_evidence`].
fn executable_names<S: ProcessSource>(
    source: &S,
    principal: Uid,
) -> (MonotonicNanos, Option<Vec<String>>) {
    let unknown = |observed_at: MonotonicNanos| (observed_at, None);
    let Ok(observed_at) = source.monotonic_now() else {
        return unknown(MonotonicNanos::new(0));
    };
    let Ok(pids) = source.list_pids() else {
        return unknown(observed_at);
    };
    let mut names: Vec<String> = Vec::new();
    for pid in pids {
        let pid: Pid = pid;
        let info = match source.process_info(pid) {
            Ok(info) => info,
            // A process that exited is not a process of the inventory. A
            // denied identity query is a process of a different user.
            Err(QueryFailure::Gone) => continue,
            // A denied identity query: the owner query decides. A process
            // of a different user is out of the scope; a process of the
            // user is out of the inventory only through the platform gate
            // (`docs/CLEANUP_RULES.md` sections 6 and 11).
            Err(failure @ (QueryFailure::PermissionDenied | QueryFailure::AccessDenied)) => {
                match source.process_owner(pid) {
                    Ok((effective, real)) if effective != principal && real != principal => {}
                    Err(QueryFailure::Gone) => {}
                    _ if failure == QueryFailure::PermissionDenied
                        && refused_process_passes_platform_gate(source, pid) => {}
                    _ => return unknown(observed_at),
                }
                continue;
            }
            Err(_) => return unknown(observed_at),
        };
        if info.zombie || (info.effective_uid != principal && info.real_uid != principal) {
            continue;
        }
        let path: LosslessPath = match source.executable_path(pid) {
            Ok(path) => path,
            Err(QueryFailure::Gone) => continue,
            // The file of the executable was removed or replaced after the
            // process started. Its name is the last component of the path
            // that the kernel gives for the text image of the process; a
            // text image with no path, or that cannot be read, makes the
            // inventory not complete (owner decision of 2026-12-01,
            // `docs/CLEANUP_RULES.md` sections 6 and 11).
            Err(NO_CURRENT_NAME) => match source.text_image(pid) {
                Ok(RawVnode {
                    path: Some(path), ..
                }) => path,
                Err(QueryFailure::Gone) => continue,
                Ok(_) | Err(_) => return unknown(observed_at),
            },
            Err(_) => return unknown(observed_at),
        };
        let name: &[u8] = path
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default();
        names.push(String::from_utf8_lossy(name).into_owned());
    }
    (observed_at, Some(names))
}

/// What a discovery needs from its environment beside the filesystem: the
/// clock and the process evidence. The two are on one monotonic timeline.
pub trait DiscoveryEnvironment: ScanClock {
    /// The process evidence of `xcode.inactive-derived-data`, read now.
    fn xcode_evidence(&self, principal: Uid) -> XcodeEvidence;

    /// The foreground status of the target with the processes `processes`,
    /// read now from the running applications of Launch Services:
    /// `Foreground` when a process is the registered process of the active
    /// application, `Background` when no process is and a process is the
    /// registered process of a running application that is not active, and
    /// `Unknown` otherwise, as for a candidate of the memory guard. The
    /// default knows no running application.
    fn foreground(&self, processes: &[ProcessIdentity]) -> ForegroundStatus {
        let _ = processes;
        ForegroundStatus::Unknown
    }

    /// The path-use inventory of the processes of `principal`, read now,
    /// with the paths in `scopes` only (`docs/CLEANUP_RULES.md` section 6).
    fn path_uses(&self, principal: Uid, scopes: &[UnitScope]) -> PathInventory;

    /// The use of the unit at `path` by a process of `principal`, read now.
    ///
    /// The coordinator asks this immediately before each step of an
    /// eviction, after the producer activity. Only
    /// [`UnitUse::NotInUse`] permits the step.
    fn unit_use(&self, principal: Uid, path: &Path) -> UnitUse {
        let scope: UnitScope = UnitScope::new(path);
        uses_of(
            &self.path_uses(principal, std::slice::from_ref(&scope)),
            &scope,
        )
    }

    /// The activity of the producer of `rule` for `principal`, read now.
    ///
    /// The coordinator asks this immediately before each step of an
    /// eviction (`docs/ACTION_CONTRACTS.md` section 7): a producer that
    /// became active after the plan was made inhibits the step. The
    /// evidence is the one that the discovery of the rule takes from its
    /// caller:
    ///
    /// - `xcode.inactive-derived-data`: the process inventory.
    /// - A clear rule ([`super::clear`]): the process inventory, for the
    ///   executable names of the producer of the rule
    ///   ([`DiscoveryEnvironment::producer_processes`]).
    /// - A rule with an owner operation ([`super::producers`]): the
    ///   process inventory, for the executable names of the producer of the
    ///   rule ([`DiscoveryEnvironment::producer_processes`]).
    /// - `svalnir.expired-temporary`: the use leases, which this build
    ///   does not record, so the activity is not known.
    /// - A rule that this build does not know: not known.
    ///
    /// `git.linked-worktree` has no producer of the rule as a whole: the
    /// coordinator makes the check of the rule before each step of its
    /// plan. Its activity is thus `Inactive`.
    ///
    /// `project.dependency-directory` has no producer of the rule as a
    /// whole: its producer evidence is the build processes of the project of
    /// each unit, which [`DiscoveryEnvironment::unit_recheck`] reads for the
    /// unit of the step. The activity of the rule is thus `Inactive`, and
    /// the recheck decides.
    fn producer_activity(&self, rule: &RuleId, principal: Uid) -> ProducerActivity {
        // `git.linked-worktree` has no producer process of the rule as a
        // whole: the use check of the directory and the check of the rule
        // before each step decide (`docs/CLEANUP_RULES.md` section 12).
        if rule.as_str() == PROJECT_RULE_ID || rule.as_str() == super::worktrees::WORKTREE_RULE_ID {
            return ProducerActivity::Inactive;
        }
        let names = clear::process_names(rule.as_str())
            .or_else(|| super::producers::producer_process_names(rule.as_str()));
        if let Some(names) = names {
            return match self.producer_processes(principal, names) {
                ProducerProcesses::NotRunning => ProducerActivity::Inactive,
                ProducerProcesses::Running => ProducerActivity::Active,
                ProducerProcesses::Unknown => ProducerActivity::Unknown,
            };
        }
        if rule.as_str() != XCODE_DERIVED_DATA_RULE_ID {
            return ProducerActivity::Unknown;
        }
        match self.xcode_evidence(principal).producer_processes {
            ProducerProcesses::NotRunning => ProducerActivity::Inactive,
            ProducerProcesses::Running => ProducerActivity::Active,
            ProducerProcesses::Unknown => ProducerActivity::Unknown,
        }
    }

    /// Whether a process of `principal` runs an executable of `names` now
    /// ([`producer_processes`]). An environment with no process evidence
    /// gives [`ProducerProcesses::Unknown`], which inhibits the step.
    fn producer_processes(&self, _principal: Uid, _names: &[&str]) -> ProducerProcesses {
        ProducerProcesses::Unknown
    }

    /// The build processes of `principal`, read now, for
    /// `project.dependency-directory`. An environment with no process
    /// evidence gives an inventory that is not complete, which refuses each
    /// unit of the rule.
    fn build_processes(&self, _principal: Uid) -> BuildProcesses {
        BuildProcesses {
            processes: Vec::new(),
            incomplete: Some("no_process_evidence"),
            observed_at: None,
        }
    }

    /// The checks of the unit at `path` below the approved root `root`,
    /// made again immediately before each step of an eviction, after the
    /// use check (`docs/ACTION_CONTRACTS.md` section 7).
    ///
    /// For `project.dependency-directory`, the unit must still have the
    /// layout `layout` that the sealed plan binds, with its project marker
    /// and its inner marker, no entry at a protected path of the layout,
    /// and no build process of the user in its project ([`recheck_unit`]).
    /// The layouts of the configuration in effect are `user_layouts`. The
    /// Paseo listing `agents`, read now from the configuration in effect,
    /// refuses a unit whose project root has a running agent.
    ///
    /// For a clear rule, the unit must still be a child of the root that
    /// the rule does not keep, with the form of the rule, and with no file
    /// of a refused name below it ([`clear::recheck_unit`]). A rule
    /// with no such check gives [`UnitRecheck::Passed`], unless the plan
    /// lists admitted repositories: then it gives `repository_changed`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the sealed list of admitted repositories is one more input of the same check"
    )]
    fn unit_recheck(
        &self,
        principal: Uid,
        rule: &RuleRef,
        layout: Option<&str>,
        root: &Path,
        path: &Path,
        user_layouts: &[UserLayout],
        agents: &dyn AgentsRead,
        admitted: &[AdmittedRepository],
    ) -> UnitRecheck {
        if let Some(spec) = clear::spec_of(rule.id.as_str()) {
            return clear::recheck_unit(spec, principal, root, path, admitted);
        }
        if rule.id.as_str() == XCODE_DERIVED_DATA_RULE_ID && layout == Some(XCODE_ORPHAN_LAYOUT) {
            return super::xcode::recheck_orphan(principal, root, path, admitted);
        }
        if rule.id.as_str() == XCODE_DERIVED_DATA_RULE_ID && admitted.is_empty() {
            return UnitRecheck::Unknown("unit_recheck_unavailable");
        }
        if rule.id.as_str() != PROJECT_RULE_ID {
            // No other rule or layout runs the check of the admitted
            // repositories, so a plan that lists one cannot be right: it
            // would let the executor admit a Git object that no check
            // examined.
            return if admitted.is_empty() {
                UnitRecheck::Passed
            } else {
                UnitRecheck::Refused(super::nested_git::REPOSITORY_CHANGED_CODE)
            };
        }
        let Some(layout) = layout else {
            return UnitRecheck::Unknown("unit_layout_unknown");
        };
        let processes: BuildProcesses = self.build_processes(principal);
        // The layouts with the evidence of an own ignore file ask Git again.
        let git: Option<super::git::GitTool> = super::git::GitTool::locate().ok();
        recheck_unit(&RecheckInput {
            principal,
            layout,
            root,
            unit: path,
            user_layouts,
            processes: &processes,
            now: self.now().monotonic_ns,
            expiry: PROJECT_EVIDENCE_EXPIRY,
            git: git.as_ref(),
            admitted,
            agents,
        })
    }
}

/// The environment of a discovery, shared between threads.
pub type SharedEnvironment = std::sync::Arc<dyn DiscoveryEnvironment + Send + Sync>;

/// The environment of the running system: the clocks and the process
/// table of a [`ProcessSource`].
#[derive(Debug, Clone, Copy)]
pub struct SourceEnvironment<S>(pub S);

impl<S: ProcessSource + Sync> ScanClock for SourceEnvironment<S> {
    fn now(&self) -> crate::scan::ScanTimestamp {
        crate::scan::ScanTimestamp {
            wall: self.0.wall_now().ok(),
            monotonic_ns: self.0.monotonic_now().ok(),
        }
    }
}

impl<S: ProcessSource + Sync> DiscoveryEnvironment for SourceEnvironment<S> {
    fn xcode_evidence(&self, principal: Uid) -> XcodeEvidence {
        xcode_evidence(&self.0, principal)
    }

    fn foreground(&self, processes: &[ProcessIdentity]) -> ForegroundStatus {
        let Ok(applications) = self.0.running_applications() else {
            return ForegroundStatus::Unknown;
        };
        foreground_of(&applications, processes)
    }

    fn path_uses(&self, principal: Uid, scopes: &[UnitScope]) -> PathInventory {
        inventory_of(&self.0, principal, scopes)
    }

    fn producer_processes(&self, principal: Uid, names: &[&str]) -> ProducerProcesses {
        producer_processes(&self.0, principal, names)
    }

    fn build_processes(&self, principal: Uid) -> BuildProcesses {
        #[cfg(target_os = "macos")]
        let (query, owner) = (
            crate::rules::native::working_directory,
            crate::rules::native::process_owner,
        );
        #[cfg(not(target_os = "macos"))]
        let (query, owner) = (
            |_: Pid| -> Result<PathBuf, QueryFailure> { Err(QueryFailure::Unsupported) },
            |_: Pid| -> Result<(Uid, Uid), QueryFailure> { Err(QueryFailure::Unsupported) },
        );
        project_inventory(&self.0, principal, query, owner)
    }
}

/// The foreground status of the target with the processes `processes`
/// among the running applications `applications`
/// ([`DiscoveryEnvironment::foreground`]).
#[must_use]
pub fn foreground_of(
    applications: &[RunningApplication],
    processes: &[ProcessIdentity],
) -> ForegroundStatus {
    let registered = |active: bool| {
        applications.iter().any(|application| {
            !application.terminated
                && application.active == active
                && processes
                    .iter()
                    .any(|process| process.pid == application.pid)
        })
    };
    if registered(true) {
        ForegroundStatus::Foreground
    } else if registered(false) {
        ForegroundStatus::Background
    } else {
        ForegroundStatus::Unknown
    }
}

/// Whether the producer of the data of a rule is active now, as the
/// evidence of the caller shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProducerActivity {
    /// Current evidence shows no activity of the producer.
    Inactive,
    /// The producer is active.
    Active,
    /// The evidence does not show whether the producer is active.
    Unknown,
}

/// The request of one discovery for an eviction.
#[derive(Clone, Copy)]
pub struct EvictionRequest<'a> {
    /// The user and the locations.
    pub host: &'a DiscoveryHost,
    /// The mode that a rule must permit for one of its layouts:
    /// [`RuleMode::ManualEviction`] or [`RuleMode::AutomaticEviction`]. A
    /// rule that does not permit it is not examined.
    pub purpose: &'a RuleMode,
    /// When given, only these rules are examined.
    pub rules: Option<&'a [RuleId]>,
    /// When given, only a root on one of these volumes is examined.
    pub volumes: Option<&'a [VolumeId]>,
    /// When given, the discovery uses known candidates only
    /// ([`DiscoveryMode::KnownCandidatesOnly`]): it lists no directory and
    /// measures no tree, and a root with no known candidate is not opened.
    /// This is the only form for a resource emergency.
    pub known: Option<&'a [DiscoveredCandidate]>,
    /// The bounds of the discovery of each root.
    pub limits: DiscoveryLimits,
    /// The flag that stops the discovery from a different thread.
    pub cancel: &'a CancellationToken,
    /// The roots and the sources of `project.dependency-directory`, for a
    /// manual eviction. The rule has no root in its declaration, so with
    /// `None` it is not examined. It is never examined for an automatic
    /// eviction or for known candidates.
    pub projects: Option<&'a ProjectRequest<'a>>,
}

impl std::fmt::Debug for EvictionRequest<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvictionRequest")
            .field("purpose", &self.purpose)
            .field("known", &self.known.map(<[DiscoveredCandidate]>::len))
            .finish_non_exhaustive()
    }
}

/// What the discovery found at one root of one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootReport {
    /// The rule revision.
    pub rule: RuleRef,
    /// The path of the root, when it was resolved.
    pub path: Option<PathBuf>,
    /// The result.
    pub result: RootResult,
}

/// The result of the discovery of one root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootResult {
    /// The discovery ran. The skipped units and the counts are here; the
    /// candidates are in [`EvictionDiscovery::candidates`].
    Examined {
        /// How the discovery ended.
        completion: DiscoveryCompletion,
        /// The units that are not candidates.
        skipped: Vec<SkippedUnit>,
        /// The number of skipped units that are not in `skipped`.
        skipped_omitted: u64,
    },
    /// The root has no binding.
    NotBound(RootProblem),
    /// The root is on a volume that the request does not name.
    OtherVolume,
    /// The request is for known candidates, and none is known at the root.
    NothingKnown,
    /// The discovery refused the root. The name is a stable name of the
    /// refusal; it has no path.
    Refused(&'static str),
}

/// One candidate of a discovery for an eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionCandidate {
    /// The candidate as the rule found it, for a later discovery of known
    /// candidates.
    pub discovered: DiscoveredCandidate,
    /// The candidate with the fact of the catalog of protected file
    /// locations and with the three predicates of admission.
    pub candidate: RuleCandidate,
}

impl EvictionCandidate {
    /// The size estimates of the candidate. The estimate of the reclaimed
    /// bytes is the allocated size; shared storage can make the reclaimed
    /// size smaller, down to zero.
    #[must_use]
    pub const fn estimate(&self) -> SizeEstimate {
        let measurement = &self.discovered.measurement;
        SizeEstimate {
            logical_bytes: Some(measurement.logical_bytes),
            allocated_bytes: Some(measurement.allocated_bytes),
            estimated_reclaimable_bytes: Some(measurement.estimate.bytes),
        }
    }

    /// The work charge of the candidate.
    #[must_use]
    pub const fn charge(&self) -> WorkCharge {
        self.discovered.measurement.charge
    }

    /// The entry of the candidate for the plan builder.
    #[must_use]
    pub fn cleanup_entry(&self, target_id: TargetId, step_id: StepId) -> CleanupEntry {
        let discovered: &DiscoveredCandidate = &self.discovered;
        let policy = &self.candidate.candidate;
        CleanupEntry {
            target_id,
            step_id,
            path: policy.path.clone(),
            root_id: discovered.root.root_id.clone(),
            root_path: discovered.root.path.clone(),
            root_object: discovered.root.object,
            relative_entry: discovered.evidence.relative_entry.clone(),
            volume_id: discovered.root.volume_id.clone(),
            mount_id: discovered.root.mount_id.clone(),
            object_type: discovered.evidence.object_type.clone(),
            owner: Some(discovered.evidence.owner),
            object: Some(discovered.evidence.object),
            link_count: Some(EntryCount::new(discovered.evidence.link_count)),
            charge: Some(self.charge()),
            estimate: self.estimate(),
            hard_protection: policy.facts.hard_protection,
            // The root of a rule has no symbolic link in its path, and the
            // rule follows none below it, so the path has no other form.
            resolved_paths: Vec::new(),
            rule: Some(RuleEvidence::of(
                &self.candidate,
                discovered.tree_digest.clone(),
            )),
            repositories: discovered.repositories.clone(),
        }
    }
}

/// The result of one discovery for an eviction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EvictionDiscovery {
    /// True when each root that exists was examined, each discovery
    /// examined each unit of its root or each known candidate, and the
    /// overlap resolution ran. A root that is absent has no unit. A result that
    /// is not complete supports no automatic plan.
    pub complete: bool,
    /// The candidates that no overlap conflict rejected.
    pub candidates: Vec<EvictionCandidate>,
    /// What the discovery found at each root of each rule that it
    /// examined.
    pub roots: Vec<RootReport>,
    /// The overlap conflicts.
    pub conflicts: Vec<OverlapConflict>,
    /// The binding of each root that a discovery examined, with its
    /// volume. A client records it with the plan of its candidates.
    pub bound_roots: Vec<BoundRoot>,
    /// The report of each root of `project.dependency-directory`, with its
    /// kind and its source, when the request examined the rule.
    pub project_roots: Vec<SearchRootReport>,
}

/// The result of a bound root of the clear rule `clear` that the discovery
/// does not examine: a root on a volume that the request does not name, or
/// a root with no marker of its producer, which is not bound as its cache
/// (`clear_root_unmarked`).
fn clear_root_refusal(
    clear: &ClearRule,
    request: &EvictionRequest<'_>,
    bound: &BoundRoot,
) -> Option<RootResult> {
    if request
        .volumes
        .is_some_and(|volumes| !volumes.contains(&bound.binding.volume_id))
    {
        return Some(RootResult::OtherVolume);
    }
    (!clear::has_marker(clear.spec().marker, &bound.binding.path))
        .then_some(RootResult::Refused("clear_root_unmarked"))
}

/// A stable name of a discovery refusal, with no path.
pub(super) const fn refusal_name(error: &DiscoveryError) -> &'static str {
    match error {
        DiscoveryError::LimitTooLarge { .. } => "limit_too_large",
        DiscoveryError::RootPath => "root_path_not_plain",
        DiscoveryError::RootUnavailable(_) => "root_not_readable",
        DiscoveryError::RootNotDirectory => "root_not_directory",
        DiscoveryError::RootOwner => "root_owner",
        DiscoveryError::RootDevice => "root_device",
        DiscoveryError::RootNotLocal => "root_not_local",
        DiscoveryError::RootLocalityUnknown => "root_locality_unknown",
        DiscoveryError::RootNotClassified => "root_not_classified",
        DiscoveryError::RootOverlapsProtected => "root_overlaps_protected",
        DiscoveryError::RootChanged => "root_changed",
        DiscoveryError::KnownCandidate => "known_candidate_mismatch",
        DiscoveryError::TooManyKnownCandidates => "too_many_known_candidates",
        DiscoveryError::Internal(_) => "rule_defect",
        DiscoveryError::Unsupported => "unsupported_platform",
    }
}

/// The use check of the candidates of one discovery: one inventory for
/// all candidates, with the bound roots as its scope, read after the walk
/// of the roots. A unit that is in use, or whose use is not known, is
/// added to the report of its root and is not kept.
fn use_check(
    result: &mut EvictionDiscovery,
    candidates: Vec<DiscoveredCandidate>,
    principal: Uid,
    environment: &dyn DiscoveryEnvironment,
) -> Vec<DiscoveredCandidate> {
    if candidates.is_empty() {
        return candidates;
    }
    let scopes: Vec<UnitScope> = result
        .bound_roots
        .iter()
        .map(|bound| UnitScope::new(&bound.binding.path))
        .collect();
    let inventory: PathInventory = environment.path_uses(principal, &scopes);
    let mut kept: Vec<DiscoveredCandidate> = Vec::new();
    for discovered in candidates {
        let scope: UnitScope = UnitScope::new(&discovered.candidate.candidate.path.to_path_buf());
        match use_skip(&uses_of(&inventory, &scope)) {
            None => kept.push(discovered),
            Some(reason) => {
                if !skip_in_report(&mut result.roots, &discovered, reason) {
                    // A unit with no root report is not shown.
                    result.complete = false;
                }
            }
        }
    }
    kept
}

/// The skip reason of the result of the use check, or `None` when it
/// permits the unit.
const fn use_skip(found: &UnitUse) -> Option<SkipReason> {
    match found {
        UnitUse::NotInUse => None,
        UnitUse::InUse { .. } => Some(SkipReason::UnitInUse),
        UnitUse::Unknown { .. } => Some(SkipReason::UnitUseUnknown),
    }
}

/// Adds `discovered` as a skipped unit with `reason` to the report of its
/// root. Predicate 6 is `not_satisfied` for a use and `unknown` for an
/// unknown use. Returns false when the root has no report that was
/// examined.
fn skip_in_report(
    roots: &mut [RootReport],
    discovered: &DiscoveredCandidate,
    reason: SkipReason,
) -> bool {
    let record = &discovered.candidate;
    let root_path: PathBuf = discovered.root.path.to_path_buf();
    let report: Option<&mut RootReport> = roots.iter_mut().find(|report| {
        report.rule == record.rule && report.path.as_deref() == Some(root_path.as_path())
    });
    let Some(RootReport {
        result: RootResult::Examined { skipped, .. },
        ..
    }) = report
    else {
        return false;
    };
    skipped.push(SkippedUnit {
        relative_entry: discovered.evidence.relative_entry.clone(),
        layout: Some(record.layout.clone()),
        reasons: vec![reason],
        eligibility: CandidateEligibility {
            protocols_valid: if reason == SkipReason::UnitInUse {
                Fact::NotSatisfied
            } else {
                Fact::Unknown
            },
            ..record.eligibility.clone()
        },
        evidence: Some(discovered.evidence.clone()),
        repository_marker: None,
    });
    true
}

/// The candidate with the fact of the catalog and the three predicates of
/// admission.
///
/// - Predicate 3 (authorized scope) is `satisfied` when the catalog of
///   protected file locations gives `not_protected` for the unit. The
///   caller examines only a rule that the request selects, under a root of
///   its declaration. A protected unit gives `not_satisfied`, and an
///   unknown protection gives `unknown`.
/// - Predicate 9 (resources) is `satisfied`: the discovery read the root
///   and the mount table. The coordinator reserves the budget, takes the
///   leases, and records the admission before a step, and refuses the plan
///   when one of them is not available.
/// - Predicate 10 (fresh check) is `satisfied`: this call examined the
///   identity, the records, and the activity of the unit. The executor
///   examines the object again before its step.
fn with_admission(
    rule: &Rule,
    discovered: &DiscoveredCandidate,
    locations: &ProtectedLocations,
) -> Option<RuleCandidate> {
    let mut record: RuleCandidateRecord = discovered.candidate.clone().into_inner();
    let path: PathBuf = record.candidate.path.to_path_buf();
    // The rule compared the unit with the protected paths that the scope
    // names. The catalog adds the locations that no scope names.
    let protection: ProtectionFact = match (
        record.candidate.facts.hard_protection,
        locations.of_text(&path),
    ) {
        (ProtectionFact::NotProtected, catalog) => catalog,
        (other, _) => other,
    };
    record.candidate.facts.hard_protection = protection;
    record.eligibility = CandidateEligibility {
        within_authorized_scope: match protection {
            ProtectionFact::NotProtected => Fact::Satisfied,
            ProtectionFact::Protected => Fact::NotSatisfied,
            ProtectionFact::Unknown => Fact::Unknown,
        },
        resources_available: Fact::Satisfied,
        fresh_check: Fact::Satisfied,
        ..record.eligibility
    };
    RuleCandidate::new(rule, record).ok()
}

impl ReviewedRules {
    /// Runs the discovery of each rule that `request` selects and that
    /// permits the purpose of the request, and gives the candidates with
    /// the facts of admission.
    ///
    /// The function never fails as a whole: a root that cannot be bound,
    /// and a discovery that refuses its root, are in
    /// [`EvictionDiscovery::roots`], and that rule has no candidate.
    pub fn discover_for_eviction(
        &self,
        request: &EvictionRequest<'_>,
        environment: &dyn DiscoveryEnvironment,
    ) -> EvictionDiscovery {
        self.discover_selected(request, environment, false)
    }

    pub(crate) fn inspect_generated(
        &self,
        rule: &Rule,
        host: &DiscoveryHost,
        environment: &dyn DiscoveryEnvironment,
        cancel: &CancellationToken,
    ) -> EvictionDiscovery {
        self.discover_selected(
            &EvictionRequest {
                host,
                purpose: &RuleMode::ManualEviction,
                rules: Some(std::slice::from_ref(&rule.reference.id)),
                volumes: None,
                known: None,
                limits: DiscoveryLimits::default(),
                cancel,
                projects: None,
            },
            environment,
            true,
        )
    }

    fn discover_selected(
        &self,
        request: &EvictionRequest<'_>,
        environment: &dyn DiscoveryEnvironment,
        inspection: bool,
    ) -> EvictionDiscovery {
        let host: &DiscoveryHost = request.host;
        let protected: Vec<PathBuf> = host
            .locations
            .state_directory()
            .map(Path::to_path_buf)
            .into_iter()
            .collect();
        let mut result: EvictionDiscovery = EvictionDiscovery {
            complete: true,
            ..EvictionDiscovery::default()
        };
        // With no state directory, the hard exclusion of the control-plane
        // state has no path, so no rule is examined.
        if protected.is_empty() {
            result.complete = false;
            return result;
        }
        let mut found: Vec<DiscoveredCandidate> = Vec::new();
        for rule in self.rules() {
            let selected: bool = request
                .rules
                .is_none_or(|rules| rules.contains(&rule.reference.id))
                && if inspection {
                    matches!(
                        rule.reference.id.as_str(),
                        XCODE_DERIVED_DATA_RULE_ID | EXPIRED_TEMPORARY_RULE_ID
                    )
                } else {
                    rule.layouts
                        .iter()
                        .any(|layout| layout.permits(request.purpose))
                };
            if !selected {
                continue;
            }
            if let Some(clear) = self.clear().get(rule.reference.id.as_str()) {
                // A clear rule is examined for a manual eviction only, and
                // never for known candidates (an automatic operation).
                if examined_for(request.purpose) && request.known.is_none() {
                    found.extend(Self::examine_clear(
                        clear,
                        request,
                        &protected,
                        environment,
                        &mut result,
                    ));
                }
                continue;
            }
            if rule.reference.id.as_str() == PROJECT_RULE_ID {
                // The rule of the project directories is examined for a
                // manual eviction only, with the roots of the request, and
                // never for known candidates (an automatic operation).
                if examined_for(request.purpose) && request.known.is_none() {
                    found.extend(self.examine_projects(
                        rule,
                        request,
                        &protected,
                        environment,
                        &mut result,
                    ));
                }
                continue;
            }
            for declared in &rule.roots {
                // A root that macOS guards is not examined, and its metadata
                // is not read, without Full Disk Access
                // (`docs/CLEANUP_RULES.md` section 4).
                let bound: Result<BoundRoot, RootProblem> = if declared.needs_full_disk_access()
                    && !host.full_disk_access.opens_gated_areas()
                {
                    Err(RootProblem::AccessNotGranted)
                } else {
                    resolve_root(declared, &host.locations)
                };
                let (root_result, candidates) = match &bound {
                    Ok(bound) => self.examine_root(rule, bound, request, &protected, environment),
                    Err(problem) => (RootResult::NotBound(*problem), Vec::new()),
                };
                if let RootResult::Examined { completion, .. } = &root_result {
                    if *completion != DiscoveryCompletion::Finished {
                        result.complete = false;
                    }
                    result.bound_roots.extend(bound.ok());
                }
                // A root that exists and that was not examined can have
                // units that the result does not show.
                let not_examined: bool = match &root_result {
                    RootResult::Refused(_) => true,
                    RootResult::NotBound(problem) => *problem != RootProblem::Absent,
                    RootResult::Examined { .. }
                    | RootResult::OtherVolume
                    | RootResult::NothingKnown => false,
                };
                if not_examined {
                    result.complete = false;
                }
                found.extend(candidates);
                result.roots.push(RootReport {
                    rule: rule.reference.clone(),
                    path: declared_path(declared, &host.locations),
                    result: root_result,
                });
            }
        }
        self.conclude_discovery(result, found, host, environment)
    }

    /// The overlap resolution, the use check, and the facts of admission of
    /// the candidates `found` of one discovery.
    fn conclude_discovery(
        &self,
        mut result: EvictionDiscovery,
        found: Vec<DiscoveredCandidate>,
        host: &DiscoveryHost,
        environment: &dyn DiscoveryEnvironment,
    ) -> EvictionDiscovery {
        let Ok(OverlapResolution {
            candidates,
            conflicts,
            conflicts_omitted,
        }) = self.claim(found)
        else {
            // A candidate list that the registry does not accept gives no
            // candidate.
            result.complete = false;
            return result;
        };
        result.conflicts = conflicts;
        if conflicts_omitted > 0 {
            result.complete = false;
        }
        let candidates: Vec<DiscoveredCandidate> =
            use_check(&mut result, candidates, host.principal, environment);
        for discovered in candidates {
            let candidate: Option<RuleCandidate> = self
                .lookup(&discovered.candidate.rule)
                .ok()
                .and_then(|rule| with_admission(rule, &discovered, &host.locations));
            match candidate {
                Some(candidate) => result.candidates.push(EvictionCandidate {
                    discovered,
                    candidate,
                }),
                // A record that the foundation check rejects is a defect
                // of this module. The unit is then not a candidate.
                None => result.complete = false,
            }
        }
        result
    }

    /// The inspection of the clear rule `id` (`docs/CLEANUP_RULES.md`
    /// section 12, "Clear rules"): the discovery of each of its roots, with
    /// the use check and the facts of admission, whatever the lifecycle
    /// state of the rule. `None` when `id` is not a clear rule.
    ///
    /// The result is a report: it gives no authority, and a plan of a
    /// manual eviction runs [`ReviewedRules::discover_for_eviction`] again.
    #[must_use]
    pub fn inspect_clear(
        &self,
        id: &str,
        request: &EvictionRequest<'_>,
        environment: &dyn DiscoveryEnvironment,
    ) -> Option<(EvictionDiscovery, Vec<ClearRootEntry>)> {
        let clear: &ClearRule = self.clear().get(id)?;
        let mut result: EvictionDiscovery = EvictionDiscovery {
            complete: true,
            ..EvictionDiscovery::default()
        };
        let protected: Vec<PathBuf> = request
            .host
            .locations
            .state_directory()
            .map(Path::to_path_buf)
            .into_iter()
            .collect();
        let roots: Vec<ClearRootEntry> =
            request
                .host
                .locations
                .home_directory()
                .map_or_else(Vec::new, |home| {
                    let configured: Vec<PathBuf> = super::caches::locations_of(
                        &request.host.cache_locations,
                        clear.rule().reference.id.as_str(),
                    );
                    clear::resolve(clear.spec(), home, &request.host.system_root, &configured).0
                });
        if protected.is_empty() {
            result.complete = false;
            return Some((result, roots));
        }
        let found: Vec<DiscoveredCandidate> =
            Self::examine_clear(clear, request, &protected, environment, &mut result);
        Some((
            self.conclude_discovery(result, found, request.host, environment),
            roots,
        ))
    }

    /// The binding of the root `path` of the clear rule `clear`, after the
    /// checks of a configured location, of the binding, and of the root.
    /// A refusal adds the report of the root to `result` and gives `None`.
    fn bind_clear_root(
        clear: &ClearRule,
        request: &EvictionRequest<'_>,
        home: &Path,
        source: &clear::RootSource,
        path: &Path,
        result: &mut EvictionDiscovery,
    ) -> Option<BoundRoot> {
        let rule: &Rule = clear.rule();
        let mut refuse = |refused: RootResult, complete: bool| {
            if !complete {
                result.complete = false;
            }
            result.roots.push(RootReport {
                rule: rule.reference.clone(),
                path: Some(path.to_path_buf()),
                result: refused,
            });
            None
        };
        // A configured location has the checks of a location first.
        if matches!(source, clear::RootSource::Location) {
            let Ok(mounts) = crate::platform::volume::MountTable::read() else {
                return refuse(RootResult::Refused("root_locality_unknown"), false);
            };
            if let Some(code) =
                super::caches::location_refusal(path, home, &request.host.locations, &mounts)
            {
                return refuse(RootResult::Refused(code), false);
            }
        }
        let bound: BoundRoot = match bind_root(path) {
            Ok(bound) => bound,
            Err(problem) => {
                return refuse(
                    RootResult::NotBound(problem),
                    problem == RootProblem::Absent,
                );
            }
        };
        // A root outside the home directory (the Ruby of Homebrew, a
        // configured location) is also refused when a directory above it
        // permits a change by a user other than its owner.
        if let Some(code) = super::caches::ancestor_refusal(path, home) {
            return refuse(RootResult::Refused(code), false);
        }
        if let Some(refused) = clear_root_refusal(clear, request, &bound) {
            let complete: bool = refused == RootResult::OtherVolume;
            return refuse(refused, complete);
        }
        Some(bound)
    }

    /// The discovery of each root of the clear rule `clear`: the
    /// candidates. The report of each root is added to `result`.
    fn examine_clear(
        clear: &ClearRule,
        request: &EvictionRequest<'_>,
        protected: &[PathBuf],
        environment: &dyn DiscoveryEnvironment,
        result: &mut EvictionDiscovery,
    ) -> Vec<DiscoveredCandidate> {
        let rule: &Rule = clear.rule();
        let Some(home) = request.host.locations.home_directory() else {
            result.complete = false;
            result.roots.push(RootReport {
                rule: rule.reference.clone(),
                path: None,
                result: RootResult::NotBound(RootProblem::BaseUnknown),
            });
            return Vec::new();
        };
        let configured: Vec<PathBuf> =
            super::caches::locations_of(&request.host.cache_locations, rule.reference.id.as_str());
        let (roots, expanded) =
            clear::resolve(clear.spec(), home, &request.host.system_root, &configured);
        if !expanded {
            result.complete = false;
        }
        let mut found: Vec<DiscoveredCandidate> = Vec::new();
        for entry in roots {
            let Some(path) = entry.path else {
                result.complete = false;
                result.roots.push(RootReport {
                    rule: rule.reference.clone(),
                    path: None,
                    result: RootResult::Refused(entry.problem.unwrap_or("root_not_resolved")),
                });
                continue;
            };
            let Some(bound) =
                Self::bind_clear_root(clear, request, home, &entry.source, &path, result)
            else {
                continue;
            };
            let scope: DiscoveryScope<'_> = DiscoveryScope {
                root: &bound.binding,
                principal: request.host.principal,
                protected_paths: protected,
                user_exclusions: &request.host.user_exclusions,
            };
            let control: DiscoveryControl<'_> = DiscoveryControl {
                limits: request.limits,
                cancel: request.cancel,
                clock: environment,
            };
            // The inventory is read immediately before the discovery of the
            // root, so its age is the time of that discovery.
            let evidence: ProducerEvidence = ProducerEvidence {
                observed_at: environment.now().monotonic_ns,
                processes: environment
                    .producer_processes(request.host.principal, clear.spec().processes),
            };
            let discovered = clear.discover(&ClearDiscoveryInput {
                scope: &scope,
                control: &control,
                evidence,
                mounts: crate::platform::volume::MountTable::read,
            });
            let root_result: RootResult = match discovered {
                Ok(discovery) => {
                    if discovery.completion != DiscoveryCompletion::Finished {
                        result.complete = false;
                    }
                    found.extend(discovery.candidates);
                    result.bound_roots.push(bound);
                    RootResult::Examined {
                        completion: discovery.completion,
                        skipped: discovery.skipped,
                        skipped_omitted: discovery.skipped_omitted,
                    }
                }
                Err(error) => {
                    result.complete = false;
                    RootResult::Refused(refusal_name(&error))
                }
            };
            result.roots.push(RootReport {
                rule: rule.reference.clone(),
                path: Some(path),
                result: root_result,
            });
        }
        found
    }

    /// The discovery of `project.dependency-directory` with the roots of the
    /// request: the candidates. The report of each root is added to
    /// `result`.
    fn examine_projects(
        &self,
        rule: &Rule,
        request: &EvictionRequest<'_>,
        protected: &[PathBuf],
        environment: &dyn DiscoveryEnvironment,
        result: &mut EvictionDiscovery,
    ) -> Vec<DiscoveredCandidate> {
        let Some(projects) = request.projects else {
            // With no root, the rule has no place to look.
            result.complete = false;
            result.roots.push(RootReport {
                rule: rule.reference.clone(),
                path: None,
                result: RootResult::Refused("no_search_roots"),
            });
            return Vec::new();
        };
        let started = std::time::Instant::now();
        let observed_at = environment.now().wall;
        let (reports, roots) = self.projects().discover_roots(&ProjectDiscoveryInput {
            host: request.host,
            request: projects,
            protected,
            limits: request.limits,
            cancel: request.cancel,
            environment,
            mounts: crate::platform::volume::MountTable::read,
        });
        result.project_roots = reports;
        let mut found: Vec<DiscoveredCandidate> = Vec::new();
        for mut root in roots {
            if !root.candidates.is_empty()
                && let Err(reason) = seal_units(&mut root.candidates, observed_at, request, started)
            {
                root.result = RootResult::Refused(reason);
                root.candidates.clear();
                root.bound = None;
            }
            match &root.result {
                RootResult::Examined { completion, .. } => {
                    if *completion != DiscoveryCompletion::Finished {
                        result.complete = false;
                    }
                }
                RootResult::NotBound(RootProblem::Absent)
                | RootResult::OtherVolume
                | RootResult::NothingKnown => {}
                RootResult::NotBound(_) | RootResult::Refused(_) => result.complete = false,
            }
            result.bound_roots.extend(root.bound);
            found.extend(root.candidates);
            result.roots.push(RootReport {
                rule: rule.reference.clone(),
                path: root.path,
                result: root.result,
            });
        }
        found
    }

    /// The discovery of one bound root of one rule: the result for the
    /// report, and the candidates.
    fn examine_root(
        &self,
        rule: &Rule,
        bound: &BoundRoot,
        request: &EvictionRequest<'_>,
        protected: &[PathBuf],
        environment: &dyn DiscoveryEnvironment,
    ) -> (RootResult, Vec<DiscoveredCandidate>) {
        if request
            .volumes
            .is_some_and(|volumes| !volumes.contains(&bound.binding.volume_id))
        {
            return (RootResult::OtherVolume, Vec::new());
        }
        // The known candidates of this rule revision at this root. A
        // candidate of a root that was bound again (a different object or
        // mount generation) is not known at the new root.
        let known: Option<Vec<DiscoveredCandidate>> = request.known.map(|known| {
            known
                .iter()
                .filter(|candidate| {
                    candidate.candidate.rule == rule.reference
                        && candidate.root.root_id == bound.binding.root_id
                })
                .cloned()
                .collect()
        });
        if known.as_ref().is_some_and(Vec::is_empty) {
            return (RootResult::NothingKnown, Vec::new());
        }
        let mode: DiscoveryMode<'_> = known
            .as_deref()
            .map_or(DiscoveryMode::Full, DiscoveryMode::KnownCandidatesOnly);
        let scope: DiscoveryScope<'_> = DiscoveryScope {
            root: &bound.binding,
            principal: request.host.principal,
            protected_paths: protected,
            user_exclusions: &request.host.user_exclusions,
        };
        let control: DiscoveryControl<'_> = DiscoveryControl {
            limits: request.limits,
            cancel: request.cancel,
            clock: environment,
        };
        let started = std::time::Instant::now();
        match self.discover_one(rule, &scope, mode, &control, environment) {
            Ok(mut discovery) => {
                // The layout of an orphan project directory is for a manual
                // eviction only.
                if *request.purpose != RuleMode::ManualEviction {
                    let manual_only = |layout: &str| layout == XCODE_ORPHAN_LAYOUT;
                    discovery
                        .candidates
                        .retain(|candidate| !manual_only(&candidate.candidate.layout));
                    discovery.skipped.retain(|unit| {
                        unit.layout
                            .as_deref()
                            .is_none_or(|layout| !manual_only(layout))
                    });
                }
                if let Err(reason) = seal_units(
                    &mut discovery.candidates,
                    discovery.observed_at,
                    request,
                    started,
                ) {
                    return (RootResult::Refused(reason), Vec::new());
                }
                (
                    RootResult::Examined {
                        completion: discovery.completion,
                        skipped: discovery.skipped,
                        skipped_omitted: discovery.skipped_omitted,
                    },
                    discovery.candidates,
                )
            }
            Err(error) => (RootResult::Refused(refusal_name(&error)), Vec::new()),
        }
    }

    /// The discovery of one rule, with the evidence that the rule takes
    /// from its caller.
    fn discover_one(
        &self,
        rule: &Rule,
        scope: &DiscoveryScope<'_>,
        mode: DiscoveryMode<'_>,
        control: &DiscoveryControl<'_>,
        environment: &dyn DiscoveryEnvironment,
    ) -> Result<Discovery, DiscoveryError> {
        match rule.reference.id.as_str() {
            XCODE_DERIVED_DATA_RULE_ID => {
                // The inventory is read immediately before the discovery
                // of the root, so its age is the time of that discovery.
                let evidence: XcodeEvidence = environment.xcode_evidence(scope.principal);
                self.xcode_derived_data()
                    .discover(scope, evidence, mode, control)
            }
            EXPIRED_TEMPORARY_RULE_ID => {
                // This build has no producer of temporary items and no
                // record of their use leases. The lease state is thus not
                // known, and no item is a candidate that can be evicted.
                let evidence: TemporaryEvidence<'_> = TemporaryEvidence {
                    leases: UseLeases::Unknown,
                };
                self.expired_temporary()
                    .discover(scope, evidence, mode, control)
            }
            _ => Err(DiscoveryError::Unsupported),
        }
    }
}

fn seal_units(
    units: &mut [DiscoveredCandidate],
    observed_at: Option<WallTime>,
    request: &EvictionRequest<'_>,
    started: std::time::Instant,
) -> Result<(), &'static str> {
    let home = request
        .host
        .locations
        .home_directory()
        .and_then(|path| LosslessPath::from_path(path).ok());
    for unit in units {
        if !unit.permits(request.purpose)
            || !unit
                .candidate
                .rule
                .requires_eviction_digest(&unit.candidate.layout)
        {
            continue;
        }
        if request.cancel.is_cancelled() || started.elapsed() >= request.limits.max_duration {
            return Err("tree_digest_incomplete");
        }
        if request.known.is_none() {
            let observed = observed_at.ok_or("tree_digest_unavailable")?;
            unit.tree_digest = crate::executor::fs::scanned_tree_digest(
                &unit.file_binding(),
                home.as_ref(),
                observed,
            );
        }
        if unit.tree_digest.is_none() {
            return Err("tree_digest_unavailable");
        }
    }
    if request.cancel.is_cancelled() || started.elapsed() >= request.limits.max_duration {
        return Err("tree_digest_incomplete");
    }
    Ok(())
}
