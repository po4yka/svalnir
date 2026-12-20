//! The uninstall plan of one application (`docs/ACTION_CONTRACTS.md`
//! section 7, "Uninstall plan of one application"; backlog task `APP-05`).
//!
//! `apps uninstall APP` uses [`plan_uninstall`]: it reads the application
//! inventory, refuses each application and each data entry that the
//! specification refuses, binds the bundle and the selected entries, and
//! seals a manual `MoveToTrash` plan with the uninstall binding. The
//! function reads the filesystem, the code signatures, and the process
//! table; it changes nothing and records nothing.

use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{FileBinding, FileObjectType, UninstallBinding, WorkCharge};
use svalnir_core::app::{AppFolder, DataLocation, EvidenceClass};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{StepId, TargetId};
use svalnir_core::plan::{
    PlanContext, PlanOutcome, SizeEstimate, UninstallPlanRequest, UninstallTarget,
    build_uninstall_plan,
};
use svalnir_core::policy::ProtectionFact;
use svalnir_core::quantity::{Bytes, EntryCount};

use super::{EXECUTION_DEADLINE, ManualPlanError, ManualPlanInputs, VERIFICATION_WINDOW};
use crate::apps::{
    Application, BundleContext, DataEntry, InventoryRequest, MeasureBudget, SignatureSource,
    SizeReading, object_of, read_bundle, read_inventory,
};
use crate::rules::in_use::UnitUse;
use crate::rules::{BoundRoot, DiscoveryEnvironment, DiscoveryHost, bind_root};
use crate::scan::{CancellationToken, ScanClock};

/// The identifier prefix of Svalnir itself.
const SVALNIR_PREFIX: &str = "dev.po4yka.svalnir";

/// Why `apps uninstall` made no plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallError {
    /// The application or a named entry is one that a plan cannot have,
    /// with the stable code and, when there is one, the reason.
    Refused {
        /// `application_not_found`, `application_ambiguous`,
        /// `application_protected`, `application_not_movable`,
        /// `application_running`, `application_use_unknown`,
        /// `entry_not_found`, `entry_refused`, or `target_changed`.
        code: &'static str,
        /// The reason: for `application_not_movable` the case, and for
        /// `entry_refused` the refusal of the entry.
        reason: Option<&'static str>,
        /// The path that the code concerns, when there is one.
        path: Option<PathBuf>,
    },
    /// The plan builder or an identity refused the request.
    Plan(ManualPlanError),
}

impl UninstallError {
    fn refused(code: &'static str) -> Self {
        Self::Refused {
            code,
            reason: None,
            path: None,
        }
    }
}

/// The choice of the user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UninstallSelection {
    /// The data entries that the user names in addition to the default
    /// selection (`--entry`); a `name_only` entry needs it.
    pub with: Vec<PathBuf>,
    /// The default entries that the user leaves out (`--without`).
    pub without: Vec<PathBuf>,
}

/// One data entry of the application, with its selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UninstallEntry {
    /// The path.
    pub path: PathBuf,
    /// The location.
    pub location: DataLocation,
    /// The evidence class.
    pub evidence: EvidenceClass,
    /// The size from the inventory.
    pub size: SizeReading,
    /// Whether the plan moves the entry to the Trash.
    pub selected: bool,
    /// The reason that no plan can have the entry, when there is one.
    pub refusal: Option<&'static str>,
}

/// The plan of one application and the roots of its targets.
#[derive(Debug, Clone)]
pub struct UninstallPlan {
    /// The result of the plan builder.
    pub outcome: PlanOutcome,
    /// The root of each target, each one time.
    pub roots: Vec<BoundRoot>,
    /// The application, as the inventory read it.
    pub application: Application,
    /// Each data entry with its selection or its refusal.
    pub entries: Vec<UninstallEntry>,
}

/// The sources of the plan.
#[derive(Clone, Copy)]
#[expect(
    missing_debug_implementations,
    reason = "the signature source, the process evidence, and the clock are trait objects with no `Debug`"
)]
pub struct UninstallSources<'a> {
    /// The inventory request: the folders, the home directory, the state
    /// of Full Disk Access, and the bounds.
    pub inventory: &'a InventoryRequest,
    /// The source of the code signatures.
    pub signatures: &'a dyn SignatureSource,
    /// The user, the protected locations, and the exclusions.
    pub host: &'a DiscoveryHost,
    /// The process evidence of the use check.
    pub environment: &'a dyn DiscoveryEnvironment,
    /// The cancellation of the caller.
    pub cancel: &'a CancellationToken,
    /// The clock of the measurements.
    pub clock: &'a dyn ScanClock,
}

/// Whether a user exclusion of `host` is the entry at `path`, is above it,
/// or is below it.
fn excluded(host: &DiscoveryHost, path: &Path) -> bool {
    host.user_exclusions.iter().any(|excluded| {
        svalnir_core::policy::paths_overlap(
            path.as_os_str().as_encoded_bytes(),
            excluded.as_os_str().as_encoded_bytes(),
        )
    })
}

/// The application that `name` names: a bundle path, or a bundle
/// identifier with the case of ASCII letters ignored.
fn find<'a>(
    applications: &'a [Application],
    name: &str,
) -> Result<&'a Application, UninstallError> {
    let matches: Vec<&Application> = if name.contains('/') {
        let wanted: PathBuf = std::fs::canonicalize(name).unwrap_or_else(|_| PathBuf::from(name));
        applications
            .iter()
            .filter(|application| application.path == wanted)
            .collect()
    } else {
        applications
            .iter()
            .filter(|application| {
                application
                    .identifier()
                    .is_some_and(|identifier| identifier.eq_ignore_ascii_case(name))
            })
            .collect()
    };
    match matches.as_slice() {
        [] => Err(UninstallError::refused("application_not_found")),
        [one] => Ok(one),
        _ => Err(UninstallError::refused("application_ambiguous")),
    }
}

/// The refusal of the application, or `None` when a plan can have it.
fn application_refusal(
    application: &Application,
    sources: &UninstallSources<'_>,
) -> Option<UninstallError> {
    let host: &DiscoveryHost = sources.host;
    let protected: bool = application.apple
        || application.folder == AppFolder::System
        || application.identifier().is_none_or(|identifier| {
            identifier
                .get(..SVALNIR_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SVALNIR_PREFIX))
        })
        || host.locations.of_entry(&application.path) != ProtectionFact::NotProtected
        || excluded(host, &application.path);
    if protected {
        return Some(UninstallError::refused("application_protected"));
    }
    let not_movable: Option<&'static str> = if application.app_store_receipt {
        Some("app_store_application")
    } else if application.owner != host.principal.get() {
        Some("owned_by_another_user")
    } else {
        None
    };
    if let Some(reason) = not_movable {
        return Some(UninstallError::Refused {
            code: "application_not_movable",
            reason: Some(reason),
            path: Some(application.path.clone()),
        });
    }
    match sources
        .environment
        .unit_use(host.principal, &application.path)
    {
        UnitUse::NotInUse => None,
        UnitUse::InUse { .. } => Some(UninstallError::refused("application_running")),
        UnitUse::Unknown { .. } => Some(UninstallError::refused("application_use_unknown")),
    }
}

/// The refusal of a data entry that the use check does not need, or
/// `None`.
fn entry_refusal(entry: &DataEntry, sources: &UninstallSources<'_>) -> Option<&'static str> {
    let host: &DiscoveryHost = sources.host;
    if !entry.shared_with.is_empty() {
        return Some("group_container_shared");
    }
    let guarded: bool = entry.location.is_guarded()
        || crate::rules::access_refused(
            &entry.path,
            host.locations.home_directory(),
            sources.inventory.full_disk_access,
        );
    if guarded && !sources.inventory.full_disk_access.opens_gated_areas() {
        return Some("access_not_granted");
    }
    if host.locations.of_entry(&entry.path) != ProtectionFact::NotProtected
        || excluded(host, &entry.path)
    {
        return Some("target_protected");
    }
    if entry.owner != host.principal.get() {
        return Some("not_owned_by_user");
    }
    if entry.object_type == "other" {
        return Some("type_not_supported");
    }
    None
}

/// The file target of the object at `path`, below its parent. The object
/// must be the object of the inventory.
fn file_target(
    path: &Path,
    object: Option<FileObjectEvidence>,
    sources: &UninstallSources<'_>,
) -> Result<(FileBinding, BoundRoot), UninstallError> {
    let changed = || UninstallError::Refused {
        code: "target_changed",
        reason: None,
        path: Some(path.to_path_buf()),
    };
    let parent: &Path = path.parent().ok_or_else(changed)?;
    let name = path.file_name().ok_or_else(changed)?;
    // The executor opens each component with no following of links.
    if std::fs::canonicalize(parent).ok().as_deref() != Some(parent) {
        return Err(changed());
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| changed())?;
    let now: Option<FileObjectEvidence> = object_of(&metadata);
    if now.is_none() || now != object {
        return Err(changed());
    }
    let file_type = metadata.file_type();
    let object_type: FileObjectType = if file_type.is_dir() {
        FileObjectType::Directory
    } else if file_type.is_file() {
        FileObjectType::RegularFile
    } else if file_type.is_symlink() {
        FileObjectType::SymbolicLink
    } else {
        return Err(changed());
    };
    let root: BoundRoot = bind_root(parent).map_err(|_| changed())?;
    let binding = FileBinding {
        restore: None,
        root_id: root.binding.root_id.clone(),
        root_path: LosslessPath::from_path(parent).map_err(|_| changed())?,
        root_object: root.object,
        relative_entry: LosslessPath::from_path(Path::new(name)).map_err(|_| changed())?,
        volume_id: root.binding.volume_id.clone(),
        mount_id: root.binding.mount_id.clone(),
        object_type,
        owner: sources.host.principal,
        object: now,
        rule: None,
        layout: None,
        // A move to the Trash walks no tree, so the charge is one item and
        // no bytes.
        charge: WorkCharge::new(Bytes::ZERO, EntryCount::new(1)),
        tree_digest: None,
        repositories: Vec::new(),
        hard_links: svalnir_core::rule::HardLinkPolicy::Refuse,
    };
    Ok((binding, root))
}

/// The size estimate of a reading, for display.
fn estimate_of(size: &SizeReading) -> SizeEstimate {
    match size {
        SizeReading::Measured {
            logical_bytes,
            allocated_bytes,
            ..
        } => SizeEstimate {
            logical_bytes: Some(*logical_bytes),
            allocated_bytes: Some(*allocated_bytes),
            estimated_reclaimable_bytes: None,
        },
        SizeReading::Unavailable { .. } => SizeEstimate::default(),
    }
}

/// What the inventory of all bundles shows about the owners of the data of
/// one application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owners {
    /// Another bundle has the same identifier, so an `identifier_exact`
    /// entry can be the data of the copy that stays.
    identifier_shared: bool,
    /// The inventory is not complete (a bound stopped it, or a folder could
    /// not be read), so another owner can be unseen.
    incomplete: bool,
    /// The signature of another bundle could not be read, so the groups
    /// that it declares are not known.
    groups_unknown: bool,
}

impl Owners {
    fn of(inventory: &crate::apps::Inventory, application: &Application) -> Self {
        let others = || {
            inventory
                .applications
                .iter()
                .filter(|other| other.path != application.path)
        };
        Self {
            identifier_shared: application.identifier().is_some_and(|identifier| {
                others().any(|other| {
                    other
                        .identifier()
                        .is_some_and(|theirs| theirs.eq_ignore_ascii_case(identifier))
                })
            }),
            incomplete: inventory.truncated
                || inventory
                    .folders
                    .iter()
                    .any(|folder| folder.outcome == crate::apps::FolderOutcome::NotReadable),
            groups_unknown: others().any(|other| {
                matches!(
                    other.signature,
                    crate::apps::SignatureReading::Unavailable { .. }
                )
            }),
        }
    }

    /// The refusal of an entry of the class `evidence` that the owners
    /// give, or `None`.
    const fn refusal(self, evidence: EvidenceClass) -> Option<&'static str> {
        match evidence {
            _ if self.incomplete => Some("inventory_incomplete"),
            EvidenceClass::IdentifierExact | EvidenceClass::NameOnly if self.identifier_shared => {
                Some("identifier_shared")
            }
            EvidenceClass::AppGroup if self.groups_unknown => Some("group_container_unknown"),
            _ => None,
        }
    }
}

/// The entries of `application` with their selection. A named entry that
/// is refused, and a named path that is not an entry, refuse the plan.
fn select_entries(
    application: &Application,
    listed: &[DataEntry],
    owners: Owners,
    selection: &UninstallSelection,
    sources: &UninstallSources<'_>,
) -> Result<Vec<UninstallEntry>, UninstallError> {
    for named in selection.with.iter().chain(&selection.without) {
        if !application.data.iter().any(|entry| &entry.path == named) {
            return Err(UninstallError::Refused {
                code: "entry_not_found",
                reason: None,
                path: Some(named.clone()),
            });
        }
    }
    let mut entries: Vec<UninstallEntry> = Vec::new();
    for entry in &application.data {
        // The inventory of all bundles knows the shared group containers.
        let shared: Option<&DataEntry> = listed.iter().find(|other| other.path == entry.path);
        let mut checked: DataEntry = entry.clone();
        if let Some(shared) = shared {
            checked.shared_with.clone_from(&shared.shared_with);
        }
        let named: bool = selection.with.contains(&entry.path);
        let wanted: bool = named
            || (entry.evidence.selected_by_default() && !selection.without.contains(&entry.path));
        let mut refusal: Option<&'static str> =
            entry_refusal(&checked, sources).or_else(|| owners.refusal(entry.evidence));
        if refusal.is_none() && wanted {
            refusal = match sources
                .environment
                .unit_use(sources.host.principal, &entry.path)
            {
                UnitUse::NotInUse => None,
                UnitUse::InUse { .. } => Some("entry_in_use"),
                UnitUse::Unknown { .. } => Some("entry_use_unknown"),
            };
        }
        if named && let Some(reason) = refusal {
            return Err(UninstallError::Refused {
                code: "entry_refused",
                reason: Some(reason),
                path: Some(entry.path.clone()),
            });
        }
        entries.push(UninstallEntry {
            path: entry.path.clone(),
            location: entry.location,
            evidence: entry.evidence,
            size: entry.size.clone(),
            selected: wanted && refusal.is_none(),
            refusal,
        });
    }
    Ok(entries)
}

/// Makes the uninstall plan of the application that `name` names: its
/// bundle path, or its bundle identifier.
///
/// # Errors
///
/// Returns [`UninstallError::Refused`] with the code of a refusal of the
/// specification, and [`UninstallError::Plan`] when the plan builder
/// refuses the request.
pub fn plan_uninstall(
    name: &str,
    selection: &UninstallSelection,
    sources: &UninstallSources<'_>,
    inputs: &ManualPlanInputs<'_>,
) -> Result<UninstallPlan, UninstallError> {
    // The inventory of each bundle, with no size, gives the application
    // and the other bundles that declare a group of it.
    let mut listing: InventoryRequest = sources.inventory.clone();
    listing.measure = false;
    let inventory = read_inventory(&listing, sources.signatures, sources.cancel, sources.clock);
    let found: &Application = find(&inventory.applications, name)?;
    // The application again, with the sizes.
    let budget: MeasureBudget = MeasureBudget::start(sources.inventory.limits);
    let context = BundleContext {
        request: sources.inventory,
        signatures: sources.signatures,
        budget: &budget,
        cancel: sources.cancel,
        clock: sources.clock,
    };
    let application: Application = read_bundle(&context, found.folder, &found.path)
        .filter(|application| application.object == found.object)
        .ok_or(UninstallError::Refused {
            code: "target_changed",
            reason: None,
            path: Some(found.path.clone()),
        })?;
    if let Some(refusal) = application_refusal(&application, sources) {
        return Err(refusal);
    }
    let identifier: String = application
        .identifier()
        .ok_or(UninstallError::refused("application_protected"))?
        .to_owned();
    let entries: Vec<UninstallEntry> = select_entries(
        &application,
        &found.data,
        Owners::of(&inventory, found),
        selection,
        sources,
    )?;

    let mut targets: Vec<UninstallTarget> = Vec::new();
    let mut roots: Vec<BoundRoot> = Vec::new();
    let paths = std::iter::once((&application.path, application.object, &application.size)).chain(
        application
            .data
            .iter()
            .filter(|entry| {
                entries
                    .iter()
                    .any(|chosen| chosen.selected && chosen.path == entry.path)
            })
            .map(|entry| (&entry.path, entry.object, &entry.size)),
    );
    for (index, (path, object, size)) in paths.enumerate() {
        let (binding, root) = file_target(path, object, sources)?;
        if !roots
            .iter()
            .any(|known| known.binding.root_id == root.binding.root_id)
        {
            roots.push(root);
        }
        targets.push(UninstallTarget {
            target_id: TargetId::new(inputs.identity('t', index))
                .map_err(|_| UninstallError::Plan(ManualPlanError::Identity))?,
            step_id: StepId::new(inputs.identity('s', index))
                .map_err(|_| UninstallError::Plan(ManualPlanError::Identity))?,
            binding,
            estimate: estimate_of(size),
        });
    }
    let bundle_object: FileObjectEvidence = application
        .object
        .ok_or(UninstallError::refused("target_changed"))?;
    let binding: UninstallBinding = UninstallBinding {
        bundle: LosslessPath::from_path(&application.path)
            .map_err(|_| UninstallError::refused("target_changed"))?,
        identifier,
        bundle_object,
    };
    let plan_context: PlanContext<'_> = inputs.context().map_err(UninstallError::Plan)?;
    let outcome: PlanOutcome = build_uninstall_plan(
        &plan_context,
        &UninstallPlanRequest {
            uninstall: &binding,
            targets,
            execution_deadline: EXECUTION_DEADLINE,
            verification_window: VERIFICATION_WINDOW,
        },
    )
    .map_err(|error| UninstallError::Plan(ManualPlanError::Build(error)))?;
    Ok(UninstallPlan {
        outcome,
        roots,
        application,
        entries,
    })
}

#[cfg(test)]
#[path = "uninstall_tests.rs"]
mod tests;
