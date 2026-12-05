//! The rule `application.cache-inventory` (`docs/CLEANUP_RULES.md`
//! section 12; backlog task `APP-03`): a read-only inventory of the caches
//! of the applications of the user.
//!
//! The rule has the inspection mode only. It lists each child of
//! `~/Library/Caches` and the cache directory of each sandbox container,
//! with its measured size and the evidence of its owner. It has no removal
//! mode, and no plan can use it. The container root is in a location that
//! macOS guards, so without Full Disk Access the inspection does not open
//! it (`access_not_granted`).

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{Checked, ExecutorRole, FileObjectType, WorkCharge};
use svalnir_core::app::is_valid_identifier;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{RuleId, RuleRevisionId};
use svalnir_core::policy::{ProtectionFact, RebuildCost};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::rule::{
    ActivityCheck, ActivityProtocol, AgeBasis, ApprovedRoot, DeletionMethod, HardLinkPolicy,
    LayoutSupport, LifecycleState, OwnerAttribution, Retention, RootBase, Rule, RuleBudget,
    RuleDeclaration, RuleExclusions, RuleMode, RuleOwner, RuleRef,
};

use super::registry::RegistryError;
use crate::apps::{Inventory, MeasureBudget, MeasureLimits, SizeReading, measure};
use crate::protection::ProtectedLocations;
use crate::scan::{CancellationToken, ConsentGate, FullDiskAccess, ScanClock};

/// The identity of the rule.
pub const APP_CACHE_RULE_ID: &str = "application.cache-inventory";
/// The revision of the rule.
pub const APP_CACHE_RULE_REVISION: &str = "r1";
/// The layout of a child of `~/Library/Caches`.
pub const LIBRARY_CACHES_LAYOUT: &str = "library-caches-entry";
/// The layout of the cache directory of a sandbox container.
pub const CONTAINER_CACHES_LAYOUT: &str = "container-caches-directory";
/// The largest number of units of one root.
pub const MAX_UNITS_PER_ROOT: usize = 2_048;

/// The root of the Library caches, relative to the home directory.
const LIBRARY_CACHES: &str = "Library/Caches";
/// The root of the sandbox containers, relative to the home directory.
const CONTAINERS: &str = "Library/Containers";
/// The cache directory of a container, relative to the container.
const CONTAINER_CACHES: [&str; 3] = ["Data", "Library", "Caches"];

const MINUTE: u64 = 60_000_000_000;
const DAY: u64 = 86_400_000_000_000;
const GIBIBYTE: u64 = 1 << 30;

/// The declaration of the rule. Each layout is `proposed`, the rule has
/// the inspection mode only, and the owner is the application.
fn declaration() -> Result<RuleDeclaration, RegistryError> {
    let path = |text: &str| {
        LosslessPath::from_bytes(text).map_err(|_| RegistryError::Declaration("a path"))
    };
    Ok(RuleDeclaration {
        reference: RuleRef {
            id: RuleId::new(APP_CACHE_RULE_ID)
                .map_err(|_| RegistryError::Declaration("the rule identity"))?,
            revision: RuleRevisionId::new(APP_CACHE_RULE_REVISION)
                .map_err(|_| RegistryError::Declaration("the rule revision"))?,
        },
        owner: RuleOwner {
            producer: "applications".to_owned(),
            attribution: OwnerAttribution::ProducerLayout,
        },
        layouts: [LIBRARY_CACHES_LAYOUT, CONTAINER_CACHES_LAYOUT]
            .iter()
            .map(|layout| LayoutSupport {
                layout: (*layout).to_owned(),
                lifecycle: LifecycleState::Proposed,
                hard_links: HardLinkPolicy::Refuse,
            })
            .collect(),
        roots: vec![
            ApprovedRoot {
                base: RootBase::UserHome,
                relative: path(LIBRARY_CACHES)?,
            },
            ApprovedRoot {
                base: RootBase::UserHome,
                relative: path(CONTAINERS)?,
            },
        ],
        retention: Retention {
            age_basis: AgeBasis::FilesystemMetadata,
            minimum_age: Nanoseconds::new(7 * DAY),
        },
        activity: ActivityProtocol {
            checks: vec![ActivityCheck::ProducerProcessAbsent],
            quiescence: Nanoseconds::new(10 * MINUTE),
            evidence_expiry: Nanoseconds::new(30_000_000_000),
        },
        exclusions: RuleExclusions {
            descendants: Vec::new(),
            supported_object_types: vec![FileObjectType::Directory, FileObjectType::RegularFile],
            skip_hard_linked: true,
        },
        modes: vec![RuleMode::Inspection],
        deletion_method: DeletionMethod::ProducerOperation,
        executor: ExecutorRole::User,
        rebuild_cost: RebuildCost::Medium,
        budget: RuleBudget {
            per_candidate: WorkCharge::new(Bytes::new(50 * GIBIBYTE), EntryCount::new(2_000_000)),
            per_pass: WorkCharge::new(Bytes::new(100 * GIBIBYTE), EntryCount::new(4_000_000)),
            measurement_expiry: Nanoseconds::new(10 * MINUTE),
        },
    })
}

/// The checked declaration of `application.cache-inventory`.
#[derive(Debug, Clone)]
pub struct AppCacheRule {
    rule: Rule,
}

impl AppCacheRule {
    /// Makes the rule with the declaration of this build.
    ///
    /// # Errors
    ///
    /// Returns a [`RegistryError`] when the declaration is not complete.
    pub(super) fn new() -> Result<Self, RegistryError> {
        Ok(Self {
            rule: Checked::new(declaration()?).map_err(RegistryError::Incomplete)?,
        })
    }

    /// The declaration.
    #[must_use]
    pub fn rule(&self) -> &Rule {
        &self.rule
    }
}

/// The evidence of the owner of one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OwnerEvidence {
    /// The name has the form of a bundle identifier, and an application of
    /// the inventory has that identifier.
    InstalledApplication {
        /// The identifier.
        identifier: String,
        /// The bundle.
        application: PathBuf,
    },
    /// The name has the form of a bundle identifier, and no application of
    /// the inventory has it. The owner can be a command-line tool, an
    /// application on another volume, or an application that was removed.
    IdentifierInName {
        /// The identifier.
        identifier: String,
    },
    /// The name does not have the form of a bundle identifier.
    NoOwnerFound,
}

/// Whether `name` has the form of a bundle identifier: a valid identifier
/// with at least two parts that `.` separates, each part not empty, and a
/// first part that starts with an ASCII letter.
#[must_use]
pub fn has_identifier_form(name: &str) -> bool {
    let mut parts = name.split('.');
    is_valid_identifier(name)
        && name.contains('.')
        && name.split('.').all(|part| !part.is_empty())
        && parts
            .next()
            .and_then(|first| first.bytes().next())
            .is_some_and(|byte| byte.is_ascii_alphabetic())
}

/// The installed applications by identifier, with the case of ASCII
/// letters folded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstalledIdentifiers(BTreeMap<String, PathBuf>);

impl InstalledIdentifiers {
    /// The identifiers of the applications of `inventory`.
    #[must_use]
    pub fn of_inventory(inventory: &Inventory) -> Self {
        Self(
            inventory
                .applications
                .iter()
                .filter_map(|application| {
                    Some((
                        application.identifier()?.to_ascii_lowercase(),
                        application.path.clone(),
                    ))
                })
                .collect(),
        )
    }

    /// Adds one application, for a test.
    pub fn insert(&mut self, identifier: &str, application: PathBuf) {
        self.0.insert(identifier.to_ascii_lowercase(), application);
    }

    /// The owner evidence of the unit name `name`.
    #[must_use]
    pub fn evidence(&self, name: &str) -> OwnerEvidence {
        if !has_identifier_form(name) {
            return OwnerEvidence::NoOwnerFound;
        }
        match self.0.get(&name.to_ascii_lowercase()) {
            Some(application) => OwnerEvidence::InstalledApplication {
                identifier: name.to_owned(),
                application: application.clone(),
            },
            None => OwnerEvidence::IdentifierInName {
                identifier: name.to_owned(),
            },
        }
    }
}

/// The result of one root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum AppCacheRootOutcome {
    /// The root was read.
    Examined,
    /// The root does not exist.
    Absent,
    /// The root was not read. The reason is a stable name, for example
    /// `access_not_granted`.
    Refused(&'static str),
}

/// The result of one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppCacheUnitOutcome {
    /// The unit was measured.
    Measured {
        /// The size.
        size: SizeReading,
    },
    /// The unit is a symbolic link, which is not followed.
    SymbolicLink,
    /// A path of `[protections]` covers the unit. It is not measured.
    ExcludedPath,
    /// The catalog of protected file locations covers the unit, or its
    /// protection is not known. It is not measured.
    Protected,
}

/// One unit of the inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppCacheUnit {
    /// The path of the unit.
    pub path: PathBuf,
    /// The layout.
    pub layout: &'static str,
    /// The name that the owner evidence uses: the child name, or the
    /// container name.
    pub name: String,
    /// The owner evidence.
    pub owner: OwnerEvidence,
    /// The result.
    pub outcome: AppCacheUnitOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<&'static super::cache_families::CacheFamily>,
}

/// The report of one root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppCacheRoot {
    /// The layout of the units of the root.
    pub layout: &'static str,
    /// The path, when the home directory is known.
    pub path: Option<PathBuf>,
    /// Whether the root carries `needs_full_disk_access`.
    pub needs_full_disk_access: bool,
    /// The result.
    pub outcome: AppCacheRootOutcome,
    /// The units, in the sequence of their names.
    pub units: Vec<AppCacheUnit>,
    /// The number of units after [`MAX_UNITS_PER_ROOT`] that are not
    /// listed.
    pub units_omitted: u64,
}

/// The inspection of `application.cache-inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppCacheInspection {
    /// The exact rule revision.
    pub rule: RuleRef,
    /// Each layout with its lifecycle state.
    pub layouts: Vec<LayoutSupport>,
    /// The roots, in the sequence of the declaration.
    pub roots: Vec<AppCacheRoot>,
    /// The state of Full Disk Access that the inspection used.
    pub full_disk_access: FullDiskAccess,
    /// The statement of the inspection.
    pub note: &'static str,
}

/// The statement of the inspection.
pub const APP_CACHE_NOTE: &str = "An inspection only: the rule has no removal mode. An application makes a removed cache again when it needs it. The owner evidence of a name is not proof of ownership.";

/// The host facts of the inspection.
#[derive(Debug, Clone, Copy)]
pub struct AppCacheHost<'a> {
    /// The user. Each root must have this owner.
    pub principal: Uid,
    /// The home directory and the state directory, resolved.
    pub locations: &'a ProtectedLocations,
    /// The paths of `[protections]` and of the disk guard exclusions.
    pub user_exclusions: &'a [PathBuf],
    /// The state of Full Disk Access of the process.
    pub full_disk_access: FullDiskAccess,
}

/// The context of the measurements of one inspection.
struct Measurer<'a> {
    gate: Option<ConsentGate>,
    budget: MeasureBudget,
    cancel: &'a CancellationToken,
    clock: &'a dyn ScanClock,
}

/// The children of `directory`, sorted by name, with no symbolic link
/// followed.
fn sorted_children(directory: &Path) -> std::io::Result<Vec<(String, std::fs::FileType)>> {
    let mut children: Vec<(String, std::fs::FileType)> = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Ok(kind) = entry.file_type() {
            children.push((name, kind));
        }
    }
    children.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(children)
}

/// Whether `path` is a directory that is not a symbolic link.
fn is_plain_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

impl AppCacheRule {
    /// Inspects the caches. Nothing is written, and no unit is a candidate.
    #[must_use]
    pub fn inspect(
        &self,
        host: AppCacheHost<'_>,
        installed: &InstalledIdentifiers,
        limits: MeasureLimits,
        cancel: &CancellationToken,
        clock: &dyn ScanClock,
    ) -> AppCacheInspection {
        let home: Option<&Path> = host.locations.home_directory();
        let measurer = Measurer {
            gate: home
                .and_then(|home| LosslessPath::from_path(home).ok())
                .map(|home| ConsentGate {
                    home,
                    full_disk_access: host.full_disk_access,
                    left_out: Vec::new(),
                }),
            budget: MeasureBudget::start(limits),
            cancel,
            clock,
        };
        let roots: Vec<AppCacheRoot> = self
            .rule
            .roots
            .iter()
            .zip([LIBRARY_CACHES_LAYOUT, CONTAINER_CACHES_LAYOUT])
            .map(|(declared, layout)| {
                let path: Option<PathBuf> =
                    home.map(|home| home.join(declared.relative.to_path_buf()));
                let mut report = AppCacheRoot {
                    layout,
                    path: path.clone(),
                    needs_full_disk_access: declared.needs_full_disk_access(),
                    outcome: AppCacheRootOutcome::Refused("home_unknown"),
                    units: Vec::new(),
                    units_omitted: 0,
                };
                if let Some(path) = path {
                    if declared.needs_full_disk_access()
                        && !host.full_disk_access.opens_gated_areas()
                    {
                        report.outcome = AppCacheRootOutcome::Refused(
                            crate::rules::eviction::ACCESS_NOT_GRANTED,
                        );
                    } else {
                        examine_root(&host, installed, &measurer, &path, &mut report);
                    }
                }
                report
            })
            .collect();
        AppCacheInspection {
            rule: self.rule.reference.clone(),
            layouts: self.rule.layouts.clone(),
            roots,
            full_disk_access: host.full_disk_access,
            note: APP_CACHE_NOTE,
        }
    }
}

/// The checks of one root, then its units.
fn examine_root(
    host: &AppCacheHost<'_>,
    installed: &InstalledIdentifiers,
    measurer: &Measurer<'_>,
    path: &Path,
    report: &mut AppCacheRoot,
) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.outcome = AppCacheRootOutcome::Absent;
            return;
        }
        Err(_) => {
            report.outcome = AppCacheRootOutcome::Refused("root_not_readable");
            return;
        }
    };
    if !metadata.is_dir() {
        report.outcome = AppCacheRootOutcome::Refused("root_not_directory");
        return;
    }
    if metadata.uid() != host.principal.get() {
        report.outcome = AppCacheRootOutcome::Refused("root_owner_mismatch");
        return;
    }
    let Ok(children) = sorted_children(path) else {
        report.outcome = AppCacheRootOutcome::Refused("root_not_readable");
        return;
    };
    report.outcome = AppCacheRootOutcome::Examined;
    let containers: bool = report.layout == CONTAINER_CACHES_LAYOUT;
    for (name, kind) in children {
        let (unit_path, symbolic): (PathBuf, bool) = if containers {
            if !kind.is_dir() {
                continue;
            }
            let mut unit: PathBuf = path.join(&name);
            let mut plain: bool = true;
            for part in CONTAINER_CACHES {
                unit.push(part);
                plain &= is_plain_directory(&unit);
                if !plain {
                    break;
                }
            }
            if !plain {
                continue;
            }
            (unit, false)
        } else {
            (path.join(&name), kind.is_symlink())
        };
        if report.units.len() >= MAX_UNITS_PER_ROOT {
            report.units_omitted = report.units_omitted.saturating_add(1);
            continue;
        }
        let outcome: AppCacheUnitOutcome = if symbolic {
            AppCacheUnitOutcome::SymbolicLink
        } else if host.user_exclusions.iter().any(|excluded| {
            svalnir_core::policy::paths_overlap(
                unit_path.as_os_str().as_encoded_bytes(),
                excluded.as_os_str().as_encoded_bytes(),
            )
        }) {
            AppCacheUnitOutcome::ExcludedPath
        } else if host.locations.of_entry(&unit_path) != ProtectionFact::NotProtected {
            AppCacheUnitOutcome::Protected
        } else {
            AppCacheUnitOutcome::Measured {
                size: measure(
                    &unit_path,
                    measurer.gate.as_ref(),
                    &measurer.budget,
                    measurer.cancel,
                    measurer.clock,
                ),
            }
        };
        report.units.push(AppCacheUnit {
            path: unit_path,
            layout: report.layout,
            owner: installed.evidence(&name),
            family: super::cache_families::family_of(&name),
            name,
            outcome,
        });
    }
}

#[cfg(test)]
#[path = "app_caches_tests.rs"]
mod tests;
