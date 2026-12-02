//! The groups of the capacity that a saved scan does not explain
//! (`docs/RESOURCE_MODEL.md` section 7, "Capacity groups"; backlog task
//! `STOR-16`).
//!
//! Each group entry names a part of the used capacity of the container:
//! the other volumes, the system data, the installed applications, the
//! media libraries, the mail and message stores, and the model assets of
//! Apple Intelligence. Each entry has its source and its sample time, or
//! is unavailable with a reason. The entries are added in a fixed
//! sequence, and an entry that would make the sum larger than the used
//! capacity of the container is unavailable, so the sum never exceeds it.
//! The reading is read-only: it changes nothing on the host.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;
use svalnir_core::quantity::Bytes;
use svalnir_core::time::WallTime;
use svalnir_core::volume::{CapacityKey, VolumeIdentity};

use crate::apps::{
    FolderRoot, InventoryRequest, MeasureBudget, MeasureLimits, SignatureSource, SizeReading,
    measure, read_inventory,
};
use crate::scan::{CancellationToken, ConsentGate, FullDiskAccess, ScanClock};

/// The mark of an entry whose location is not a documented interface.
pub const UNDOCUMENTED_MARK: &str = "not_supported_by_a_documented_interface";
/// The detail of an entry that would make the sum larger than the used
/// capacity.
pub const SUM_EXCEEDS_DETAIL: &str = "group_sum_exceeds_used_capacity";
/// The statement of the groups.
pub const GROUPS_NOTE: &str = "Each group is a separate reading of allocated bytes. The sum of the available groups never exceeds the used capacity of the container. A group is not reclaimable capacity: do not add it to the available capacity or to a reclaim estimate.";

/// The prefix of the asset folders of the models of Apple Intelligence.
const MODEL_ASSET_PREFIX: &str = "com_apple_MobileAsset_UAF_FM_";

/// A group of the capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Another volume of the container that is not a system volume.
    OtherVolume,
    /// The system volumes of the container.
    SystemData,
    /// The bundles of the application inventory on the volume.
    InstalledApplications,
    /// One media library of the user.
    MediaLibrary,
    /// `~/Library/Mail`.
    MailStore,
    /// `~/Library/Messages`.
    MessageStore,
    /// The asset folders of the models of Apple Intelligence.
    AppleIntelligenceModels,
}

/// The value of one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GroupValue {
    /// The allocated bytes. With `partial`, a lower bound.
    Available {
        /// The allocated bytes.
        allocated_bytes: Bytes,
        /// Whether the value is a lower bound.
        partial: bool,
    },
    /// No value.
    Unavailable {
        /// A stable reason, for example `consent_required`.
        reason: &'static str,
        /// More detail, when there is some.
        detail: Option<String>,
    },
}

impl GroupValue {
    fn unavailable(reason: &'static str) -> Self {
        Self::Unavailable {
            reason,
            detail: None,
        }
    }

    fn of_size(size: &SizeReading) -> Self {
        match size {
            SizeReading::Measured {
                allocated_bytes,
                coverage,
                ..
            } => Self::Available {
                allocated_bytes: *allocated_bytes,
                partial: !matches!(coverage, svalnir_core::observation::Coverage::Complete),
            },
            SizeReading::Unavailable { cause } => Self::unavailable(cause.as_str()),
        }
    }
}

/// One labeled entry of the groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupEntry {
    /// The group.
    pub group: GroupKind,
    /// What the entry measures, for a person.
    pub label: String,
    /// The path or the mount point.
    pub path: Option<String>,
    /// The source of the value.
    pub source: &'static str,
    /// When the value was read, by the wall clock.
    pub sampled_at: Option<WallTime>,
    /// The value.
    pub value: GroupValue,
    /// `not_supported_by_a_documented_interface`, when it applies.
    pub mark: Option<&'static str>,
}

/// The groups of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapacityGroups {
    /// The entries, in the sequence of the specification.
    pub entries: Vec<GroupEntry>,
    /// The used capacity of the container, when it is known.
    pub used_capacity: Option<Bytes>,
    /// The sum of the available entries.
    pub sum_bytes: Bytes,
    /// [`GROUPS_NOTE`].
    pub note: &'static str,
}

/// The used space of one other volume of the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeUse {
    /// The mount point.
    pub mount_point: String,
    /// Whether the volume is a system volume (`/` or below
    /// `/System/Volumes/`).
    pub system: bool,
    /// The used bytes, or the reason of the failed query.
    pub used: Result<Bytes, String>,
}

/// The size of one path group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathUse {
    /// The group.
    pub group: GroupKind,
    /// The label.
    pub label: String,
    /// The path.
    pub path: PathBuf,
    /// The size.
    pub size: SizeReading,
}

/// The readings of the groups, which a test gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReadings {
    /// The other mounted volumes of the container, or the reason.
    pub volumes: Result<Vec<VolumeUse>, &'static str>,
    /// The sum of the bundle sizes on the volume and whether it is a lower
    /// bound, or the reason.
    pub applications: Result<(Bytes, bool), &'static str>,
    /// The sizes of the paths, in the sequence of the specification.
    pub paths: Vec<PathUse>,
    /// The size of the model assets, or the reason.
    pub models: GroupValue,
    /// When the readings were made.
    pub sampled_at: Option<WallTime>,
}

/// Whether a mount point is a system volume.
#[must_use]
pub fn is_system_mount(mount_point: &str) -> bool {
    mount_point == "/" || mount_point.starts_with("/System/Volumes/")
}

/// One entry with no mark.
fn make_entry(
    group: GroupKind,
    label: String,
    path: Option<String>,
    source: &'static str,
    sampled_at: Option<WallTime>,
    value: GroupValue,
) -> GroupEntry {
    GroupEntry {
        group,
        label,
        path,
        source,
        sampled_at,
        value,
        mark: None,
    }
}

/// The entries of the other volumes and of the system data.
fn volume_entries(
    volumes: &Result<Vec<VolumeUse>, &'static str>,
    sampled_at: Option<WallTime>,
) -> Vec<GroupEntry> {
    const SOURCE: &str = "getattrlist ATTR_VOL_SPACEUSED";
    let volumes: &Vec<VolumeUse> = match volumes {
        Ok(volumes) => volumes,
        Err(reason) => {
            return [GroupKind::OtherVolume, GroupKind::SystemData]
                .into_iter()
                .map(|group| {
                    make_entry(
                        group,
                        "Volumes of the container".to_owned(),
                        None,
                        SOURCE,
                        sampled_at,
                        GroupValue::unavailable(reason),
                    )
                })
                .collect();
        }
    };
    let mut entries: Vec<GroupEntry> = volumes
        .iter()
        .filter(|volume| !volume.system)
        .map(|volume| {
            make_entry(
                GroupKind::OtherVolume,
                format!("Other volume of the container at {}", volume.mount_point),
                Some(volume.mount_point.clone()),
                SOURCE,
                sampled_at,
                match &volume.used {
                    Ok(bytes) => GroupValue::Available {
                        allocated_bytes: *bytes,
                        partial: false,
                    },
                    Err(reason) => GroupValue::Unavailable {
                        reason: "query_failed",
                        detail: Some(reason.clone()),
                    },
                },
            )
        })
        .collect();
    let system: Vec<&VolumeUse> = volumes.iter().filter(|volume| volume.system).collect();
    // A system volume with no value, and a volume that is not mounted, are
    // not in the sum, which is thus a lower bound.
    let total: u64 = system
        .iter()
        .filter_map(|volume| volume.used.as_ref().ok())
        .fold(0_u64, |total, bytes| total.saturating_add(bytes.get()));
    let names: Vec<&str> = system
        .iter()
        .map(|volume| volume.mount_point.as_str())
        .collect();
    entries.push(make_entry(
        GroupKind::SystemData,
        "System volumes of the container (a volume that is not mounted is not in the sum)"
            .to_owned(),
        Some(names.join(", ")),
        SOURCE,
        sampled_at,
        GroupValue::Available {
            allocated_bytes: Bytes::new(total),
            partial: true,
        },
    ));
    entries
}

/// Makes each entry that would make the sum larger than `used`
/// unavailable, in the sequence of the entries, and gives the sum of the
/// available entries.
fn bound_sum(entries: &mut [GroupEntry], used: Option<Bytes>) -> u64 {
    let mut sum: u64 = 0;
    for entry in entries {
        let GroupValue::Available {
            allocated_bytes, ..
        } = entry.value
        else {
            continue;
        };
        let next: Option<u64> = sum.checked_add(allocated_bytes.get());
        match (next, used) {
            (Some(next), Some(used)) if next <= used.get() => sum = next,
            (Some(next), None) => sum = next,
            _ => {
                entry.value = GroupValue::Unavailable {
                    reason: "inconsistent_data",
                    detail: Some(SUM_EXCEEDS_DETAIL.to_owned()),
                };
            }
        }
    }
    sum
}

/// Makes the groups from `readings`, with the sum bounded by `used`.
#[must_use]
pub fn assemble_groups(used: Option<Bytes>, readings: GroupReadings) -> CapacityGroups {
    let sampled_at: Option<WallTime> = readings.sampled_at;
    let mut entries: Vec<GroupEntry> = volume_entries(&readings.volumes, sampled_at);
    entries.push(make_entry(
        GroupKind::InstalledApplications,
        "Application bundles on the volume (application inventory)".to_owned(),
        None,
        "bounded scan of each bundle",
        sampled_at,
        match readings.applications {
            Ok((bytes, partial)) => GroupValue::Available {
                allocated_bytes: bytes,
                partial,
            },
            Err(reason) => GroupValue::unavailable(reason),
        },
    ));
    for path in &readings.paths {
        entries.push(make_entry(
            path.group,
            path.label.clone(),
            Some(path.path.display().to_string()),
            "bounded scan",
            sampled_at,
            GroupValue::of_size(&path.size),
        ));
    }
    entries.push(GroupEntry {
        mark: Some(UNDOCUMENTED_MARK),
        ..make_entry(
            GroupKind::AppleIntelligenceModels,
            "Model assets of Apple Intelligence".to_owned(),
            Some(format!("/System/Library/AssetsV2/{MODEL_ASSET_PREFIX}*")),
            "bounded scan",
            sampled_at,
            readings.models,
        )
    });
    let sum: u64 = bound_sum(&mut entries, used);
    CapacityGroups {
        entries,
        used_capacity: used,
        sum_bytes: Bytes::new(sum),
        note: GROUPS_NOTE,
    }
}

/// The locations that the host reading of the groups uses, so that a test
/// gives fixture locations.
#[derive(Debug, Clone)]
pub struct GroupSources {
    /// The home directory of the account record.
    pub home: Option<PathBuf>,
    /// The folder of the system assets: `/System/Library/AssetsV2`.
    pub assets: PathBuf,
    /// The application folders of the inventory.
    pub folders: Vec<FolderRoot>,
    /// Whether the volumes of the container are read.
    pub volumes: bool,
    /// The state of Full Disk Access.
    pub full_disk_access: FullDiskAccess,
    /// The bounds of the sizes of the paths.
    pub limits: MeasureLimits,
}

impl GroupSources {
    /// The sources of the host.
    #[must_use]
    pub fn of_host(home: Option<PathBuf>, full_disk_access: FullDiskAccess) -> Self {
        let folders: Vec<FolderRoot> =
            InventoryRequest::of_host(home.clone(), full_disk_access).folders;
        Self {
            home,
            assets: PathBuf::from("/System/Library/AssetsV2"),
            folders,
            volumes: true,
            full_disk_access,
            limits: MeasureLimits {
                total_duration: std::time::Duration::from_secs(30),
                ..MeasureLimits::default()
            },
        }
    }
}

/// The other mounted volumes of the capacity domain of `identity`.
fn other_volumes(identity: &VolumeIdentity) -> Result<Vec<VolumeUse>, &'static str> {
    let Some(CapacityKey::Domain(domain)) = identity.capacity_key() else {
        return Err("identity_changed");
    };
    let inventory = crate::platform::volume::enumerate_volumes().map_err(|_| "not_collected")?;
    Ok(inventory
        .volumes
        .iter()
        .filter(|mounted| mounted.identity.volume_id != identity.volume_id)
        .filter(|mounted| {
            matches!(mounted.identity.capacity_key(), Some(CapacityKey::Domain(other)) if other == domain)
        })
        .map(|mounted| {
            let mount_point: String = mounted.identity.mount_point.display_label();
            let path: PathBuf = mounted.identity.mount_point.to_path_buf();
            VolumeUse {
                system: is_system_mount(&mount_point),
                mount_point,
                used: crate::platform::volume::space_used(&path)
                    .map(Bytes::new)
                    .map_err(|reason| reason.as_str().to_owned()),
            }
        })
        .collect())
}

/// The asset folders of the models below `assets`, sorted.
fn model_folders(assets: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let entries = std::fs::read_dir(assets).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => "absent",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        _ => "not_readable",
    })?;
    let mut folders: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(MODEL_ASSET_PREFIX))
        })
        .map(|entry| entry.path())
        .collect();
    folders.sort();
    Ok(folders)
}

/// The media libraries of the user below `home`, sorted: each
/// `Pictures/*.photoslibrary`, then `Music/Music` and `Movies/TV` when they
/// exist.
fn media_libraries(home: &Path) -> Vec<PathBuf> {
    const EXTENSION: &str = ".photoslibrary";
    let mut libraries: Vec<PathBuf> = std::fs::read_dir(home.join("Pictures")).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry.file_name().to_str().is_some_and(|name| {
                        name.len() > EXTENSION.len()
                            && name
                                .get(name.len() - EXTENSION.len()..)
                                .is_some_and(|tail| tail.eq_ignore_ascii_case(EXTENSION))
                    })
                })
                .map(|entry| entry.path())
                .collect()
        },
    );
    libraries.sort();
    for library in [home.join("Music/Music"), home.join("Movies/TV")] {
        if std::fs::symlink_metadata(&library).is_ok() {
            libraries.push(library);
        }
    }
    libraries
}

/// The size of the model assets below `assets`.
fn models_value(assets: &Path, size: &dyn Fn(&Path) -> SizeReading) -> GroupValue {
    let folders: Vec<PathBuf> = match model_folders(assets) {
        Err(reason) => return GroupValue::unavailable(reason),
        Ok(folders) if folders.is_empty() => return GroupValue::unavailable("absent"),
        Ok(folders) => folders,
    };
    let mut total: u64 = 0;
    let mut partial: bool = false;
    for folder in &folders {
        match size(folder) {
            SizeReading::Measured {
                allocated_bytes,
                coverage,
                ..
            } => {
                total = total.saturating_add(allocated_bytes.get());
                partial |= !matches!(coverage, svalnir_core::observation::Coverage::Complete);
            }
            SizeReading::Unavailable { cause } => return GroupValue::unavailable(cause.as_str()),
        }
    }
    GroupValue::Available {
        allocated_bytes: Bytes::new(total),
        partial,
    }
}

/// The sum of the sizes of the bundles of the inventory on the volume of
/// `identity`, and whether it is a lower bound.
fn applications_on_volume(
    identity: &VolumeIdentity,
    request: &InventoryRequest,
    signatures: &dyn SignatureSource,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> (Bytes, bool) {
    let inventory = read_inventory(request, signatures, cancel, clock);
    let mut total: u64 = 0;
    let mut partial: bool = inventory.truncated;
    for application in &inventory.applications {
        // A bundle on another volume of the container is in the system
        // data or in another volume.
        if application
            .object
            .is_none_or(|object| object.device != identity.device)
        {
            continue;
        }
        match application.size.allocated() {
            Some((bytes, complete)) => {
                total = total.saturating_add(bytes.get());
                partial |= !complete;
            }
            None => partial = true,
        }
    }
    (Bytes::new(total), partial)
}

/// Reads the groups of the volume `identity` on the host. Nothing is
/// written.
#[must_use]
pub fn read_groups(
    identity: &VolumeIdentity,
    sources: &GroupSources,
    signatures: &dyn SignatureSource,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> GroupReadings {
    let budget: MeasureBudget = MeasureBudget::start(sources.limits);
    let gate: Option<ConsentGate> = sources
        .home
        .as_deref()
        .and_then(|home| svalnir_core::file::LosslessPath::from_path(home).ok())
        .map(|home| ConsentGate {
            home,
            full_disk_access: sources.full_disk_access,
            left_out: Vec::new(),
        });
    let size = |path: &Path| measure(path, gate.as_ref(), &budget, cancel, clock);
    let mut paths: Vec<PathUse> = Vec::new();
    if let Some(home) = &sources.home {
        for library in media_libraries(home) {
            paths.push(PathUse {
                group: GroupKind::MediaLibrary,
                label: "Media library, one size".to_owned(),
                size: size(&library),
                path: library,
            });
        }
        for (group, relative, label) in [
            (GroupKind::MailStore, "Library/Mail", "Mail store"),
            (GroupKind::MessageStore, "Library/Messages", "Message store"),
        ] {
            let path: PathBuf = home.join(relative);
            paths.push(PathUse {
                group,
                label: label.to_owned(),
                size: size(&path),
                path,
            });
        }
    }
    let models: GroupValue = models_value(&sources.assets, &size);
    let mut request: InventoryRequest =
        InventoryRequest::of_host(sources.home.clone(), sources.full_disk_access);
    request.folders.clone_from(&sources.folders);
    // The bundles use the time that the paths left.
    request.limits = budget.left();
    let applications: Result<(Bytes, bool), &'static str> = Ok(applications_on_volume(
        identity, &request, signatures, cancel, clock,
    ));
    GroupReadings {
        volumes: if sources.volumes {
            other_volumes(identity)
        } else {
            Err("not_collected")
        },
        applications,
        paths,
        models,
        sampled_at: WallTime::try_from(SystemTime::now()).ok(),
    }
}
