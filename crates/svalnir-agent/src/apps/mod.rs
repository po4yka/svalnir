//! The application inventory (`docs/RESOURCE_MODEL.md` section 8,
//! "Application inventory"; backlog task `APP-01`).
//!
//! The inventory lists the application bundles of the application folders
//! and the data that evidence connects to each one. It is read-only: it
//! changes no file, records nothing, starts no process, and asks for no
//! consent. Without Full Disk Access it opens no entry in a location that
//! macOS guards; the size of such an entry is unavailable with the cause
//! `consent_required`.
//!
//! | Module | Content |
//! | --- | --- |
//! | [`bundle`] | The information property list and the code signature |
//! | [`mod@measure`] | The bounded size of one object |

pub mod bundle;
pub mod measure;
#[cfg(target_os = "macos")]
pub(crate) mod native;
pub mod orphans;
pub mod storage;

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::app::{
    AppFolder, DataCandidate, DataLocation, EvidenceClass, data_candidates, is_apple_identifier,
};
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};

pub use bundle::{BundleInfo, HostSignatures, SignatureReading, SignatureSource};
pub use measure::{MeasureBudget, MeasureLimits, SizeReading, SizeUnavailable, measure};

use crate::scan::{CancellationToken, ConsentGate, FullDiskAccess, ScanClock};

/// The largest number of bundles of one inventory.
pub const MAX_BUNDLES: usize = 4_096;

/// The path of the App Store receipt in a bundle.
const RECEIPT: &str = "Contents/_MASReceipt/receipt";

/// One application folder of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRoot {
    /// The folder.
    pub folder: AppFolder,
    /// Its path.
    pub path: PathBuf,
}

/// The inputs of an inventory.
#[derive(Debug, Clone)]
pub struct InventoryRequest {
    /// The application folders, in their sequence.
    pub folders: Vec<FolderRoot>,
    /// The home directory of the account record. With `None`, no data
    /// entry is examined.
    pub home: Option<PathBuf>,
    /// The state of Full Disk Access of the process.
    pub full_disk_access: FullDiskAccess,
    /// The largest number of bundles.
    pub max_bundles: usize,
    /// Whether the sizes are measured. With `false`, each size is
    /// `not_measured`.
    pub measure: bool,
    /// The bounds of the measurements.
    pub limits: MeasureLimits,
}

impl InventoryRequest {
    /// The request for the folders of the host: `/Applications`,
    /// `/System/Applications`, and `Applications` in `home`.
    #[must_use]
    pub fn of_host(home: Option<PathBuf>, full_disk_access: FullDiskAccess) -> Self {
        let mut folders: Vec<FolderRoot> = vec![
            FolderRoot {
                folder: AppFolder::Local,
                path: PathBuf::from("/Applications"),
            },
            FolderRoot {
                folder: AppFolder::System,
                path: PathBuf::from("/System/Applications"),
            },
        ];
        if let Some(home) = &home {
            folders.push(FolderRoot {
                folder: AppFolder::User,
                path: home.join("Applications"),
            });
        }
        Self {
            folders,
            home,
            full_disk_access,
            max_bundles: MAX_BUNDLES,
            measure: true,
            limits: MeasureLimits::default(),
        }
    }

    /// The consent gate of the measurements, when the home directory is
    /// known.
    fn gate(&self) -> Option<ConsentGate> {
        let home: LosslessPath = LosslessPath::from_path(self.home.as_deref()?).ok()?;
        Some(ConsentGate {
            home,
            full_disk_access: self.full_disk_access,
            left_out: Vec::new(),
        })
    }
}

/// The outcome of one folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderOutcome {
    /// The folder was read.
    Examined,
    /// The folder does not exist.
    Absent,
    /// The folder is not a directory or cannot be read.
    NotReadable,
}

/// The reading of one folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FolderReading {
    /// The folder.
    pub folder: AppFolder,
    /// Its path.
    pub path: PathBuf,
    /// The outcome.
    pub outcome: FolderOutcome,
}

/// One data entry of an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataEntry {
    /// The path.
    pub path: PathBuf,
    /// The location.
    pub location: DataLocation,
    /// The evidence class.
    pub evidence: EvidenceClass,
    /// The application group, for a group container.
    pub group: Option<String>,
    /// `directory`, `file`, `symlink`, or `other`.
    pub object_type: &'static str,
    /// The device and the inode of the entry.
    pub object: Option<FileObjectEvidence>,
    /// The owner of the entry.
    pub owner: u32,
    /// The size.
    pub size: SizeReading,
    /// For a group container: the other bundles of the inventory whose
    /// signatures declare the same group.
    pub shared_with: Vec<PathBuf>,
}

/// One application of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Application {
    /// The path of the bundle.
    pub path: PathBuf,
    /// The folder.
    pub folder: AppFolder,
    /// The device and the inode of the bundle directory.
    pub object: Option<FileObjectEvidence>,
    /// The owner of the bundle directory.
    pub owner: u32,
    /// The information of `Info.plist`.
    pub info: BundleInfo,
    /// What the code signature declares.
    pub signature: SignatureReading,
    /// Whether the bundle is an Apple application. No plan can make it a
    /// target.
    pub apple: bool,
    /// Whether `Contents/_MASReceipt/receipt` exists.
    pub app_store_receipt: bool,
    /// The size of the bundle.
    pub size: SizeReading,
    /// The data entries, in the sequence of the table of locations.
    pub data: Vec<DataEntry>,
}

impl Application {
    /// The valid bundle identifier, when the information is known.
    #[must_use]
    pub fn identifier(&self) -> Option<&str> {
        self.info.identifier()
    }
}

/// The application inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inventory {
    /// The reading of each folder.
    pub folders: Vec<FolderReading>,
    /// The applications, in the sequence of their paths.
    pub applications: Vec<Application>,
    /// Whether the bundle bound stopped the inventory.
    pub truncated: bool,
    /// The state of Full Disk Access that the inventory used.
    pub full_disk_access: FullDiskAccess,
}

/// The device and the inode of an object, when the device number fits.
pub(crate) fn object_of(metadata: &std::fs::Metadata) -> Option<FileObjectEvidence> {
    Some(FileObjectEvidence {
        device: DeviceNumber::new(i32::try_from(metadata.dev()).ok()?),
        inode: InodeNumber::new(metadata.ino()),
    })
}

/// The stable name of the type of an object.
fn object_type_name(metadata: &std::fs::Metadata) -> &'static str {
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        "directory"
    } else if file_type.is_file() {
        "file"
    } else if file_type.is_symlink() {
        "symlink"
    } else {
        "other"
    }
}

/// Whether a directory name has the extension `.app`.
fn is_bundle_name(name: &std::ffi::OsStr) -> bool {
    let bytes: &[u8] = name.as_encoded_bytes();
    bytes.len() > 4
        && bytes
            .get(bytes.len() - 4..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(b".app"))
}

/// The bundles of one folder and of its subfolders (one level), sorted by
/// path. No symbolic link is followed.
fn bundles_of(
    folder: &Path,
    limit: usize,
    truncated: &mut bool,
) -> Result<(Vec<PathBuf>, FolderOutcome), FolderOutcome> {
    let entries = std::fs::read_dir(folder).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            FolderOutcome::Absent
        } else {
            FolderOutcome::NotReadable
        }
    })?;
    let mut bundles: Vec<PathBuf> = Vec::new();
    let mut subfolders: Vec<PathBuf> = Vec::new();
    let mut outcome = FolderOutcome::Examined;
    let mut collect = |entries: std::fs::ReadDir, mut children: Option<&mut Vec<PathBuf>>| {
        for entry in entries {
            let Ok(entry) = entry else {
                outcome = FolderOutcome::NotReadable;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                outcome = FolderOutcome::NotReadable;
                continue;
            };
            if kind.is_dir() {
                if is_bundle_name(&entry.file_name()) {
                    bundles.push(entry.path());
                } else if let Some(folders) = children.as_mut() {
                    folders.push(entry.path());
                }
            }
        }
    };
    collect(entries, Some(&mut subfolders));
    subfolders.sort();
    let mut unreadable = false;
    for subfolder in subfolders {
        match std::fs::read_dir(subfolder) {
            Ok(entries) => collect(entries, None),
            Err(_) => unreadable = true,
        }
    }
    if unreadable {
        outcome = FolderOutcome::NotReadable;
    }
    bundles.sort();
    if bundles.len() > limit {
        *truncated = true;
        bundles.truncate(limit);
    }
    Ok((bundles, outcome))
}

/// The context of the reading of one bundle.
#[expect(
    missing_debug_implementations,
    reason = "the signature source and the clock are trait objects with no `Debug`"
)]
pub struct BundleContext<'a> {
    /// The request.
    pub request: &'a InventoryRequest,
    /// The source of the signatures.
    pub signatures: &'a dyn SignatureSource,
    /// The time budget of the measurements.
    pub budget: &'a MeasureBudget,
    /// The cancellation of the caller.
    pub cancel: &'a CancellationToken,
    /// The clock of the measurements.
    pub clock: &'a dyn ScanClock,
}

impl BundleContext<'_> {
    fn measure(&self, path: &Path, gate: Option<&ConsentGate>) -> SizeReading {
        if !self.request.measure {
            return SizeReading::unavailable(SizeUnavailable::NotMeasured);
        }
        measure(path, gate, self.budget, self.cancel, self.clock)
    }
}

/// Reads one bundle at `path` of `folder`. `None` when the path is not a
/// directory now.
#[must_use]
pub fn read_bundle(
    context: &BundleContext<'_>,
    folder: AppFolder,
    path: &Path,
) -> Option<Application> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_dir() {
        return None;
    }
    let gate: Option<ConsentGate> = context.request.gate();
    let info: BundleInfo = bundle::read_info(path);
    let signature: SignatureReading = context.signatures.read(path);
    let apple: bool = folder == AppFolder::System
        || signature.is_platform()
        || info.identifier().is_some_and(is_apple_identifier);
    let app_store_receipt: bool = std::fs::symlink_metadata(path.join(RECEIPT)).is_ok();
    let size: SizeReading = context.measure(path, gate.as_ref());
    let data: Vec<DataEntry> = match (info.identifier(), context.request.home.as_deref()) {
        (Some(identifier), Some(home)) => {
            let candidates: Vec<DataCandidate> =
                data_candidates(identifier, signature.app_groups(), info.name());
            candidates
                .into_iter()
                .filter_map(|candidate| read_entry(context, home, gate.as_ref(), candidate))
                .collect()
        }
        _ => Vec::new(),
    };
    Some(Application {
        path: path.to_path_buf(),
        folder,
        object: object_of(&metadata),
        owner: metadata.uid(),
        info,
        signature,
        apple,
        app_store_receipt,
        size,
        data,
    })
}

/// Reads one data candidate below `home`: `lstat` of the name in its
/// parent, then the size. An entry in a location that macOS guards is not
/// opened without Full Disk Access.
fn read_entry(
    context: &BundleContext<'_>,
    home: &Path,
    gate: Option<&ConsentGate>,
    candidate: DataCandidate,
) -> Option<DataEntry> {
    let path: PathBuf = home
        .join(candidate.location.directory())
        .join(&candidate.name);
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    let closed_area: bool = gate.is_some_and(|gate| {
        gate.closed_area_containing(path.as_os_str().as_encoded_bytes())
            .is_some()
    });
    let guarded: bool = candidate.location.is_guarded() || closed_area;
    let size: SizeReading = if guarded && !context.request.full_disk_access.opens_gated_areas() {
        SizeReading::unavailable(SizeUnavailable::ConsentRequired)
    } else {
        context.measure(&path, gate)
    };
    Some(DataEntry {
        object_type: object_type_name(&metadata),
        object: object_of(&metadata),
        owner: metadata.uid(),
        path,
        location: candidate.location,
        evidence: candidate.evidence,
        group: candidate.group,
        size,
        shared_with: Vec::new(),
    })
}

/// Fills [`DataEntry::shared_with`] for each group container: the other
/// bundles whose signatures declare the same group, with the case of ASCII
/// letters ignored.
fn mark_shared_groups(applications: &mut [Application]) {
    let declared: Vec<(PathBuf, Vec<String>)> = applications
        .iter()
        .map(|application| {
            (
                application.path.clone(),
                application.signature.app_groups().to_vec(),
            )
        })
        .collect();
    for application in applications.iter_mut() {
        for entry in &mut application.data {
            let Some(group) = entry.group.as_deref() else {
                continue;
            };
            entry.shared_with = declared
                .iter()
                .filter(|(path, groups)| {
                    *path != application.path
                        && groups.iter().any(|other| other.eq_ignore_ascii_case(group))
                })
                .map(|(path, _)| path.clone())
                .collect();
        }
    }
}

/// Reads the inventory of `request`. Nothing is written.
#[must_use]
pub fn read_inventory(
    request: &InventoryRequest,
    signatures: &dyn SignatureSource,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> Inventory {
    let budget: MeasureBudget = MeasureBudget::start(request.limits);
    let context = BundleContext {
        request,
        signatures,
        budget: &budget,
        cancel,
        clock,
    };
    let mut truncated: bool = false;
    let mut folders: Vec<FolderReading> = Vec::new();
    let mut applications: Vec<Application> = Vec::new();
    for root in &request.folders {
        let left: usize = request.max_bundles.saturating_sub(applications.len());
        let outcome: FolderOutcome = match bundles_of(&root.path, left, &mut truncated) {
            Ok((bundles, mut outcome)) => {
                for path in bundles {
                    let Some(application) = read_bundle(&context, root.folder, &path) else {
                        outcome = FolderOutcome::NotReadable;
                        continue;
                    };
                    if application.identifier().is_none() {
                        outcome = FolderOutcome::NotReadable;
                    }
                    applications.push(application);
                }
                outcome
            }
            Err(outcome) => outcome,
        };
        folders.push(FolderReading {
            folder: root.folder,
            path: root.path.clone(),
            outcome,
        });
    }
    mark_shared_groups(&mut applications);
    Inventory {
        folders,
        applications,
        truncated,
        full_disk_access: request.full_disk_access,
    }
}

#[cfg(test)]
pub(crate) mod tests;
