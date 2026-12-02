//! Fixture tests of the application inventory. Each bundle and each Library
//! entry is in a temporary directory; the signatures are injected.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use svalnir_core::app::{AppFolder, DataLocation, EvidenceClass};

use super::{
    BundleInfo, FolderOutcome, FolderRoot, Inventory, InventoryRequest, MeasureLimits,
    SignatureReading, SignatureSource, SizeReading, SizeUnavailable, read_inventory,
};
use crate::scan::{CancellationToken, FullDiskAccess, WallScanClock};

/// Signatures by bundle path; a bundle that is not in the map is unsigned.
#[derive(Default)]
pub(crate) struct FakeSignatures(pub(crate) BTreeMap<PathBuf, SignatureReading>);

impl SignatureSource for FakeSignatures {
    fn read(&self, bundle: &Path) -> SignatureReading {
        self.0
            .get(bundle)
            .cloned()
            .unwrap_or_else(SignatureReading::unsigned)
    }
}

/// The XML `Info.plist` of a fixture bundle.
pub(crate) fn info_plist(identifier: Option<&str>, name: &str) -> String {
    let identifier: String = identifier.map_or_else(String::new, |identifier| {
        format!("<key>CFBundleIdentifier</key><string>{identifier}</string>")
    });
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{identifier}\
         <key>CFBundleName</key><string>{name}</string>\
         <key>CFBundleShortVersionString</key><string>1.2</string>\
         <key>CFBundleURLTypes</key><array><dict><key>x</key><string>y</string></dict></array>\
         </dict></plist>\n"
    )
}

/// Makes a fixture bundle with an `Info.plist` and an executable file.
pub(crate) fn make_bundle(path: &Path, identifier: Option<&str>, name: &str) {
    std::fs::create_dir_all(path.join("Contents/MacOS")).unwrap();
    std::fs::write(
        path.join("Contents/Info.plist"),
        info_plist(identifier, name),
    )
    .unwrap();
    std::fs::write(path.join("Contents/MacOS").join(name), vec![7_u8; 9_000]).unwrap();
}

/// Makes a data directory with one file.
pub(crate) fn make_data(path: &Path) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::write(path.join("data.bin"), vec![1_u8; 5_000]).unwrap();
}

/// A fixture host: an application folder and a home directory.
pub(crate) struct Fixture {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) applications: PathBuf,
    pub(crate) home: PathBuf,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root: PathBuf = std::fs::canonicalize(directory.path()).unwrap();
        let applications: PathBuf = root.join("Applications");
        let home: PathBuf = root.join("home");
        std::fs::create_dir_all(&applications).unwrap();
        std::fs::create_dir_all(home.join("Library")).unwrap();
        Self {
            _directory: directory,
            applications,
            home,
        }
    }

    pub(crate) fn library(&self, relative: &str) -> PathBuf {
        self.home.join("Library").join(relative)
    }

    pub(crate) fn request(&self, access: FullDiskAccess) -> InventoryRequest {
        InventoryRequest {
            folders: vec![FolderRoot {
                folder: AppFolder::Local,
                path: self.applications.clone(),
            }],
            home: Some(self.home.clone()),
            full_disk_access: access,
            max_bundles: 64,
            measure: true,
            limits: MeasureLimits::default(),
        }
    }
}

fn signed_with_groups(groups: &[&str]) -> SignatureReading {
    SignatureReading::Read {
        team_identifier: Some("ABCDE12345".to_owned()),
        platform: false,
        app_groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}

fn inventory_of(
    fixture: &Fixture,
    signatures: &FakeSignatures,
    access: FullDiskAccess,
) -> Inventory {
    read_inventory(
        &fixture.request(access),
        signatures,
        &CancellationToken::new(),
        &WallScanClock,
    )
}

/// The standard fixture: one application with each evidence class.
fn standard() -> (Fixture, FakeSignatures, PathBuf) {
    let fixture = Fixture::new();
    let bundle: PathBuf = fixture.applications.join("Example.app");
    make_bundle(&bundle, Some("com.example.App"), "Example");
    make_data(&fixture.library("Containers/com.example.App/Data"));
    make_data(&fixture.library("Application Support/com.example.App"));
    make_data(&fixture.library("Application Support/Example"));
    make_data(&fixture.library("Group Containers/group.com.example"));
    std::fs::create_dir_all(fixture.library("Preferences")).unwrap();
    std::fs::write(fixture.library("Preferences/com.example.App.plist"), b"x").unwrap();
    let mut signatures = FakeSignatures::default();
    signatures
        .0
        .insert(bundle.clone(), signed_with_groups(&["group.com.example"]));
    (fixture, signatures, bundle)
}

#[test]
fn fixture_entries_give_each_evidence_class() {
    let (fixture, signatures, bundle) = standard();
    let inventory = inventory_of(&fixture, &signatures, FullDiskAccess::Granted);
    assert_eq!(inventory.folders[0].outcome, FolderOutcome::Examined);
    assert_eq!(inventory.applications.len(), 1);
    let application = &inventory.applications[0];
    assert_eq!(application.path, bundle);
    assert_eq!(application.identifier(), Some("com.example.App"));
    assert_eq!(application.info.name(), "Example");
    assert!(!application.apple);
    assert_eq!(application.signature.team_identifier(), Some("ABCDE12345"));
    assert!(matches!(application.size, SizeReading::Measured { .. }));
    let classes: Vec<(DataLocation, EvidenceClass)> = application
        .data
        .iter()
        .map(|entry| (entry.location, entry.evidence))
        .collect();
    assert_eq!(
        classes,
        vec![
            (DataLocation::Container, EvidenceClass::IdentifierExact),
            (
                DataLocation::ApplicationSupport,
                EvidenceClass::IdentifierExact
            ),
            (DataLocation::Preferences, EvidenceClass::IdentifierExact),
            (DataLocation::GroupContainer, EvidenceClass::AppGroup),
            (DataLocation::ApplicationSupport, EvidenceClass::NameOnly),
        ]
    );
    // With Full Disk Access, each entry is measured.
    assert!(
        application
            .data
            .iter()
            .all(|entry| matches!(entry.size, SizeReading::Measured { .. }))
    );
    let group = &application.data[3];
    assert_eq!(group.group.as_deref(), Some("group.com.example"));
    assert_eq!(group.shared_with.len(), 0, "{:?}", group.shared_with);
}

#[test]
fn a_guarded_entry_is_not_opened_without_full_disk_access() {
    let (fixture, signatures, _) = standard();
    for access in [FullDiskAccess::NotGranted, FullDiskAccess::Unknown] {
        let inventory = inventory_of(&fixture, &signatures, access);
        let application = &inventory.applications[0];
        for entry in &application.data {
            let expected_closed: bool = entry.location.is_guarded();
            let closed: bool =
                entry.size == SizeReading::unavailable(SizeUnavailable::ConsentRequired);
            assert_eq!(closed, expected_closed, "{:?}", entry.location);
        }
        // The guarded entries are still listed from the metadata of the name.
        assert!(
            application
                .data
                .iter()
                .any(|entry| entry.location == DataLocation::Container && entry.object.is_some())
        );
    }
}

#[test]
fn a_bundle_with_no_info_plist_is_unknown_and_has_no_data() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.applications.join("Bare.app/Contents")).unwrap();
    make_data(&fixture.library("Application Support/Bare"));
    let inventory = inventory_of(
        &fixture,
        &FakeSignatures::default(),
        FullDiskAccess::Granted,
    );
    let application = &inventory.applications[0];
    assert_eq!(
        application.info,
        BundleInfo::Unknown {
            reason: "no_info_plist",
            name: "Bare".to_owned(),
        }
    );
    assert_eq!(application.data.len(), 0, "{:?}", application.data);
}

#[test]
fn an_identifier_that_is_not_one_name_gives_no_data() {
    let fixture = Fixture::new();
    make_bundle(
        &fixture.applications.join("Escape.app"),
        Some("../../Documents"),
        "Escape",
    );
    let inventory = inventory_of(
        &fixture,
        &FakeSignatures::default(),
        FullDiskAccess::Granted,
    );
    let application = &inventory.applications[0];
    assert!(matches!(
        application.info,
        BundleInfo::Unknown {
            reason: "identifier_not_valid",
            ..
        }
    ));
    assert_eq!(application.data.len(), 0, "{:?}", application.data);
    let fixture = Fixture::new();
    make_bundle(&fixture.applications.join("None.app"), None, "None");
    let inventory = inventory_of(
        &fixture,
        &FakeSignatures::default(),
        FullDiskAccess::Granted,
    );
    assert!(matches!(
        inventory.applications[0].info,
        BundleInfo::Unknown {
            reason: "no_bundle_identifier",
            ..
        }
    ));
}

#[test]
fn subfolders_are_read_one_level_and_links_are_not_followed() {
    let fixture = Fixture::new();
    make_bundle(
        &fixture.applications.join("Utilities/Tool.app"),
        Some("com.example.Tool"),
        "Tool",
    );
    make_bundle(
        &fixture.applications.join("A/B/Deep.app"),
        Some("com.example.Deep"),
        "Deep",
    );
    let target: PathBuf = fixture.applications.join("Utilities/Tool.app");
    std::os::unix::fs::symlink(&target, fixture.applications.join("Link.app")).unwrap();
    let inventory = inventory_of(
        &fixture,
        &FakeSignatures::default(),
        FullDiskAccess::Granted,
    );
    let paths: Vec<&Path> = inventory
        .applications
        .iter()
        .map(|application| application.path.as_path())
        .collect();
    assert_eq!(paths, vec![target.as_path()]);
}

#[test]
fn a_group_that_two_bundles_declare_is_shared() {
    let (fixture, mut signatures, bundle) = standard();
    let other: PathBuf = fixture.applications.join("Other.app");
    make_bundle(&other, Some("com.example.Other"), "Other");
    signatures
        .0
        .insert(other.clone(), signed_with_groups(&["GROUP.com.example"]));
    let inventory = inventory_of(&fixture, &signatures, FullDiskAccess::Granted);
    let first = inventory
        .applications
        .iter()
        .find(|application| application.path == bundle)
        .unwrap();
    let group = first
        .data
        .iter()
        .find(|entry| entry.location == DataLocation::GroupContainer)
        .unwrap();
    assert_eq!(group.shared_with, vec![other]);
}

#[test]
fn apple_applications_are_marked() {
    let fixture = Fixture::new();
    make_bundle(
        &fixture.applications.join("Notes.app"),
        Some("com.apple.Notes"),
        "Notes",
    );
    let platform: PathBuf = fixture.applications.join("Platform.app");
    make_bundle(&platform, Some("com.example.Platform"), "Platform");
    let mut signatures = FakeSignatures::default();
    signatures.0.insert(
        platform,
        SignatureReading::Read {
            team_identifier: None,
            platform: true,
            app_groups: Vec::new(),
        },
    );
    let mut request = fixture.request(FullDiskAccess::Granted);
    let system: PathBuf = fixture.home.join("System");
    make_bundle(
        &system.join("Clock.app"),
        Some("org.example.Clock"),
        "Clock",
    );
    request.folders.push(FolderRoot {
        folder: AppFolder::System,
        path: system,
    });
    let inventory = read_inventory(
        &request,
        &signatures,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(inventory.applications.len(), 3);
    assert!(
        inventory
            .applications
            .iter()
            .all(|application| application.apple)
    );
}

#[test]
fn sizes_are_not_measured_when_the_request_says_so_and_bounds_truncate() {
    let (fixture, signatures, _) = standard();
    make_bundle(
        &fixture.applications.join("Second.app"),
        Some("com.example.Second"),
        "Second",
    );
    let mut request = fixture.request(FullDiskAccess::Granted);
    request.measure = false;
    request.max_bundles = 1;
    let inventory = read_inventory(
        &request,
        &signatures,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert!(inventory.truncated);
    assert_eq!(inventory.applications.len(), 1);
    let application = &inventory.applications[0];
    assert_eq!(
        application.size,
        SizeReading::unavailable(SizeUnavailable::NotMeasured)
    );
    // No entry is measured.
    assert!(
        application
            .data
            .iter()
            .any(|entry| entry.size == SizeReading::unavailable(SizeUnavailable::NotMeasured))
    );
}

#[test]
fn a_missing_folder_is_absent() {
    let fixture = Fixture::new();
    let mut request = fixture.request(FullDiskAccess::Granted);
    request.folders[0].path = fixture.home.join("missing");
    let inventory = read_inventory(
        &request,
        &FakeSignatures::default(),
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(inventory.folders[0].outcome, FolderOutcome::Absent);
    assert_eq!(
        inventory.applications.len(),
        0,
        "{:?}",
        inventory.applications
    );
}

/// The host reader reads the signature of an Apple application on the
/// sealed system volume, read-only.
#[cfg(target_os = "macos")]
#[test]
fn the_host_signature_of_a_system_application_has_a_platform_identifier() {
    let calculator = Path::new("/System/Applications/Calculator.app");
    if !calculator.exists() {
        return;
    }
    let reading = super::HostSignatures.read(calculator);
    assert!(reading.is_platform(), "{reading:?}");
    let info = super::bundle::read_info(calculator);
    assert_eq!(info.identifier(), Some("com.apple.calculator"));
}
