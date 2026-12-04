//! Tests of the consent gate of a scan (`docs/RESOURCE_MODEL.md` section 8,
//! "Consent-gated areas"). The Full Disk Access state is injected; no test
//! reads the state of the host.

use std::fs;
use std::path::{Path, PathBuf};

use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::Bytes;
use svalnir_core::storage::{ClassifierContext, StorageCategory};

use super::{
    CancellationToken, ConsentGate, FullDiskAccess, GuardedArea, RegionCause, ScanError,
    ScanLimits, ScanObserver, ScanRequest, ScanResult, WallScanClock, run_scan,
};

/// Records each directory that the scan opened.
#[derive(Default)]
struct Opened(Vec<PathBuf>);

impl ScanObserver for Opened {
    fn directory_opened(&mut self, path: &Path) {
        self.0.push(path.to_path_buf());
    }
}

struct Fixture {
    _base: tempfile::TempDir,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let home: PathBuf = base.path().canonicalize().unwrap().join("ada");
        for (relative, length) in [
            ("Library/Mail/V10/message.emlx", 4_000_usize),
            ("Library/Safari/History.db", 1_000),
            (
                "Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
                3_000,
            ),
            ("Pictures/holiday.jpg", 500),
            (".Trash/old.txt", 200),
            ("Documents/notes.txt", 100),
        ] {
            let path: PathBuf = home.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, vec![0x61_u8; length]).unwrap();
        }
        Self { _base: base, home }
    }

    fn request(&self, root: &Path, access: FullDiskAccess) -> ScanRequest {
        ScanRequest {
            scan_id: ScanId::new("scan_consent").unwrap(),
            root: LosslessPath::from_path(root).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: Some(ClassifierContext {
                home: Some(LosslessPath::from_path(&self.home).unwrap()),
                ..ClassifierContext::default()
            }),
            consent: Some(ConsentGate {
                home: LosslessPath::from_path(&self.home).unwrap(),
                full_disk_access: access,
                left_out: Vec::new(),
            }),
            deferred: Vec::new(),
        }
    }

    fn scan(&self, access: FullDiskAccess) -> (ScanResult, Opened) {
        let mut opened = Opened::default();
        let result = run_scan(
            &self.request(&self.home, access),
            &CancellationToken::new(),
            &WallScanClock,
            &mut opened,
        )
        .unwrap();
        (result, opened)
    }
}

#[test]
fn without_full_disk_access_each_gated_area_is_a_region_and_is_not_opened() {
    let fixture = Fixture::new();
    for access in [FullDiskAccess::NotGranted, FullDiskAccess::Unknown] {
        let (result, opened) = fixture.scan(access);
        assert_eq!(result.coverage, Coverage::Partial);
        let mut areas: Vec<GuardedArea> = result
            .regions
            .iter()
            .filter(|region| region.cause == RegionCause::ConsentRequired)
            .map(|region| region.area.unwrap())
            .collect();
        areas.sort_by_key(|area| format!("{area:?}"));
        assert_eq!(
            areas,
            vec![
                GuardedArea::Mail,
                GuardedArea::PhotosLibrary,
                GuardedArea::Safari,
                GuardedArea::Trash
            ]
        );
        for gated in [
            "Library/Mail",
            "Library/Safari",
            "Pictures/Photos Library.photoslibrary",
            ".Trash",
        ] {
            let path: PathBuf = fixture.home.join(gated);
            assert!(
                !opened.0.iter().any(|open| open.starts_with(&path)),
                "{gated} was opened"
            );
        }
        // The content of a gated area is not zero bytes of a category: it is
        // not measured.
        let totals = result.categories.totals().unwrap();
        assert_eq!(
            totals[StorageCategory::Pictures.index()].logical_bytes,
            Bytes::new(500)
        );
        assert_eq!(result.totals.logical_bytes, Bytes::new(600));
        let region = result
            .regions
            .iter()
            .find(|region| region.area == Some(GuardedArea::Mail))
            .unwrap();
        assert_eq!(region.native_errno, None);
    }
}

#[test]
fn with_full_disk_access_each_gated_area_is_measured() {
    let fixture = Fixture::new();
    let (result, opened) = fixture.scan(FullDiskAccess::Granted);
    assert_eq!(result.coverage, Coverage::Complete);
    assert_eq!(result.regions.len(), 0);
    assert_eq!(result.totals.logical_bytes, Bytes::new(8_800));
    assert!(opened.0.contains(&fixture.home.join("Library/Mail")));
}

#[test]
fn a_root_in_a_closed_area_opens_nothing() {
    let fixture = Fixture::new();
    let root: PathBuf = fixture.home.join("Library/Mail/V10");
    let mut opened = Opened::default();
    let error = run_scan(
        &fixture.request(&root, FullDiskAccess::NotGranted),
        &CancellationToken::new(),
        &WallScanClock,
        &mut opened,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ScanError::RootConsentRequired {
            area: GuardedArea::Mail
        }
    ));
    assert_eq!(opened.0.len(), 0);
}

#[test]
fn a_scan_with_no_gate_opens_each_area() {
    let fixture = Fixture::new();
    let mut request = fixture.request(&fixture.home, FullDiskAccess::NotGranted);
    request.consent = None;
    let result = run_scan(
        &request,
        &CancellationToken::new(),
        &WallScanClock,
        &mut Opened::default(),
    )
    .unwrap();
    assert_eq!(result.coverage, Coverage::Complete);
}

/// `ACC-04`: with each guarded folder left out, the scan opens none of the
/// three, also with Full Disk Access, and names each as a region with the
/// cause `left_out`; a folder that the choice includes is measured.
#[test]
fn a_left_out_guarded_folder_is_a_region_and_is_not_opened() {
    use svalnir_core::config::GuardedFolder;
    let fixture = Fixture::new();
    for relative in ["Desktop/a.txt", "Downloads/b.zip"] {
        let path: PathBuf = fixture.home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0x61_u8; 50]).unwrap();
    }
    let run = |left_out: Vec<GuardedFolder>| {
        let mut request = fixture.request(&fixture.home, FullDiskAccess::Granted);
        if let Some(gate) = request.consent.as_mut() {
            gate.left_out = left_out;
        }
        let mut opened = Opened::default();
        let result = run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut opened,
        )
        .unwrap();
        (result, opened)
    };
    let (result, opened) = run(GuardedFolder::ALL.to_vec());
    assert_eq!(result.coverage, Coverage::Partial);
    let mut areas: Vec<GuardedArea> = result
        .regions
        .iter()
        .filter(|region| region.cause == RegionCause::LeftOut)
        .map(|region| region.area.unwrap())
        .collect();
    areas.sort_by_key(|area| format!("{area:?}"));
    assert_eq!(
        areas,
        vec![
            GuardedArea::Desktop,
            GuardedArea::Documents,
            GuardedArea::Downloads
        ]
    );
    for folder in ["Desktop", "Documents", "Downloads"] {
        let path: PathBuf = fixture.home.join(folder);
        assert!(
            !opened.0.iter().any(|open| open.starts_with(&path)),
            "{folder} was opened"
        );
    }
    // The choice includes Documents: it is opened and measured.
    let (result, opened) = run(vec![GuardedFolder::Desktop, GuardedFolder::Downloads]);
    assert!(opened.0.contains(&fixture.home.join("Documents")));
    assert!(
        !result
            .regions
            .iter()
            .any(|region| region.area == Some(GuardedArea::Documents))
    );
}

/// The containers of sandboxed applications, the group containers, and the
/// folders of cloud storage providers are gated areas: since macOS 14 a read
/// of another application's data there asks the user.
#[test]
fn the_containers_and_cloud_storage_are_gated_areas() {
    let fixture = Fixture::new();
    for relative in [
        "Library/Containers/com.example.app/Data/store.db",
        "Library/Group Containers/group.example/shared.db",
        "Library/CloudStorage/Provider-ada/report.pdf",
    ] {
        let path: PathBuf = fixture.home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0x61_u8; 70]).unwrap();
    }
    let (result, opened) = fixture.scan(FullDiskAccess::NotGranted);
    for (area, folder) in [
        (GuardedArea::Containers, "Library/Containers"),
        (GuardedArea::GroupContainers, "Library/Group Containers"),
        (GuardedArea::CloudStorage, "Library/CloudStorage"),
    ] {
        assert!(
            result
                .regions
                .iter()
                .any(|region| region.area == Some(area)
                    && region.cause == RegionCause::ConsentRequired),
            "{folder} is not a region"
        );
        let path: PathBuf = fixture.home.join(folder);
        assert!(
            !opened.0.iter().any(|open| open.starts_with(&path)),
            "{folder} was opened"
        );
    }
    assert_eq!(result.totals.logical_bytes, Bytes::new(600));
}

/// A scan root through a symbolic link to the home directory does not hide
/// a gated area: the gate compares the resolved path.
#[test]
fn a_root_through_a_symbolic_link_still_gates_each_area() {
    let fixture = Fixture::new();
    let link: PathBuf = fixture.home.with_file_name("home-link");
    std::os::unix::fs::symlink(&fixture.home, &link).unwrap();
    let mut opened = Opened::default();
    let result = run_scan(
        &fixture.request(&link, FullDiskAccess::NotGranted),
        &CancellationToken::new(),
        &WallScanClock,
        &mut opened,
    )
    .unwrap();
    assert_eq!(result.coverage, Coverage::Partial);
    assert!(
        result
            .regions
            .iter()
            .any(|region| region.area == Some(GuardedArea::Mail))
    );
    assert!(
        !opened
            .0
            .iter()
            .any(|open| open.ends_with("Library/Mail") || open.ends_with("Library/Safari")),
        "a gated area was opened: {:?}",
        opened.0
    );
    // A root in a gated area through the link opens nothing.
    let mut opened = Opened::default();
    let error = run_scan(
        &fixture.request(&link.join("Library/Mail"), FullDiskAccess::NotGranted),
        &CancellationToken::new(),
        &WallScanClock,
        &mut opened,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ScanError::RootConsentRequired {
            area: GuardedArea::Mail
        }
    ));
    assert_eq!(opened.0.len(), 0);
}
