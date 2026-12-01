//! Tests of the Trash reading with a fixture home directory.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use svalnir_core::file::LosslessPath;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::EntryCount;

use super::trash::{
    TRASH_LABEL, TrashFigures, TrashLimits, TrashLocation, TrashReport, TrashUnavailable,
    read_trash,
};
use crate::scan::{CancellationToken, ConsentGate, FullDiskAccess, ScanCompletion, WallScanClock};

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn file(&self, relative: &str, bytes: usize) {
        let path: PathBuf = self.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7_u8; bytes]).unwrap();
    }

    fn gate(&self, access: FullDiskAccess) -> ConsentGate {
        ConsentGate {
            home: LosslessPath::from_path(&self.path()).unwrap(),
            full_disk_access: access,
            left_out: Vec::new(),
        }
    }

    fn read(&self, access: FullDiskAccess, limits: &TrashLimits) -> TrashReport {
        read_trash(
            &self.gate(access),
            limits,
            &CancellationToken::new(),
            &WallScanClock,
        )
    }
}

fn measured(figures: &TrashFigures) -> (Coverage, ScanCompletion, u64, u64) {
    match figures {
        TrashFigures::Measured {
            coverage,
            completion,
            top_level_entries,
            allocated_bytes,
            ..
        } => (
            coverage.clone(),
            *completion,
            top_level_entries.get(),
            allocated_bytes.get(),
        ),
        TrashFigures::Unavailable { cause, detail } => {
            panic!("the location is unavailable: {cause:?} {detail:?}")
        }
    }
}

fn cause(figures: &TrashFigures) -> TrashUnavailable {
    match figures {
        TrashFigures::Unavailable { cause, .. } => *cause,
        TrashFigures::Measured { .. } => panic!("the location was measured"),
    }
}

#[test]
fn a_fixture_trash_gives_the_entries_and_the_allocated_bytes() {
    let home = Home::new();
    home.file(".Trash/report.pdf", 40_000);
    home.file(".Trash/old project/a.txt", 9_000);
    home.file(".Trash/old project/b.txt", 9_000);
    home.file(".Trash/.DS_Store", 100);
    home.file("Documents/kept.txt", 50_000);

    let report = home.read(FullDiskAccess::Granted, &TrashLimits::default());
    assert_eq!(report.label, TRASH_LABEL);
    assert_eq!(report.readings.len(), 1, "no iCloud Drive folder");
    let reading = &report.readings[0];
    assert_eq!(reading.location, TrashLocation::Home);
    assert!(reading.sampled_at.is_some());
    let (coverage, completion, top_level, allocated) = measured(&reading.figures);
    assert_eq!(coverage, Coverage::Complete);
    assert_eq!(completion, ScanCompletion::Finished);
    // `.DS_Store` is not an entry for a person.
    assert_eq!(top_level, 2);
    // The bytes of the Trash only, and at least the three files.
    assert!(allocated >= 58_000, "{allocated}");
    assert!(allocated < 200_000, "{allocated}");
    let (total, complete) = report.allocated_total().unwrap();
    assert_eq!(total.get(), allocated);
    assert!(complete);
}

#[test]
fn without_full_disk_access_the_trash_is_unavailable_and_not_opened() {
    let home = Home::new();
    home.file(".Trash/report.pdf", 40_000);
    // A scan that opened the folder would fail with a permission error, not
    // with `consent_required`.
    let trash: PathBuf = home.path().join(".Trash");
    fs::set_permissions(&trash, fs::Permissions::from_mode(0o000)).unwrap();

    for access in [FullDiskAccess::NotGranted, FullDiskAccess::Unknown] {
        let report = home.read(access, &TrashLimits::default());
        assert_eq!(report.readings.len(), 1);
        assert_eq!(
            cause(&report.readings[0].figures),
            TrashUnavailable::ConsentRequired
        );
        // Unavailable is not zero.
        assert_eq!(report.allocated_total(), None);
    }
    fs::set_permissions(&trash, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn the_entry_bound_makes_the_reading_partial() {
    let home = Home::new();
    for index in 0..20 {
        home.file(&format!(".Trash/file-{index}.bin"), 5_000);
    }
    let limits = TrashLimits {
        max_entries: EntryCount::new(5),
        ..TrashLimits::default()
    };
    let report = home.read(FullDiskAccess::Granted, &limits);
    let (coverage, completion, top_level, _) = measured(&report.readings[0].figures);
    assert_eq!(coverage, Coverage::Partial);
    assert_eq!(completion, ScanCompletion::EntryLimitReached);
    assert!(top_level <= 6, "{top_level}");
    assert!(report.readings[0].figures.is_partial());
    let (_, complete) = report.allocated_total().unwrap();
    assert!(!complete);
}

#[test]
fn the_time_bound_makes_the_reading_partial() {
    let home = Home::new();
    for index in 0..20 {
        home.file(&format!(".Trash/file-{index}.bin"), 1_000);
    }
    let limits = TrashLimits {
        max_duration: Duration::ZERO,
        ..TrashLimits::default()
    };
    let report = home.read(FullDiskAccess::Granted, &limits);
    match &report.readings[0].figures {
        TrashFigures::Measured {
            coverage,
            completion,
            time_limit_reached,
            ..
        } => {
            assert_eq!(*coverage, Coverage::Partial);
            assert_eq!(*completion, ScanCompletion::Cancelled);
            assert!(time_limit_reached);
        }
        other @ TrashFigures::Unavailable { .. } => panic!("{other:?}"),
    }
}

#[test]
fn a_missing_trash_is_absent_and_not_zero() {
    let home = Home::new();
    let report = home.read(FullDiskAccess::Granted, &TrashLimits::default());
    assert_eq!(cause(&report.readings[0].figures), TrashUnavailable::Absent);
    assert_eq!(report.allocated_total(), None);
}

#[test]
fn the_icloud_drive_trash_has_its_own_reading_when_it_exists() {
    let home = Home::new();
    home.file(".Trash/a.txt", 1_000);
    home.file(
        "Library/Mobile Documents/com~apple~CloudDocs/.Trash/b.txt",
        30_000,
    );
    let report = home.read(FullDiskAccess::Granted, &TrashLimits::default());
    assert_eq!(report.readings.len(), 2);
    assert_eq!(report.readings[1].location, TrashLocation::IcloudDrive);
    let (_, _, top_level, allocated) = measured(&report.readings[1].figures);
    assert_eq!(top_level, 1);
    assert!(allocated >= 30_000);
    let (total, complete) = report.allocated_total().unwrap();
    assert!(complete);
    assert!(total.get() >= 31_000);
}

#[test]
fn without_full_disk_access_the_icloud_drive_trash_is_unavailable() {
    let home = Home::new();
    home.file(".Trash/a.txt", 1_000);
    home.file(
        "Library/Mobile Documents/com~apple~CloudDocs/.Trash/b.txt",
        30_000,
    );
    let drive: &Path = &home.path().join("Library/Mobile Documents");
    fs::set_permissions(drive, fs::Permissions::from_mode(0o000)).unwrap();
    let report = home.read(FullDiskAccess::NotGranted, &TrashLimits::default());
    fs::set_permissions(drive, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(report.readings.len(), 2);
    assert_eq!(
        cause(&report.readings[1].figures),
        TrashUnavailable::ConsentRequired
    );
    // With no iCloud Drive folder, there is no second reading.
    let bare = Home::new();
    bare.file(".Trash/a.txt", 1_000);
    let report = bare.read(FullDiskAccess::NotGranted, &TrashLimits::default());
    assert_eq!(report.readings.len(), 1);
}
