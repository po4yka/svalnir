//! Tests of the capacity groups with injected readings and fixture paths.

use std::path::PathBuf;

use svalnir_core::app::AppFolder;
use svalnir_core::quantity::{Bytes, EntryCount};

use super::groups::{
    GroupKind, GroupReadings, GroupSources, GroupValue, PathUse, SUM_EXCEEDS_DETAIL,
    UNDOCUMENTED_MARK, VolumeUse, assemble_groups, is_system_mount, read_groups,
};
use crate::apps::{FolderRoot, HostSignatures, MeasureLimits, SizeReading, SizeUnavailable};
use crate::scan::{CancellationToken, FullDiskAccess, WallScanClock};

fn measured(bytes: u64) -> SizeReading {
    SizeReading::Measured {
        logical_bytes: Bytes::new(bytes),
        allocated_bytes: Bytes::new(bytes),
        entries: EntryCount::new(1),
        coverage: svalnir_core::observation::Coverage::Complete,
    }
}

fn readings() -> GroupReadings {
    GroupReadings {
        volumes: Ok(vec![
            VolumeUse {
                mount_point: "/Volumes/Work".to_owned(),
                system: false,
                used: Ok(Bytes::new(100)),
            },
            VolumeUse {
                mount_point: "/".to_owned(),
                system: true,
                used: Ok(Bytes::new(200)),
            },
            VolumeUse {
                mount_point: "/System/Volumes/VM".to_owned(),
                system: true,
                used: Ok(Bytes::new(50)),
            },
        ]),
        applications: Ok((Bytes::new(300), false)),
        paths: vec![
            PathUse {
                group: GroupKind::MediaLibrary,
                label: "Media library, one size".to_owned(),
                path: PathBuf::from("/Users/a/Music/Music"),
                size: measured(400),
            },
            PathUse {
                group: GroupKind::MailStore,
                label: "Mail store".to_owned(),
                path: PathBuf::from("/Users/a/Library/Mail"),
                size: SizeReading::unavailable(SizeUnavailable::ConsentRequired),
            },
        ],
        models: GroupValue::Unavailable {
            reason: "permission_denied",
            detail: None,
        },
        sampled_at: None,
    }
}

#[test]
fn injected_readings_give_the_entries_in_sequence() {
    let groups = assemble_groups(Some(Bytes::new(10_000)), readings());
    let kinds: Vec<GroupKind> = groups.entries.iter().map(|entry| entry.group).collect();
    assert_eq!(
        kinds,
        vec![
            GroupKind::OtherVolume,
            GroupKind::SystemData,
            GroupKind::InstalledApplications,
            GroupKind::MediaLibrary,
            GroupKind::MailStore,
            GroupKind::AppleIntelligenceModels,
        ]
    );
    assert_eq!(
        groups.entries[1].value,
        GroupValue::Available {
            allocated_bytes: Bytes::new(250),
            partial: true,
        }
    );
    assert_eq!(
        groups.entries[4].value,
        GroupValue::Unavailable {
            reason: "consent_required",
            detail: None,
        }
    );
    assert_eq!(groups.entries[5].mark, Some(UNDOCUMENTED_MARK));
    assert_eq!(groups.sum_bytes, Bytes::new(100 + 250 + 300 + 400));
    // Each entry has its source.
    assert!(groups.entries.iter().all(|entry| !entry.source.is_empty()));
}

#[test]
fn the_sum_never_exceeds_the_used_capacity() {
    for used in [0_u64, 99, 100, 349, 350, 649, 650, 1_049, 1_050, 5_000] {
        let groups = assemble_groups(Some(Bytes::new(used)), readings());
        let available: u64 = groups
            .entries
            .iter()
            .filter_map(|entry| match entry.value {
                GroupValue::Available {
                    allocated_bytes, ..
                } => Some(allocated_bytes.get()),
                GroupValue::Unavailable { .. } => None,
            })
            .sum();
        assert!(available <= used, "{used}: {available}");
        assert_eq!(groups.sum_bytes.get(), available);
        if used < 1_050 {
            assert!(groups.entries.iter().any(|entry| matches!(
                &entry.value,
                GroupValue::Unavailable { detail: Some(detail), .. } if detail == SUM_EXCEEDS_DETAIL
            )));
        }
    }
}

#[test]
fn no_domain_makes_the_volume_groups_unavailable() {
    let mut readings = readings();
    readings.volumes = Err("identity_changed");
    let groups = assemble_groups(Some(Bytes::new(10_000)), readings);
    for entry in &groups.entries[..2] {
        assert_eq!(
            entry.value,
            GroupValue::Unavailable {
                reason: "identity_changed",
                detail: None,
            }
        );
    }
}

#[test]
fn system_mount_points() {
    assert!(is_system_mount("/"));
    assert!(is_system_mount("/System/Volumes/Preboot"));
    assert!(!is_system_mount("/Volumes/Work"));
}

/// A fixture home with a photo library, a music library, and a mail
/// store; an asset folder; and an application folder with one bundle.
struct GroupFixture {
    _directory: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    assets: PathBuf,
    applications: PathBuf,
}

impl GroupFixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root: PathBuf = std::fs::canonicalize(directory.path()).unwrap();
        let home: PathBuf = root.join("home");
        let write = |relative: &str| {
            let path: PathBuf = home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, vec![1_u8; 6_000]).unwrap();
        };
        write("Pictures/Photos Library.photoslibrary/originals/a.heic");
        write("Music/Music/Media/a.m4a");
        write("Library/Mail/V10/a.emlx");
        let assets: PathBuf = root.join("assets");
        let model: PathBuf = assets.join("com_apple_MobileAsset_UAF_FM_GenerativeModels/a");
        std::fs::create_dir_all(&model).unwrap();
        std::fs::write(model.join("model.bin"), vec![2_u8; 9_000]).unwrap();
        std::fs::create_dir_all(assets.join("com_apple_MobileAsset_Other")).unwrap();
        let applications: PathBuf = root.join("Applications");
        crate::apps::tests::make_bundle(
            &applications.join("Example.app"),
            Some("com.example.App"),
            "Example",
        );
        Self {
            _directory: directory,
            root,
            home,
            assets,
            applications,
        }
    }

    fn sources(&self, access: FullDiskAccess) -> GroupSources {
        GroupSources {
            home: Some(self.home.clone()),
            assets: self.assets.clone(),
            folders: vec![FolderRoot {
                folder: AppFolder::Local,
                path: self.applications.clone(),
            }],
            volumes: false,
            full_disk_access: access,
            limits: MeasureLimits::default(),
        }
    }
}

fn size_of(readings: &GroupReadings, suffix: &str) -> SizeReading {
    readings
        .paths
        .iter()
        .find(|path| path.path.ends_with(suffix))
        .unwrap_or_else(|| panic!("no {suffix}"))
        .size
        .clone()
}

#[test]
fn fixture_paths_give_one_size_each_and_respect_consent() {
    let fixture = GroupFixture::new();
    let identity = crate::platform::volume::volume_at(&fixture.root)
        .unwrap()
        .identity;
    let sources = |access: FullDiskAccess| fixture.sources(access);
    let readings = read_groups(
        &identity,
        &sources(FullDiskAccess::NotGranted),
        &HostSignatures,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(
        size_of(&readings, "Photos Library.photoslibrary"),
        SizeReading::unavailable(SizeUnavailable::ConsentRequired)
    );
    assert_eq!(
        size_of(&readings, "Library/Mail"),
        SizeReading::unavailable(SizeUnavailable::ConsentRequired)
    );
    assert!(matches!(
        size_of(&readings, "Music/Music"),
        SizeReading::Measured { .. }
    ));
    assert_eq!(
        size_of(&readings, "Library/Messages"),
        SizeReading::unavailable(SizeUnavailable::Absent)
    );
    let GroupValue::Available {
        allocated_bytes, ..
    } = readings.models
    else {
        panic!("{:?}", readings.models);
    };
    assert!(allocated_bytes.get() >= 9_000);
    let (bytes, _) = readings.applications.unwrap();
    assert!(bytes.get() > 0);
    // With Full Disk Access, the library and the mail store are measured.
    let readings = read_groups(
        &identity,
        &sources(FullDiskAccess::Granted),
        &HostSignatures,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert!(matches!(
        size_of(&readings, "Photos Library.photoslibrary"),
        SizeReading::Measured { .. }
    ));
    assert!(matches!(
        size_of(&readings, "Library/Mail"),
        SizeReading::Measured { .. }
    ));
    // A missing asset folder is unavailable, not zero.
    let mut missing = sources(FullDiskAccess::Granted);
    missing.assets = fixture.root.join("no-assets");
    let readings = read_groups(
        &identity,
        &missing,
        &HostSignatures,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(
        readings.models,
        GroupValue::Unavailable {
            reason: "absent",
            detail: None,
        }
    );
}
