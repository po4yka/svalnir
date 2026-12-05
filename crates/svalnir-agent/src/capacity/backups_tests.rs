use std::fs;
use std::path::{Path, PathBuf};

use super::backups::{
    BACKUP_FOLDER, BackupUnavailable, DeviceBackup, DeviceBackupReport, MAX_BACKUP_INFO_BYTES,
    read_device_backups,
};
use svalnir_core::time::WallTime;

use crate::scan::{FullDiskAccess, GuardedArea};

const INFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Device Name</key>
	<string>Fixture Phone</string>
	<key>Product Version</key>
	<string>19.1</string>
	<key>Last Backup Date</key>
	<date>2026-11-01T10:00:00Z</date>
</dict>
</plist>
"#;

fn backup_root(home: &Path) -> PathBuf {
    let root: PathBuf = home.join(BACKUP_FOLDER);
    fs::create_dir_all(&root).unwrap();
    root
}

fn unknown(folder: &str) -> DeviceBackup {
    DeviceBackup {
        folder: folder.to_owned(),
        device_name: None,
        system_version: None,
        last_backup: None,
    }
}

#[test]
fn without_full_disk_access_the_list_is_unavailable_and_not_empty() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(backup_root(home.path()).join("a")).unwrap();
    for access in [FullDiskAccess::NotGranted, FullDiskAccess::Unknown] {
        assert_eq!(
            read_device_backups(home.path(), access),
            DeviceBackupReport::Unavailable {
                cause: BackupUnavailable::ConsentRequired,
                area: Some(GuardedArea::DeviceBackups),
            }
        );
    }
}

#[test]
fn an_absent_backup_folder_gives_an_empty_list() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(
        read_device_backups(home.path(), FullDiskAccess::Granted),
        DeviceBackupReport::Available {
            backups: Vec::new(),
            omitted: 0,
        }
    );
}

#[test]
fn each_backup_folder_is_listed_and_a_bad_info_plist_gives_unknown() {
    let home = tempfile::tempdir().unwrap();
    let root: PathBuf = backup_root(home.path());
    for name in ["a-valid", "b-malformed", "c-oversized", "d-absent"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    fs::write(root.join("a-valid/Info.plist"), INFO).unwrap();
    fs::write(root.join("b-malformed/Info.plist"), "<plist><dict><key>").unwrap();
    let mut oversized: Vec<u8> = INFO.as_bytes().to_vec();
    oversized.resize(usize::try_from(MAX_BACKUP_INFO_BYTES).unwrap() + 1, b'\n');
    fs::write(root.join("c-oversized/Info.plist"), oversized).unwrap();
    fs::write(root.join("not-a-folder"), "x").unwrap();
    let DeviceBackupReport::Available { backups, omitted } =
        read_device_backups(home.path(), FullDiskAccess::Granted)
    else {
        panic!("the list is available");
    };
    assert_eq!(omitted, 0);
    assert_eq!(backups.len(), 4);
    if cfg!(target_os = "macos") {
        assert_eq!(backups[0].device_name.as_deref(), Some("Fixture Phone"));
        assert_eq!(backups[0].system_version.as_deref(), Some("19.1"));
        assert_eq!(
            backups[0].last_backup.map(WallTime::unix_seconds),
            Some(1_793_527_200)
        );
    }
    assert_eq!(backups[1], unknown("b-malformed"));
    assert_eq!(backups[2], unknown("c-oversized"));
    assert_eq!(backups[3], unknown("d-absent"));
}
