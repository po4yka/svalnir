use std::path::Path;

use serde::Serialize;
use svalnir_core::time::WallTime;

use crate::apps::bundle::read_bounded;
use crate::scan::{FullDiskAccess, GuardedArea};

pub const BACKUP_FOLDER: &str = "Library/Application Support/MobileSync/Backup";
pub const MAX_BACKUP_INFO_BYTES: u64 = 4 << 20;
pub const MAX_DEVICE_BACKUPS: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeviceBackup {
    pub folder: String,
    pub device_name: Option<String>,
    pub system_version: Option<String>,
    pub last_backup: Option<WallTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupUnavailable {
    ConsentRequired,
    PermissionDenied,
    NotReadable,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum DeviceBackupReport {
    Available {
        backups: Vec<DeviceBackup>,
        omitted: u64,
    },
    Unavailable {
        cause: BackupUnavailable,
        area: Option<GuardedArea>,
    },
}

const PLIST_EPOCH_UNIX_SECONDS: f64 = 978_307_200.0;

#[must_use]
pub fn read_device_backups(home: &Path, access: FullDiskAccess) -> DeviceBackupReport {
    if !access.opens_gated_areas() {
        return DeviceBackupReport::Unavailable {
            cause: BackupUnavailable::ConsentRequired,
            area: Some(GuardedArea::DeviceBackups),
        };
    }
    let folder = home.join(BACKUP_FOLDER);
    let unavailable =
        |cause: BackupUnavailable| DeviceBackupReport::Unavailable { cause, area: None };
    let listing = match std::fs::read_dir(&folder) {
        Ok(listing) => listing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return DeviceBackupReport::Available {
                backups: Vec::new(),
                omitted: 0,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return unavailable(BackupUnavailable::PermissionDenied);
        }
        Err(_) => return unavailable(BackupUnavailable::NotReadable),
    };
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for entry in listing {
        let Ok(entry) = entry else {
            return unavailable(BackupUnavailable::NotReadable);
        };
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            names.push(entry.file_name());
        }
    }
    names.sort();
    let omitted: u64 =
        u64::try_from(names.len().saturating_sub(MAX_DEVICE_BACKUPS)).unwrap_or(u64::MAX);
    let backups: Vec<DeviceBackup> = names
        .iter()
        .take(MAX_DEVICE_BACKUPS)
        .map(|name| read_backup(&folder.join(name), name.to_string_lossy().into_owned()))
        .collect();
    DeviceBackupReport::Available { backups, omitted }
}

fn read_backup(folder: &Path, name: String) -> DeviceBackup {
    let mut backup = DeviceBackup {
        folder: name,
        device_name: None,
        system_version: None,
        last_backup: None,
    };
    let Ok(bytes) = read_bounded(&folder.join("Info.plist"), MAX_BACKUP_INFO_BYTES) else {
        return backup;
    };
    let Some(values) = parse(&bytes) else {
        return backup;
    };
    (
        backup.device_name,
        backup.system_version,
        backup.last_backup,
    ) = values;
    backup
}

type BackupValues = (Option<String>, Option<String>, Option<WallTime>);

#[cfg(target_os = "macos")]
fn parse(bytes: &[u8]) -> Option<BackupValues> {
    use crate::apps::native::{PlistValue, dictionary_values};
    let mut values = dictionary_values(
        bytes,
        &["Device Name", "Product Version", "Last Backup Date"],
    )?
    .into_iter();
    let text = |value: Option<Option<PlistValue>>| match value.flatten() {
        Some(PlistValue::Text(text)) => Some(text),
        _ => None,
    };
    let device: Option<String> = text(values.next());
    let version: Option<String> = text(values.next());
    let date: Option<WallTime> = match values.next().flatten() {
        Some(PlistValue::Date(seconds)) => wall_time_of(seconds),
        _ => None,
    };
    Some((device, version, date))
}

#[cfg(not(target_os = "macos"))]
fn parse(_bytes: &[u8]) -> Option<BackupValues> {
    None
}

#[cfg_attr(not(target_os = "macos"), expect(dead_code, reason = "macOS only"))]
fn wall_time_of(seconds: f64) -> Option<WallTime> {
    let unix: f64 = (seconds + PLIST_EPOCH_UNIX_SECONDS).floor();
    if !unix.is_finite() || unix.abs() > 1e15 {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the value is finite and in range"
    )]
    let whole: i64 = unix as i64;
    WallTime::from_unix(whole, 0).ok()
}
