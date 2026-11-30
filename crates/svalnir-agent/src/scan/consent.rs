//! The consent-gated areas of the home directory
//! (`docs/RESOURCE_MODEL.md` section 8, "Consent-gated areas").
//!
//! macOS guards the data of some applications with a privacy control that
//! only Full Disk Access opens. When the scanning process does not have
//! Full Disk Access, the scan does not open a directory of such an area: it
//! records the directory as a region with the cause `consent_required` and
//! the name of the area, and continues. The scan thus never causes a
//! privacy prompt for these areas, and a gated area makes the coverage
//! partial; it is not zero bytes.

use serde::{Deserialize, Serialize};
use svalnir_core::config::GuardedFolder;
use svalnir_core::file::LosslessPath;

/// Whether the scanning process has Full Disk Access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullDiskAccess {
    /// A probe read a protected location, and the system refused none.
    Granted,
    /// The system refused a read of a protected location.
    NotGranted,
    /// No probe gave a result. The scan treats it as not granted.
    Unknown,
}

impl FullDiskAccess {
    /// Whether the scan opens a gated area.
    pub const fn opens_gated_areas(self) -> bool {
        matches!(self, Self::Granted)
    }
}

/// One consent-gated area of the home directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardedArea {
    /// `Library/Mail`.
    Mail,
    /// `Library/Messages`.
    Messages,
    /// `Library/Safari`.
    Safari,
    /// `Library/Mobile Documents`, the iCloud Drive folder.
    IcloudDrive,
    /// A photo library: `Pictures/*.photoslibrary`.
    PhotosLibrary,
    /// `Library/Calendars`.
    Calendars,
    /// `Library/Application Support/AddressBook`.
    Contacts,
    /// `Library/Application Support/MobileSync`, the device backups.
    DeviceBackups,
    /// `.Trash`.
    Trash,
    /// `Desktop`, a guarded folder of `[scan].guarded_folders`.
    Desktop,
    /// `Documents`, a guarded folder of `[scan].guarded_folders`.
    Documents,
    /// `Downloads`, a guarded folder of `[scan].guarded_folders`.
    Downloads,
}

impl GuardedArea {
    /// Each area, in a fixed sequence.
    pub const ALL: [Self; 9] = [
        Self::Mail,
        Self::Messages,
        Self::Safari,
        Self::IcloudDrive,
        Self::PhotosLibrary,
        Self::Calendars,
        Self::Contacts,
        Self::DeviceBackups,
        Self::Trash,
    ];

    /// The name for a person.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Mail => "Mail",
            Self::Messages => "Messages",
            Self::Safari => "Safari",
            Self::IcloudDrive => "iCloud Drive",
            Self::PhotosLibrary => "Photos library",
            Self::Calendars => "Calendars",
            Self::Contacts => "Contacts",
            Self::DeviceBackups => "Device backups",
            Self::Trash => "Trash",
            Self::Desktop => "Desktop",
            Self::Documents => "Documents",
            Self::Downloads => "Downloads",
        }
    }

    /// The path of the area relative to the home directory, as names. The
    /// name `*.photoslibrary` is a pattern: each name with that extension.
    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::Mail => &["Library", "Mail"],
            Self::Messages => &["Library", "Messages"],
            Self::Safari => &["Library", "Safari"],
            Self::IcloudDrive => &["Library", "Mobile Documents"],
            Self::PhotosLibrary => &["Pictures", "*.photoslibrary"],
            Self::Calendars => &["Library", "Calendars"],
            Self::Contacts => &["Library", "Application Support", "AddressBook"],
            Self::DeviceBackups => &["Library", "Application Support", "MobileSync"],
            Self::Trash => &[".Trash"],
            Self::Desktop => &["Desktop"],
            Self::Documents => &["Documents"],
            Self::Downloads => &["Downloads"],
        }
    }

    /// The area of a guarded folder.
    pub const fn of_folder(folder: GuardedFolder) -> Self {
        match folder {
            GuardedFolder::Desktop => Self::Desktop,
            GuardedFolder::Documents => Self::Documents,
            GuardedFolder::Downloads => Self::Downloads,
        }
    }
}

/// The consent gate of one scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentGate {
    /// The home directory of the account record of the user. The areas are
    /// below it.
    pub home: LosslessPath,
    /// Whether the scanning process has Full Disk Access.
    pub full_disk_access: FullDiskAccess,
    /// The guarded folders that the choice of `[scan].guarded_folders`
    /// leaves out (`docs/POLICY_SPEC.md` section 3). The scan does not open
    /// them, with or without Full Disk Access.
    pub left_out: Vec<GuardedFolder>,
}

/// The names of a path, with no empty name and no `.`; `..` removes the
/// name before it.
fn names(path: &[u8]) -> Vec<&[u8]> {
    let mut result: Vec<&[u8]> = Vec::new();
    for name in path.split(|byte| *byte == b'/') {
        match name {
            b"" | b"." => {}
            b".." => {
                result.pop();
            }
            other => result.push(other),
        }
    }
    result
}

fn name_matches(expected: &str, actual: &[u8]) -> bool {
    match expected.strip_prefix('*') {
        Some(suffix) => {
            actual.len() > suffix.len()
                && actual[actual.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
        }
        None => expected.as_bytes().eq_ignore_ascii_case(actual),
    }
}

impl ConsentGate {
    /// The gated area whose path is `path`, when the gate is closed: the
    /// process does not have Full Disk Access. Names are compared with the
    /// case of ASCII letters ignored, as on a volume that ignores case.
    pub fn closed_area(&self, path: &[u8]) -> Option<GuardedArea> {
        if self.full_disk_access.opens_gated_areas() {
            return None;
        }
        let home: Vec<&[u8]> = names(self.home.as_bytes());
        let all: Vec<&[u8]> = names(path);
        let relative: &[&[u8]] = all.get(home.len()..)?;
        let in_home: bool = all
            .iter()
            .zip(&home)
            .all(|(left, right)| left.eq_ignore_ascii_case(right));
        if !in_home || all.len() < home.len() {
            return None;
        }
        GuardedArea::ALL.into_iter().find(|area| {
            let expected: &[&str] = area.names();
            expected.len() == relative.len()
                && expected
                    .iter()
                    .zip(relative)
                    .all(|(expected, actual)| name_matches(expected, actual))
        })
    }

    /// The left-out guarded folder whose path is `path`. Names are compared
    /// with the case of ASCII letters ignored. A path below the folder is
    /// not one: a scan root in a left-out folder opens it, because the user
    /// asked for that folder.
    pub fn left_out_area(&self, path: &[u8]) -> Option<GuardedArea> {
        let home: Vec<&[u8]> = names(self.home.as_bytes());
        let all: Vec<&[u8]> = names(path);
        if all.len() != home.len() + 1
            || !all
                .iter()
                .zip(&home)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
        {
            return None;
        }
        let name: &[u8] = all.last()?;
        self.left_out
            .iter()
            .find(|folder| folder.folder_name().as_bytes().eq_ignore_ascii_case(name))
            .map(|folder| GuardedArea::of_folder(*folder))
    }

    /// The gated area that contains `path` or is `path`, when the gate is
    /// closed. The scan does not start at a root in a closed area.
    pub fn closed_area_containing(&self, path: &[u8]) -> Option<GuardedArea> {
        let all: Vec<&[u8]> = names(path);
        (1..=all.len()).find_map(|length| {
            let mut prefix: Vec<u8> = Vec::new();
            for name in &all[..length] {
                prefix.push(b'/');
                prefix.extend_from_slice(name);
            }
            self.closed_area(&prefix)
        })
    }
}

#[cfg(test)]
mod tests {
    use svalnir_core::file::LosslessPath;

    use super::{ConsentGate, FullDiskAccess, GuardedArea};

    fn gate(access: FullDiskAccess) -> ConsentGate {
        ConsentGate {
            home: LosslessPath::from_bytes(b"/Users/ada".to_vec()).unwrap(),
            full_disk_access: access,
            left_out: Vec::new(),
        }
    }

    #[test]
    fn each_area_of_the_table_is_closed_without_full_disk_access() {
        let closed = gate(FullDiskAccess::NotGranted);
        let cases: [(&[u8], GuardedArea); 9] = [
            (b"/Users/ada/Library/Mail", GuardedArea::Mail),
            (b"/Users/ada/Library/Messages", GuardedArea::Messages),
            (b"/Users/ada/Library/Safari", GuardedArea::Safari),
            (
                b"/Users/ada/Library/Mobile Documents",
                GuardedArea::IcloudDrive,
            ),
            (
                b"/Users/ada/Pictures/Photos Library.photoslibrary",
                GuardedArea::PhotosLibrary,
            ),
            (b"/Users/ada/Library/Calendars", GuardedArea::Calendars),
            (
                b"/Users/ada/Library/Application Support/AddressBook",
                GuardedArea::Contacts,
            ),
            (
                b"/Users/ada/Library/Application Support/MobileSync",
                GuardedArea::DeviceBackups,
            ),
            (b"/Users/ada/.Trash", GuardedArea::Trash),
        ];
        for (path, area) in cases {
            assert_eq!(closed.closed_area(path), Some(area));
        }
        assert_eq!(
            closed.closed_area(b"/users/ADA/library/mail"),
            Some(GuardedArea::Mail)
        );
        assert_eq!(closed.closed_area(b"/Users/ada/Library"), None);
        assert_eq!(closed.closed_area(b"/Users/ada/Library/Mail/V10"), None);
        assert_eq!(closed.closed_area(b"/Users/bob/Library/Mail"), None);
        assert_eq!(
            closed.closed_area(b"/Users/ada/Pictures/.photoslibrary"),
            None
        );
    }

    #[test]
    fn granted_access_opens_each_area_and_unknown_access_does_not() {
        assert_eq!(
            gate(FullDiskAccess::Granted).closed_area(b"/Users/ada/Library/Mail"),
            None
        );
        assert_eq!(
            gate(FullDiskAccess::Unknown).closed_area(b"/Users/ada/Library/Mail"),
            Some(GuardedArea::Mail)
        );
    }

    #[test]
    fn a_left_out_folder_is_its_area_and_a_path_below_it_is_not() {
        use svalnir_core::config::GuardedFolder;
        let mut gate = gate(FullDiskAccess::Granted);
        gate.left_out = vec![GuardedFolder::Documents, GuardedFolder::Downloads];
        assert_eq!(
            gate.left_out_area(b"/Users/ada/Documents"),
            Some(GuardedArea::Documents)
        );
        assert_eq!(
            gate.left_out_area(b"/users/ADA/downloads"),
            Some(GuardedArea::Downloads)
        );
        assert_eq!(gate.left_out_area(b"/Users/ada/Desktop"), None);
        assert_eq!(gate.left_out_area(b"/Users/ada/Documents/a"), None);
        assert_eq!(gate.left_out_area(b"/Users/bob/Documents"), None);
        // A left-out folder is not a consent-gated area of Full Disk Access.
        assert_eq!(gate.closed_area(b"/Users/ada/Documents"), None);
    }

    #[test]
    fn a_root_in_an_area_is_in_a_closed_area() {
        let closed = gate(FullDiskAccess::NotGranted);
        assert_eq!(
            closed.closed_area_containing(b"/Users/ada/Library/Mail/V10/x"),
            Some(GuardedArea::Mail)
        );
        assert_eq!(closed.closed_area_containing(b"/Users/ada"), None);
        assert_eq!(closed.closed_area_containing(b"/"), None);
    }
}
