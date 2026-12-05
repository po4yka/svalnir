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
    /// `Library/Containers`: the containers of sandboxed applications.
    /// Since macOS 14, a read of the data of another application asks the
    /// user.
    Containers,
    /// `Library/Group Containers`: the shared containers of application
    /// groups, under the same control as [`GuardedArea::Containers`].
    GroupContainers,
    /// `Library/CloudStorage`: the folders of the File Provider domains of
    /// cloud storage applications.
    CloudStorage,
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
    pub const ALL: [Self; 12] = [
        Self::Mail,
        Self::Messages,
        Self::Safari,
        Self::IcloudDrive,
        Self::PhotosLibrary,
        Self::Calendars,
        Self::Contacts,
        Self::DeviceBackups,
        Self::Containers,
        Self::GroupContainers,
        Self::CloudStorage,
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
            Self::Containers => "Application containers",
            Self::GroupContainers => "Group containers",
            Self::CloudStorage => "Cloud storage",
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
            Self::Containers => &["Library", "Containers"],
            Self::GroupContainers => &["Library", "Group Containers"],
            Self::CloudStorage => &["Library", "CloudStorage"],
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

/// The names of a path, with the prefix `/System/Volumes/Data` removed: the
/// data volume of macOS has each user directory also at that path, through
/// the firmlinks of the system volume, so `/System/Volumes/Data/Users/ada`
/// is the home directory `/Users/ada`.
fn gate_names(path: &[u8]) -> Vec<&[u8]> {
    const DATA_VOLUME: [&[u8]; 3] = [b"System", b"Volumes", b"Data"];
    let mut all: Vec<&[u8]> = names(path);
    let on_data_volume: bool = all.len() > DATA_VOLUME.len()
        && all
            .iter()
            .zip(DATA_VOLUME)
            .all(|(name, prefix)| name.eq_ignore_ascii_case(prefix));
    if on_data_volume {
        all.drain(..DATA_VOLUME.len());
    }
    all
}

/// Whether two names of the home directory path can be the same name. The
/// case of ASCII letters is ignored. Two names that differ count as the
/// same when one of them has a byte that is not ASCII: they can be the same
/// name in two Unicode normalization forms (macOS keeps a name as it was
/// written, and the account record and a path can use different forms).
/// The gate then closes in doubt, which opens nothing.
fn home_name_matches(left: &[u8], right: &[u8]) -> bool {
    left.eq_ignore_ascii_case(right) || !left.is_ascii() || !right.is_ascii()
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
    /// case of ASCII letters ignored, as on a volume that ignores case. A
    /// path through the data volume (`/System/Volumes/Data`) is the same
    /// path, and a name of the home directory path that is not ASCII
    /// matches in doubt (`home_name_matches`). A caller that walks below
    /// a root gives the path with the root resolved
    /// ([`ConsentGate::resolved_root`]), so a symbolic link in the root
    /// path does not hide an area.
    pub fn closed_area(&self, path: &[u8]) -> Option<GuardedArea> {
        if self.full_disk_access.opens_gated_areas() {
            return None;
        }
        let home: Vec<&[u8]> = gate_names(self.home.as_bytes());
        let all: Vec<&[u8]> = gate_names(path);
        let relative: &[&[u8]] = all.get(home.len()..)?;
        let in_home: bool = all
            .iter()
            .zip(&home)
            .all(|(left, right)| home_name_matches(left, right));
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
        let home: Vec<&[u8]> = gate_names(self.home.as_bytes());
        let all: Vec<&[u8]> = gate_names(path);
        if all.len() != home.len() + 1
            || !all
                .iter()
                .zip(&home)
                .all(|(left, right)| home_name_matches(left, right))
        {
            return None;
        }
        let name: &[u8] = all.last()?;
        self.left_out
            .iter()
            .find(|folder| folder.folder_name().as_bytes().eq_ignore_ascii_case(name))
            .map(|folder| GuardedArea::of_folder(*folder))
    }

    /// The path of `root` with each symbolic link resolved, when it is
    /// different from `root`: the path that the gate compares for a walk
    /// below `root`. `None` when the path is the same or cannot be
    /// resolved; the gate then compares `root` as given.
    pub fn resolved_root(root: &[u8]) -> Option<Vec<u8>> {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let resolved: Vec<u8> = std::fs::canonicalize(std::ffi::OsStr::from_bytes(root))
            .ok()?
            .into_os_string()
            .into_vec();
        (resolved != root).then_some(resolved)
    }

    pub fn gates_below(&self, path: &[u8]) -> bool {
        let home: Vec<&[u8]> = gate_names(self.home.as_bytes());
        let all: Vec<&[u8]> = gate_names(path);
        let closed: &[GuardedArea] = if self.full_disk_access.opens_gated_areas() {
            &[]
        } else {
            &GuardedArea::ALL
        };
        let left_out = self
            .left_out
            .iter()
            .map(|folder| GuardedArea::of_folder(*folder));
        closed.iter().copied().chain(left_out).any(|area| {
            let expected: &[&str] = area.names();
            all.len() < home.len() + expected.len()
                && all
                    .iter()
                    .enumerate()
                    .all(|(position, actual)| match home.get(position) {
                        Some(name) => home_name_matches(actual, name),
                        None => expected
                            .get(position - home.len())
                            .is_some_and(|name| name_matches(name, actual)),
                    })
        })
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
        let cases: [(&[u8], GuardedArea); 12] = [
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
            (b"/Users/ada/Library/Containers", GuardedArea::Containers),
            (
                b"/Users/ada/Library/Group Containers",
                GuardedArea::GroupContainers,
            ),
            (
                b"/Users/ada/Library/CloudStorage",
                GuardedArea::CloudStorage,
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

    #[test]
    fn a_path_through_the_data_volume_is_the_same_path() {
        let closed = gate(FullDiskAccess::NotGranted);
        assert_eq!(
            closed.closed_area(b"/System/Volumes/Data/Users/ada/Library/Mail"),
            Some(GuardedArea::Mail)
        );
        assert_eq!(
            closed.closed_area_containing(b"/System/Volumes/Data/Users/ada/Library/Safari/x"),
            Some(GuardedArea::Safari)
        );
        let mut on_data = gate(FullDiskAccess::NotGranted);
        on_data.home =
            LosslessPath::from_bytes(b"/System/Volumes/Data/Users/ada".to_vec()).unwrap();
        assert_eq!(
            on_data.closed_area(b"/Users/ada/Library/Mail"),
            Some(GuardedArea::Mail)
        );
        // `/System/Volumes/Data` alone is not a home directory path.
        assert_eq!(closed.closed_area(b"/System/Volumes/Data"), None);
    }

    #[test]
    fn a_home_name_that_is_not_ascii_closes_in_doubt() {
        let mut closed = gate(FullDiskAccess::NotGranted);
        // `é` precomposed (NFC) in the account record.
        closed.home = LosslessPath::from_bytes(b"/Users/ren\xc3\xa9".to_vec()).unwrap();
        // `e` and a combining acute accent (NFD) in the path.
        assert_eq!(
            closed.closed_area(b"/Users/rene\xcc\x81/Library/Mail"),
            Some(GuardedArea::Mail)
        );
        let mut left_out = closed.clone();
        left_out.full_disk_access = FullDiskAccess::Granted;
        left_out.left_out = vec![svalnir_core::config::GuardedFolder::Desktop];
        assert_eq!(
            left_out.left_out_area(b"/Users/rene\xcc\x81/Desktop"),
            Some(GuardedArea::Desktop)
        );
        // An ASCII name that differs is another path.
        assert_eq!(
            closed.closed_area(b"/Volumes/ren\xc3\xa9/Library/Mail"),
            None
        );
    }
}
