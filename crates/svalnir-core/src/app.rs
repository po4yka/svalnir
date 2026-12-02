//! The types of the application inventory (`docs/RESOURCE_MODEL.md`
//! section 8, "Application inventory").
//!
//! The inventory lists the application bundles of the host and the data
//! that evidence connects to each one. This module has the pure parts: the
//! folders, the evidence classes, the fixed data locations, and the form of
//! a bundle identifier and of an application group. It reads no file.

use serde::{Deserialize, Serialize};

/// An application folder of the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppFolder {
    /// `/Applications`.
    Local,
    /// `/System/Applications`, on the sealed system volume.
    System,
    /// `Applications` in the home directory of the account record.
    User,
}

impl AppFolder {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::System => "system",
            Self::User => "user",
        }
    }
}

/// The evidence that connects a data entry to an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// The name of the entry is the exact bundle identifier.
    IdentifierExact,
    /// The entry is a group container of an application group that the
    /// signature of the bundle declares.
    AppGroup,
    /// The name of the entry is the bundle name, with no identifier. This is
    /// weak evidence: it is never identifier evidence, and no selection
    /// takes it by default.
    NameOnly,
}

impl EvidenceClass {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentifierExact => "identifier_exact",
            Self::AppGroup => "app_group",
            Self::NameOnly => "name_only",
        }
    }

    /// Whether the evidence is weak (`name_only`).
    #[must_use]
    pub const fn is_weak(self) -> bool {
        matches!(self, Self::NameOnly)
    }

    /// Whether a selection takes an entry of this class when the user names
    /// no entry.
    #[must_use]
    pub const fn selected_by_default(self) -> bool {
        !self.is_weak()
    }
}

/// A fixed data location of the Library of the home directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataLocation {
    /// `Library/Containers/ID`.
    Container,
    /// `Library/Group Containers/GROUP`.
    GroupContainer,
    /// `Library/Application Support/ID` or `NAME`.
    ApplicationSupport,
    /// `Library/Caches/ID` or `NAME`.
    Caches,
    /// `Library/HTTPStorages/ID` and `ID.binarycookies`.
    HttpStorage,
    /// `Library/WebKit/ID`.
    Webkit,
    /// `Library/Logs/ID` or `NAME`.
    Logs,
    /// `Library/Preferences/ID.plist`.
    Preferences,
    /// `Library/Saved Application State/ID.savedState`.
    SavedState,
    /// `Library/Application Scripts/ID`.
    ApplicationScripts,
    /// `Library/Cookies/ID.binarycookies`.
    Cookies,
}

impl DataLocation {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::GroupContainer => "group_container",
            Self::ApplicationSupport => "application_support",
            Self::Caches => "caches",
            Self::HttpStorage => "http_storage",
            Self::Webkit => "webkit",
            Self::Logs => "logs",
            Self::Preferences => "preferences",
            Self::SavedState => "saved_state",
            Self::ApplicationScripts => "application_scripts",
            Self::Cookies => "cookies",
        }
    }

    /// The parent directory of the location, relative to the home
    /// directory.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        match self {
            Self::Container => "Library/Containers",
            Self::GroupContainer => "Library/Group Containers",
            Self::ApplicationSupport => "Library/Application Support",
            Self::Caches => "Library/Caches",
            Self::HttpStorage => "Library/HTTPStorages",
            Self::Webkit => "Library/WebKit",
            Self::Logs => "Library/Logs",
            Self::Preferences => "Library/Preferences",
            Self::SavedState => "Library/Saved Application State",
            Self::ApplicationScripts => "Library/Application Scripts",
            Self::Cookies => "Library/Cookies",
        }
    }

    /// Whether macOS guards the data of another application at this
    /// location, so that only Full Disk Access opens an entry.
    #[must_use]
    pub const fn is_guarded(self) -> bool {
        matches!(self, Self::Container | Self::GroupContainer)
    }
}

/// One candidate name of a data entry: its location, the name in the
/// directory of the location, and its evidence class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataCandidate {
    /// The location.
    pub location: DataLocation,
    /// The name in [`DataLocation::directory`].
    pub name: String,
    /// The evidence class.
    pub evidence: EvidenceClass,
    /// The application group, for a group container.
    pub group: Option<String>,
}

/// The candidate names of the data of one application, in a fixed
/// sequence: the `identifier_exact` names, the group containers, then the
/// `name_only` names. `identifier` and each group must be valid
/// ([`is_valid_identifier`]); an invalid group is left out. A `name_only`
/// name that is equal to a stronger candidate of the same location is left
/// out, and so is a bundle name that is not a valid single name.
#[must_use]
pub fn data_candidates(identifier: &str, groups: &[String], name: &str) -> Vec<DataCandidate> {
    let exact = |location: DataLocation, name: String| DataCandidate {
        location,
        name,
        evidence: EvidenceClass::IdentifierExact,
        group: None,
    };
    let mut list: Vec<DataCandidate> = vec![
        exact(DataLocation::Container, identifier.to_owned()),
        exact(DataLocation::ApplicationSupport, identifier.to_owned()),
        exact(DataLocation::Caches, identifier.to_owned()),
        exact(DataLocation::HttpStorage, identifier.to_owned()),
        exact(
            DataLocation::HttpStorage,
            format!("{identifier}.binarycookies"),
        ),
        exact(DataLocation::Webkit, identifier.to_owned()),
        exact(DataLocation::Logs, identifier.to_owned()),
        exact(DataLocation::Preferences, format!("{identifier}.plist")),
        exact(DataLocation::SavedState, format!("{identifier}.savedState")),
        exact(DataLocation::ApplicationScripts, identifier.to_owned()),
        exact(DataLocation::Cookies, format!("{identifier}.binarycookies")),
    ];
    let mut seen_groups: Vec<&str> = Vec::new();
    for group in groups {
        if !is_valid_identifier(group) || seen_groups.contains(&group.as_str()) {
            continue;
        }
        seen_groups.push(group);
        list.push(DataCandidate {
            location: DataLocation::GroupContainer,
            name: group.clone(),
            evidence: EvidenceClass::AppGroup,
            group: Some(group.clone()),
        });
    }
    if is_valid_name(name) {
        for location in [
            DataLocation::ApplicationSupport,
            DataLocation::Caches,
            DataLocation::Logs,
        ] {
            let taken: bool = list
                .iter()
                .any(|other| other.location == location && other.name.eq_ignore_ascii_case(name));
            if !taken {
                list.push(DataCandidate {
                    location,
                    name: name.to_owned(),
                    evidence: EvidenceClass::NameOnly,
                    group: None,
                });
            }
        }
    }
    list
}

/// The longest valid identifier, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 255;

/// Whether `text` is a valid bundle identifier or application group: 1 to
/// 255 bytes of ASCII letters, digits, `.`, `-`, and `_`, not starting
/// with `.`. Such a text is one name of a path, never `.` or `..`.
#[must_use]
pub fn is_valid_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_IDENTIFIER_BYTES
        && !text.starts_with('.')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// Whether `name` is a valid single name of a path: not empty, not `.` or
/// `..`, with no `/` and no NUL, and at most 255 bytes.
#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IDENTIFIER_BYTES
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
}

/// Whether `identifier` is an identifier of Apple: it starts with
/// `com.apple.`, with the case of ASCII letters ignored.
#[must_use]
pub fn is_apple_identifier(identifier: &str) -> bool {
    identifier
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("com.apple."))
}

#[cfg(test)]
mod tests {
    use super::{
        DataLocation, EvidenceClass, data_candidates, is_apple_identifier, is_valid_identifier,
        is_valid_name,
    };

    #[test]
    fn an_identifier_is_one_name_of_a_path() {
        assert!(is_valid_identifier("com.example.App"));
        assert!(is_valid_identifier("ABCDE12345.group.example"));
        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "../x",
            "com example",
            "a\0b",
        ] {
            assert!(!is_valid_identifier(invalid), "{invalid:?}");
        }
        assert!(!is_valid_identifier(&"a".repeat(256)));
    }

    #[test]
    fn a_bundle_name_must_be_one_name() {
        assert!(is_valid_name("Example App"));
        for invalid in ["", ".", "..", "a/b", "a\0b"] {
            assert!(!is_valid_name(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn apple_identifiers_ignore_the_case() {
        assert!(is_apple_identifier("com.apple.Safari"));
        assert!(is_apple_identifier("COM.APPLE.x"));
        assert!(!is_apple_identifier("com.applesauce.x"));
        assert!(!is_apple_identifier("com.apple"));
    }

    #[test]
    fn candidates_have_each_class_and_no_weak_duplicate() {
        let groups = vec![
            "group.com.example".to_owned(),
            "../escape".to_owned(),
            "group.com.example".to_owned(),
        ];
        let list = data_candidates("com.example.App", &groups, "Example");
        let classes = |class: EvidenceClass| list.iter().filter(|c| c.evidence == class).count();
        assert_eq!(classes(EvidenceClass::IdentifierExact), 11);
        assert_eq!(classes(EvidenceClass::AppGroup), 1);
        assert_eq!(classes(EvidenceClass::NameOnly), 3);
        // A bundle name equal to the identifier gives no weak entry.
        let same = data_candidates("Example", &[], "example");
        assert!(same.iter().all(|c| c.evidence != EvidenceClass::NameOnly));
        // A bundle name that is not one name gives no weak entry.
        let bad = data_candidates("com.example.App", &[], "..");
        assert!(bad.iter().all(|c| c.evidence != EvidenceClass::NameOnly));
        assert!(DataLocation::Container.is_guarded());
        assert!(!DataLocation::Caches.is_guarded());
        assert!(!EvidenceClass::NameOnly.selected_by_default());
        assert!(EvidenceClass::AppGroup.selected_by_default());
    }
}
