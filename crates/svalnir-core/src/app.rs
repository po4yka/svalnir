use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppFolder {
    Local,
    System,
    User,
}

impl AppFolder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::System => "system",
            Self::User => "user",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    IdentifierExact,
    AppGroup,
    NameOnly,
}

impl EvidenceClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdentifierExact => "identifier_exact",
            Self::AppGroup => "app_group",
            Self::NameOnly => "name_only",
        }
    }

    #[must_use]
    pub const fn is_weak(self) -> bool {
        matches!(self, Self::NameOnly)
    }

    #[must_use]
    pub const fn selected_by_default(self) -> bool {
        !self.is_weak()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataLocation {
    Container,
    GroupContainer,
    ApplicationSupport,
    Caches,
    HttpStorage,
    Webkit,
    Logs,
    Preferences,
    SavedState,
    ApplicationScripts,
    Cookies,
}

impl DataLocation {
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

    #[must_use]
    pub const fn is_guarded(self) -> bool {
        matches!(self, Self::Container | Self::GroupContainer)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataCandidate {
    pub location: DataLocation,
    pub name: String,
    pub evidence: EvidenceClass,
    pub group: Option<String>,
}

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

pub const MAX_IDENTIFIER_BYTES: usize = 255;

#[must_use]
pub fn is_valid_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_IDENTIFIER_BYTES
        && !text.starts_with('.')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[must_use]
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IDENTIFIER_BYTES
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
}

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
        let same = data_candidates("Example", &[], "example");
        assert!(same.iter().all(|c| c.evidence != EvidenceClass::NameOnly));
        let bad = data_candidates("com.example.App", &[], "..");
        assert!(bad.iter().all(|c| c.evidence != EvidenceClass::NameOnly));
        assert!(DataLocation::Container.is_guarded());
        assert!(!DataLocation::Caches.is_guarded());
        assert!(!EvidenceClass::NameOnly.selected_by_default());
        assert!(EvidenceClass::AppGroup.selected_by_default());
    }
}
