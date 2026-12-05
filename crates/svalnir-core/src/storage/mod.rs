mod classify;
mod kinds;
mod labels;
mod rules;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use classify::{Classification, Classifier, ClassifierContext, LeafKind, Placement, RuleId};
pub use kinds::{FileKind, PersonalKind};
pub use labels::{INSTALLER_BUNDLE_PREFIX, ItemLabel, SOFTWARE_UPDATE_FOLDERS, is_installer_item};
pub use rules::{
    BUILTIN_RULE_COUNT, BUILTIN_RULES, DirectoryLayout, Marker, MarkerKind, MarkerProbe, MatchKind,
    Matcher, NoMarkers, StorageRule,
};

pub const CATEGORY_LIST_VERSION: u32 = 1;

pub const CATEGORY_COUNT: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageCategory {
    Applications,
    DeveloperData,
    BuildOutput,
    Caches,
    ContainerStorage,
    Documents,
    Pictures,
    Media,
    CloudFolders,
    Trash,
    System,
    Other,
}

impl StorageCategory {
    pub const ALL: [Self; CATEGORY_COUNT] = [
        Self::Applications,
        Self::DeveloperData,
        Self::BuildOutput,
        Self::Caches,
        Self::ContainerStorage,
        Self::Documents,
        Self::Pictures,
        Self::Media,
        Self::CloudFolders,
        Self::Trash,
        Self::System,
        Self::Other,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::Applications => 0,
            Self::DeveloperData => 1,
            Self::BuildOutput => 2,
            Self::Caches => 3,
            Self::ContainerStorage => 4,
            Self::Documents => 5,
            Self::Pictures => 6,
            Self::Media => 7,
            Self::CloudFolders => 8,
            Self::Trash => 9,
            Self::System => 10,
            Self::Other => 11,
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::Applications => "applications",
            Self::DeveloperData => "developer_data",
            Self::BuildOutput => "build_output",
            Self::Caches => "caches",
            Self::ContainerStorage => "container_storage",
            Self::Documents => "documents",
            Self::Pictures => "pictures",
            Self::Media => "media",
            Self::CloudFolders => "cloud_folders",
            Self::Trash => "trash",
            Self::System => "system",
            Self::Other => "other",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Applications => "Applications",
            Self::DeveloperData => "Developer data",
            Self::BuildOutput => "Build output",
            Self::Caches => "Caches",
            Self::ContainerStorage => "Container storage",
            Self::Documents => "Documents",
            Self::Pictures => "Pictures",
            Self::Media => "Media",
            Self::CloudFolders => "Cloud folders",
            Self::Trash => "Trash",
            Self::System => "System",
            Self::Other => "Other",
        }
    }

    pub const fn is_fallback(self) -> bool {
        matches!(self, Self::System | Self::Other)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}
