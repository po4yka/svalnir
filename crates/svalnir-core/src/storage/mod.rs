//! Storage categories and the path classifier.
//!
//! `docs/RESOURCE_MODEL.md` section 8, "Storage categories", owns the list,
//! its version, and its rules. This module has the closed list
//! ([`StorageCategory`]), the rules of the classifier ([`StorageRule`]), and
//! the classifier ([`Classifier`]), which assigns one category to a path.
//!
//! The classifier is pure. It reads the path of an object and, for a layout
//! of a generated directory, asks a [`MarkerProbe`] of the caller whether a
//! marker entry is present; it opens no file and reads no content.
//!
//! A category is an attribution for a person. It is not a policy input, it
//! is not a root of a cleanup rule, and it never permits a removal.

mod classify;
mod kinds;
mod rules;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use classify::{Classification, Classifier, ClassifierContext, LeafKind, Placement, RuleId};
pub use kinds::FileKind;
pub use rules::{
    BUILTIN_RULE_COUNT, BUILTIN_RULES, DirectoryLayout, Marker, MarkerKind, MarkerProbe, MatchKind,
    Matcher, NoMarkers, StorageRule,
};

/// The version of the category list of `docs/RESOURCE_MODEL.md` section 8.
/// A saved scan records it; the totals of two versions are not comparable.
pub const CATEGORY_LIST_VERSION: u32 = 1;

/// The number of categories of the list.
pub const CATEGORY_COUNT: usize = 12;

/// One storage category of the closed list. The serialized spelling is the
/// stable identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageCategory {
    /// Application bundles in an application folder, and the data that an
    /// application keeps in the Library of the user.
    Applications,
    /// Toolchains, SDKs, simulators, other data of developer tools, and the
    /// content of a configured project search root.
    DeveloperData,
    /// A directory of a layout of `project.dependency-directory`, and a
    /// project directory of Xcode `DerivedData`.
    BuildOutput,
    /// A cache directory of a producer or of an application.
    Caches,
    /// The disk images and data directories of a container engine or of a
    /// virtual machine tool.
    ContainerStorage,
    /// `Desktop`, `Documents`, and `Downloads` of the home directory.
    Documents,
    /// `Pictures` of the home directory.
    Pictures,
    /// `Movies` and `Music` of the home directory.
    Media,
    /// The local content of the cloud folders of the user.
    CloudFolders,
    /// The Trash of the user.
    Trash,
    /// The fallback outside the home directory.
    System,
    /// The fallback in the home directory.
    Other,
}

impl StorageCategory {
    /// Each category, in the order of the table of the specification.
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

    /// The position in [`StorageCategory::ALL`], from 0.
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

    /// The stable identifier, which is the serialized spelling.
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

    /// The display name.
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

    /// Whether the category is a fallback: no location contains the object.
    pub const fn is_fallback(self) -> bool {
        matches!(self, Self::System | Self::Other)
    }
}

/// How sure a rule is that its locations have the data of its category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The location is documented for this data.
    High,
    /// The location usually has this data, and can have other data.
    Medium,
    /// The match is a hint only, for example a file name extension.
    Low,
}

impl Confidence {
    /// The stable name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}
