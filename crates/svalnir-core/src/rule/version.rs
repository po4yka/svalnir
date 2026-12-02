//! The version names of the data of a rule, and their order.
//!
//! `docs/CLEANUP_RULES.md` section 12 owns the contract: the device support
//! folders of Xcode (backlog task `RULE-10`) and the declaration form
//! "versioned installation" (backlog task `RULE-15`) compare the version
//! names of directories. The order is a pure function of the text: it reads
//! no file and runs no tool.
//!
//! A version is a release of one to eight numbers separated by `.`, with an
//! optional pre-release after `-` and an optional build after `+`, as
//! `1.2.0-beta.1+42`. A leading `v` is accepted. The release numbers compare
//! as numbers, and a missing number is zero, so `1.2` and `1.2.0` are equal.
//! A version with a pre-release is lower than the same release with none.
//! The identifiers of two pre-releases, separated by `.` or `-`, compare one
//! by one: two numbers as numbers, a number lower than a text, two texts by
//! their bytes, and a shorter list that is a prefix of the other is lower.
//! The build is not part of the order.

use std::cmp::Ordering;

/// The largest number of release numbers of one version.
pub const MAX_RELEASE_PARTS: usize = 8;

/// The largest number of pre-release identifiers of one version.
pub const MAX_PRE_RELEASE_PARTS: usize = 8;

/// One identifier of a pre-release.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreRelease {
    Number(u64),
    Text(String),
}

impl PreRelease {
    fn compare(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => left.cmp(right),
            (Self::Number(_), Self::Text(_)) => Ordering::Less,
            (Self::Text(_), Self::Number(_)) => Ordering::Greater,
            (Self::Text(left), Self::Text(right)) => left.as_bytes().cmp(right.as_bytes()),
        }
    }
}

/// A parsed version name.
#[derive(Debug, Clone)]
pub struct Version {
    release: Vec<u64>,
    pre_release: Vec<PreRelease>,
}

impl Version {
    /// The version of `text`, or `None` when `text` is not a version.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text: &str = text.strip_prefix('v').unwrap_or(text);
        let (text, build): (&str, Option<&str>) = match text.split_once('+') {
            Some((head, build)) => (head, Some(build)),
            None => (text, None),
        };
        if build.is_some_and(|build| {
            build.is_empty()
                || !build
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
        }) {
            return None;
        }
        let (release_text, pre_text): (&str, Option<&str>) = match text.split_once('-') {
            Some((release, pre)) => (release, Some(pre)),
            None => (text, None),
        };
        let release: Vec<u64> = release_text
            .split('.')
            .map(|part| {
                (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| part.parse::<u64>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<u64>>>()?;
        if release.is_empty() || release.len() > MAX_RELEASE_PARTS {
            return None;
        }
        let pre_release: Vec<PreRelease> = match pre_text {
            None => Vec::new(),
            Some(pre) => pre
                .split(['.', '-'])
                .map(|part| {
                    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                        None
                    } else if part.bytes().all(|byte| byte.is_ascii_digit()) {
                        part.parse::<u64>().ok().map(PreRelease::Number)
                    } else {
                        Some(PreRelease::Text(part.to_owned()))
                    }
                })
                .collect::<Option<Vec<PreRelease>>>()?,
        };
        if pre_text.is_some()
            && (pre_release.is_empty() || pre_release.len() > MAX_PRE_RELEASE_PARTS)
        {
            return None;
        }
        Some(Self {
            release,
            pre_release,
        })
    }

    /// The version of the first part of `name`, between spaces, that has
    /// only ASCII digits and `.` and starts with a digit, as `17.0.3` of
    /// `iPhone15,2 17.0.3 (21A360)`. `None` when no part has that form.
    #[must_use]
    pub fn first_numeric_part(name: &str) -> Option<Self> {
        name.split(' ')
            .find(|part| {
                part.bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_digit())
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'.')
            })
            .and_then(Self::parse)
    }

    /// Whether the version has a pre-release.
    #[must_use]
    pub fn is_pre_release(&self) -> bool {
        !self.pre_release.is_empty()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let length: usize = self.release.len().max(other.release.len());
        for index in 0..length {
            let left: u64 = self.release.get(index).copied().unwrap_or(0);
            let right: u64 = other.release.get(index).copied().unwrap_or(0);
            match left.cmp(&right) {
                Ordering::Equal => {}
                different => return different,
            }
        }
        match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (left, right) in self.pre_release.iter().zip(&other.pre_release) {
            match left.compare(right) {
                Ordering::Equal => {}
                different => return different,
            }
        }
        self.pre_release.len().cmp(&other.pre_release.len())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

/// How a child name of a versioned installation gives its version and its
/// group. The versions of one group compete for the kept count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionNameForm {
    /// The whole name is a version, as `26.1.10909125`. One group.
    Whole,
    /// `PREFIX VERSION SUFFIX` with one of the suffixes, as
    /// `gradle-8.5-bin`. The suffix is the group.
    Affixed {
        /// The text before the version.
        prefix: &'static str,
        /// The texts after the version, one for each group.
        suffixes: &'static [&'static str],
    },
    /// `PRODUCT VERSION`, where `PRODUCT` has ASCII letters only and the
    /// version starts at the first digit, as `IntelliJIdea2024.1`. The
    /// product is the group.
    ProductThenVersion,
}

impl VersionNameForm {
    /// The group and the version of the child name `name`, or `None` when
    /// the name has no version of this form.
    #[must_use]
    pub fn read(self, name: &str) -> Option<(String, Version)> {
        match self {
            Self::Whole => Version::parse(name).map(|version| (String::new(), version)),
            Self::Affixed { prefix, suffixes } => {
                let rest: &str = name.strip_prefix(prefix)?;
                suffixes.iter().find_map(|suffix| {
                    let version: &str = rest.strip_suffix(suffix)?;
                    Version::parse(version).map(|version| ((*suffix).to_owned(), version))
                })
            }
            Self::ProductThenVersion => {
                let split: usize = name.find(|character: char| character.is_ascii_digit())?;
                let (product, version) = name.split_at(split);
                let product_valid: bool =
                    !product.is_empty() && product.bytes().all(|byte| byte.is_ascii_alphabetic());
                // The versions of this form are releases: a suffix such as
                // `-backup` is not a pre-release of the product.
                if !product_valid || version.contains(['-', '+']) {
                    return None;
                }
                Version::parse(version).map(|version| (product.to_owned(), version))
            }
        }
    }
}

/// The declaration form "versioned installation" (`docs/CLEANUP_RULES.md`
/// section 12, "Superseded versions"): a root whose children are versions,
/// an optional link that names the active version, and a count of the
/// newest versions of each group that stay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionedInstallation {
    /// How a child name gives its version and its group.
    pub names: VersionNameForm,
    /// The number of the newest versions of each group that stay. At least
    /// one.
    pub keep_newest: usize,
    /// The link that names the active version, or `None`.
    pub active: Option<ActiveLink>,
}

/// The symbolic link that names the active version: the path `link`
/// relative to the directory `up` levels above the root. The active
/// version is the child of the root that the target of the link is, or is
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveLink {
    /// The number of levels above the root.
    pub up: usize,
    /// The path of the link below that directory.
    pub link: &'static str,
}

/// What a child of a versioned installation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionStanding {
    /// A version that is not active and not in the kept count: a unit.
    Superseded,
    /// The active version, or each version when the active version is not
    /// known.
    Active,
    /// One of the newest versions of its group that stay.
    Kept,
    /// The name has no version of the form, so it is not a unit.
    NoVersion,
}

/// What the active version is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveVersion<'a> {
    /// The declaration has no link, the link does not exist, or its
    /// target is outside the root.
    None,
    /// The child of the root with this name.
    Named(&'a str),
    /// The link exists, and its target cannot be resolved, or the object
    /// at the place of the link is not a symbolic link. No version is a
    /// unit.
    Unknown,
}

/// The standing of each name of `names`, the children of one root of the
/// versioned installation `declaration`, in their sequence.
///
/// In each group, the versions are sorted from the newest, with the
/// pre-releases in their place; the first `keep_newest` stay, and so does
/// the active version. Two names with an equal version are in one place of
/// the count. A name with no version is never a unit.
#[must_use]
pub fn standings(
    declaration: &VersionedInstallation,
    names: &[&str],
    active: ActiveVersion<'_>,
) -> Vec<VersionStanding> {
    let read: Vec<Option<(String, Version)>> = names
        .iter()
        .map(|name| declaration.names.read(name))
        .collect();
    let keep: usize = declaration.keep_newest.max(1);
    names
        .iter()
        .zip(&read)
        .map(|(name, parsed)| {
            let Some((group, version)) = parsed else {
                return VersionStanding::NoVersion;
            };
            match active {
                ActiveVersion::Unknown => return VersionStanding::Active,
                ActiveVersion::Named(active) if active == *name => {
                    return VersionStanding::Active;
                }
                _ => {}
            }
            // The number of distinct newer versions of the same group.
            let mut newer: Vec<&Version> = read
                .iter()
                .flatten()
                .filter(|(other_group, other)| other_group == group && other > version)
                .map(|(_, other)| other)
                .collect();
            newer.sort();
            newer.dedup();
            if newer.len() < keep {
                VersionStanding::Kept
            } else {
                VersionStanding::Superseded
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::Version;

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} is a version"))
    }

    #[test]
    fn the_release_numbers_compare_as_numbers() {
        assert!(version("1.10") > version("1.9"));
        assert!(version("26.1.10909125") > version("25.2.9519653"));
        assert_eq!(version("1.2"), version("1.2.0"));
        assert_eq!(version("v2.0.1"), version("2.0.1"));
        assert_eq!(version("1.2.0+42"), version("1.2.0+43"));
    }

    #[test]
    fn a_pre_release_is_lower_than_its_release() {
        assert!(version("1.2.0-beta.1") < version("1.2.0"));
        assert!(version("1.2.0-alpha") < version("1.2.0-beta"));
        assert!(version("1.2.0-beta.2") < version("1.2.0-beta.11"));
        assert!(version("1.2.0-rc.1") < version("1.2.0-rc.1.1"));
        assert!(version("1.2.0-1") < version("1.2.0-alpha"));
        assert!(version("8.5-rc-1") < version("8.5"));
        assert!(version("1.2.0-rc.1") > version("1.1.9"));
        assert!(version("1.2.0-beta").is_pre_release());
    }

    #[test]
    fn a_name_that_is_not_a_version_has_none() {
        for text in [
            "",
            "v",
            "latest",
            "1..2",
            "1.2.",
            "-1",
            "1.2-",
            "1.2+",
            "1.2-be ta",
            "1.a",
            "1 2",
            "1.2.3.4.5.6.7.8.9",
        ] {
            assert!(Version::parse(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn the_first_numeric_part_of_a_device_support_name_is_its_version() {
        assert_eq!(
            Version::first_numeric_part("iPhone15,2 17.0.3 (21A360)"),
            Some(version("17.0.3"))
        );
        assert_eq!(
            Version::first_numeric_part("16.4.1 (20E252) arm64e"),
            Some(version("16.4.1"))
        );
        assert!(Version::first_numeric_part("Unknown device").is_none());
        assert!(Version::first_numeric_part("(21A360)").is_none());
    }

    #[test]
    fn the_newest_versions_and_the_active_version_stay() {
        use super::{
            ActiveVersion, VersionNameForm, VersionStanding, VersionedInstallation, standings,
        };
        let declaration = VersionedInstallation {
            names: VersionNameForm::Whole,
            keep_newest: 1,
            active: None,
        };
        let names = ["1.9.0", "2.0.0-beta.1", "1.10.0", "2.0.0", "notes", "1.8.0"];
        assert_eq!(
            standings(&declaration, &names, ActiveVersion::Named("1.8.0")),
            [
                VersionStanding::Superseded,
                VersionStanding::Superseded,
                VersionStanding::Superseded,
                VersionStanding::Kept,
                VersionStanding::NoVersion,
                VersionStanding::Active,
            ]
        );
        // A pre-release that is the newest version is the one kept.
        assert_eq!(
            standings(&declaration, &["2.0.0", "2.1.0-rc.1"], ActiveVersion::None),
            [VersionStanding::Superseded, VersionStanding::Kept]
        );
        // An active version that is not known keeps each version.
        assert_eq!(
            standings(&declaration, &["1.0", "2.0"], ActiveVersion::Unknown),
            [VersionStanding::Active, VersionStanding::Active]
        );
    }

    #[test]
    fn each_group_has_its_own_kept_count() {
        use super::{
            ActiveVersion, VersionNameForm, VersionStanding, VersionedInstallation, standings,
        };
        let gradle = VersionedInstallation {
            names: VersionNameForm::Affixed {
                prefix: "gradle-",
                suffixes: &["-bin", "-all"],
            },
            keep_newest: 1,
            active: None,
        };
        assert_eq!(
            standings(
                &gradle,
                &[
                    "gradle-8.5-bin",
                    "gradle-8.10-bin",
                    "gradle-8.5-all",
                    "gradle-8.11-rc-1-bin",
                    "gradle-x-bin"
                ],
                ActiveVersion::None
            ),
            [
                VersionStanding::Superseded,
                VersionStanding::Superseded,
                VersionStanding::Kept,
                VersionStanding::Kept,
                VersionStanding::NoVersion,
            ]
        );
        let ide = VersionedInstallation {
            names: VersionNameForm::ProductThenVersion,
            keep_newest: 1,
            active: None,
        };
        assert_eq!(
            standings(
                &ide,
                &[
                    "IntelliJIdea2024.1",
                    "IntelliJIdea2024.2",
                    "PyCharm2023.3",
                    "Toolbox",
                    "2024.1",
                    "IntelliJIdea2024.1-backup"
                ],
                ActiveVersion::None
            ),
            [
                VersionStanding::Superseded,
                VersionStanding::Kept,
                VersionStanding::Kept,
                VersionStanding::NoVersion,
                VersionStanding::NoVersion,
                VersionStanding::NoVersion,
            ]
        );
        // Two names of one version are one place of the count.
        let whole = VersionedInstallation {
            names: VersionNameForm::Whole,
            keep_newest: 2,
            active: None,
        };
        assert_eq!(
            standings(&whole, &["1.0", "1.0.0", "0.9"], ActiveVersion::None),
            [
                VersionStanding::Kept,
                VersionStanding::Kept,
                VersionStanding::Kept
            ]
        );
    }
}
