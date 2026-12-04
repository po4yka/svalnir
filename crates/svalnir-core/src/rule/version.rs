use std::cmp::Ordering;

pub const MAX_RELEASE_PARTS: usize = 8;

pub const MAX_PRE_RELEASE_PARTS: usize = 8;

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

#[derive(Debug, Clone)]
pub struct Version {
    release: Vec<u64>,
    pre_release: Vec<PreRelease>,
}

impl Version {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionNameForm {
    Whole,
    Affixed {
        prefix: &'static str,
        suffixes: &'static [&'static str],
    },
    ProductThenVersion,
}

impl VersionNameForm {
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
                if !product_valid || version.contains(['-', '+']) {
                    return None;
                }
                Version::parse(version).map(|version| (product.to_owned(), version))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionedInstallation {
    pub names: VersionNameForm,
    pub keep_newest: usize,
    pub active: Option<ActiveLink>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveLink {
    pub up: usize,
    pub link: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionStanding {
    Superseded,
    Active,
    Kept,
    NoVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveVersion<'a> {
    None,
    Named(&'a str),
    Unknown,
}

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
        assert_eq!(
            standings(&declaration, &["2.0.0", "2.1.0-rc.1"], ActiveVersion::None),
            [VersionStanding::Superseded, VersionStanding::Kept]
        );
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
