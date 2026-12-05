//! The facts of one bundle: the information property list and the code
//! signature (`docs/RESOURCE_MODEL.md` section 8, "Application inventory",
//! "Bundle facts").

use std::io::Read as _;
use std::path::Path;

use serde::Serialize;
use svalnir_core::app::is_valid_identifier;

/// The largest information property list that the inventory reads.
pub const MAX_INFO_BYTES: u64 = 1 << 20;

/// The string values of `Info.plist` that the inventory reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InfoValues {
    /// `CFBundleIdentifier`.
    pub identifier: Option<String>,
    /// `CFBundleName`.
    pub name: Option<String>,
    /// `CFBundleShortVersionString`.
    pub version: Option<String>,
}

/// The information of a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BundleInfo {
    /// The bundle has a valid identifier.
    Known {
        /// `CFBundleIdentifier`.
        identifier: String,
        /// `CFBundleName`, else the bundle name with no `.app`.
        name: String,
        /// `CFBundleShortVersionString`, when present.
        version: Option<String>,
    },
    /// The information is not known. The bundle has no data entry.
    Unknown {
        /// `no_info_plist`, `info_plist_not_readable`,
        /// `no_bundle_identifier`, or `identifier_not_valid`.
        reason: &'static str,
        /// The bundle name with no `.app`.
        name: String,
    },
}

impl BundleInfo {
    /// The valid bundle identifier, when the information is known.
    #[must_use]
    pub fn identifier(&self) -> Option<&str> {
        match self {
            Self::Known { identifier, .. } => Some(identifier),
            Self::Unknown { .. } => None,
        }
    }

    /// The name of the application for a person.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Known { name, .. } | Self::Unknown { name, .. } => name,
        }
    }
}

/// The bundle name with no `.app` extension.
fn stem(bundle: &Path) -> String {
    let name: String = bundle
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match name.len().checked_sub(4) {
        Some(end)
            if name
                .get(end..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(".app")) =>
        {
            name.get(..end).unwrap_or_default().to_owned()
        }
        _ => name,
    }
}

/// Reads the information of the bundle at `bundle`. The file is opened
/// with no symbolic link followed and read up to [`MAX_INFO_BYTES`].
#[must_use]
pub fn read_info(bundle: &Path) -> BundleInfo {
    let name: String = stem(bundle);
    let unknown = |reason: &'static str| BundleInfo::Unknown {
        reason,
        name: name.clone(),
    };
    let path = bundle.join("Contents").join("Info.plist");
    let bytes: Vec<u8> = match read_bounded(&path, MAX_INFO_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return unknown("no_info_plist");
        }
        Err(_) => return unknown("info_plist_not_readable"),
    };
    let Some(values) = parse(&bytes) else {
        return unknown("info_plist_not_readable");
    };
    let Some(identifier) = values.identifier else {
        return unknown("no_bundle_identifier");
    };
    if !is_valid_identifier(&identifier) {
        return unknown("identifier_not_valid");
    }
    BundleInfo::Known {
        identifier,
        name: values
            .name
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| name.clone()),
        version: values.version,
    }
}

/// Reads a regular file with no symbolic link followed, up to `limit`
/// bytes. A larger file is an error of the kind `InvalidData`.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    let mut bytes: Vec<u8> = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    Ok(bytes)
}

#[cfg(target_os = "macos")]
fn parse(bytes: &[u8]) -> Option<InfoValues> {
    super::native::parse_info(bytes)
}

#[cfg(not(target_os = "macos"))]
fn parse(_bytes: &[u8]) -> Option<InfoValues> {
    None
}

/// What the code signature of a bundle declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignatureReading {
    /// The signature was read. An unsigned bundle has no team identifier,
    /// no platform identifier, and no group.
    Read {
        /// `kSecCodeInfoTeamIdentifier`.
        team_identifier: Option<String>,
        /// Whether the signature has a platform identifier.
        platform: bool,
        /// The application groups of the entitlements.
        app_groups: Vec<String>,
    },
    /// The signature could not be read. The bundle has no group evidence.
    Unavailable {
        /// The status code of the call, when there is one.
        status: Option<i32>,
        /// A stable reason.
        reason: &'static str,
    },
}

impl SignatureReading {
    /// The reading of a bundle with no signature.
    #[must_use]
    pub const fn unsigned() -> Self {
        Self::Read {
            team_identifier: None,
            platform: false,
            app_groups: Vec::new(),
        }
    }

    /// The application groups, or none.
    #[must_use]
    pub fn app_groups(&self) -> &[String] {
        match self {
            Self::Read { app_groups, .. } => app_groups,
            Self::Unavailable { .. } => &[],
        }
    }

    /// The team identifier, when one was read.
    #[must_use]
    pub fn team_identifier(&self) -> Option<&str> {
        match self {
            Self::Read {
                team_identifier, ..
            } => team_identifier.as_deref(),
            Self::Unavailable { .. } => None,
        }
    }

    /// Whether the signature has a platform identifier.
    #[must_use]
    pub const fn is_platform(&self) -> bool {
        matches!(self, Self::Read { platform: true, .. })
    }
}

/// The source of the signature readings, so that a test can give them.
pub trait SignatureSource {
    /// Reads what the signature of the bundle at `bundle` declares.
    fn read(&self, bundle: &Path) -> SignatureReading;
}

/// The signatures of the host, read through the Security framework.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostSignatures;

impl SignatureSource for HostSignatures {
    #[cfg(target_os = "macos")]
    fn read(&self, bundle: &Path) -> SignatureReading {
        super::native::read_signature(bundle)
    }

    #[cfg(not(target_os = "macos"))]
    fn read(&self, _bundle: &Path) -> SignatureReading {
        SignatureReading::Unavailable {
            status: None,
            reason: "unsupported",
        }
    }
}
