//! The default locations of a build: the state directory, the log
//! directory, and the label of the `LaunchAgent` job.
//!
//! A debug build (`debug_assertions` on) uses locations of its own, so a
//! development run never reads or writes the journal, the log, or the
//! service of an installed release build. `SVALNIR_STATE_DIR` replaces the
//! state directory of each build. `docs/INTERFACES.md` section 4 owns this
//! contract.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// The environment variable that replaces the default state directory with
/// an absolute path. The CLI and the GPUI client read it.
pub const STATE_DIRECTORY_VARIABLE: &str = "SVALNIR_STATE_DIR";

/// The build profile that selects the default locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildProfile {
    /// A release build: the locations of an installed Svalnir.
    Release,
    /// A debug build: the locations of a development run.
    Development,
}

impl BuildProfile {
    /// The profile of this build: [`BuildProfile::Development`] when
    /// `debug_assertions` is on, otherwise [`BuildProfile::Release`].
    pub const CURRENT: Self = if cfg!(debug_assertions) {
        Self::Development
    } else {
        Self::Release
    };

    /// The name of the profile in a report: `release` or `development`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Development => "development",
        }
    }

    /// The default state directory, relative to the home directory.
    #[must_use]
    pub const fn state_directory(self) -> &'static str {
        match self {
            Self::Release => "Library/Application Support/Svalnir",
            Self::Development => "Library/Application Support/Svalnir Development",
        }
    }

    /// The log directory of the agent, relative to the home directory. The
    /// state-directory override does not change it.
    #[must_use]
    pub const fn log_directory(self) -> &'static str {
        match self {
            Self::Release => "Library/Logs/Svalnir",
            Self::Development => "Library/Logs/Svalnir Development",
        }
    }

    /// The label of the `LaunchAgent` job of the agent.
    #[must_use]
    pub const fn launch_agent_label(self) -> &'static str {
        match self {
            Self::Release => "dev.po4yka.svalnir.agent",
            Self::Development => "dev.po4yka.svalnir.development.agent",
        }
    }

    /// The file name of the definition of the job in a `LaunchAgents`
    /// directory: the label with the extension `.plist`.
    #[must_use]
    pub const fn launch_agent_file_name(self) -> &'static str {
        match self {
            Self::Release => "dev.po4yka.svalnir.agent.plist",
            Self::Development => "dev.po4yka.svalnir.development.agent.plist",
        }
    }
}

/// The reason no state directory was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StateLocationError {
    /// The value of [`STATE_DIRECTORY_VARIABLE`] is not an absolute path.
    #[error("`{STATE_DIRECTORY_VARIABLE}` must be an absolute path")]
    OverrideNotAbsolute,
    /// There is no override and no absolute home directory.
    #[error("the home directory is not known")]
    HomeUnknown,
}

/// The state directory: the override when it is set, otherwise the default
/// directory of `profile` below `home`.
///
/// This function is the one rule of the CLI and the GPUI client. It does
/// not create the directory and does not check `home` against the account
/// record; a caller that writes does both.
///
/// # Errors
///
/// [`StateLocationError::OverrideNotAbsolute`] for an override that is not
/// an absolute path (an empty value too), and
/// [`StateLocationError::HomeUnknown`] with no override and no absolute
/// `home`.
pub fn resolve_state_directory(
    override_value: Option<&OsStr>,
    home: Option<&Path>,
    profile: BuildProfile,
) -> Result<PathBuf, StateLocationError> {
    if let Some(text) = override_value {
        let path: &Path = Path::new(text);
        if !path.is_absolute() {
            return Err(StateLocationError::OverrideNotAbsolute);
        }
        return Ok(path.to_path_buf());
    }
    match home {
        Some(home) if home.is_absolute() => Ok(home.join(profile.state_directory())),
        _ => Err(StateLocationError::HomeUnknown),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    use super::{BuildProfile, StateLocationError, resolve_state_directory};

    const HOME: &str = "/Users/example";

    #[test]
    fn a_release_build_resolves_the_present_locations() {
        let profile = BuildProfile::Release;
        assert_eq!(
            resolve_state_directory(None, Some(Path::new(HOME)), profile),
            Ok(PathBuf::from(
                "/Users/example/Library/Application Support/Svalnir"
            ))
        );
        assert_eq!(profile.log_directory(), "Library/Logs/Svalnir");
        assert_eq!(profile.launch_agent_label(), "dev.po4yka.svalnir.agent");
    }

    #[test]
    fn a_debug_build_resolves_the_development_locations() {
        let profile = BuildProfile::Development;
        assert_eq!(
            resolve_state_directory(None, Some(Path::new(HOME)), profile),
            Ok(PathBuf::from(
                "/Users/example/Library/Application Support/Svalnir Development"
            ))
        );
        assert_eq!(profile.log_directory(), "Library/Logs/Svalnir Development");
        assert_eq!(
            profile.launch_agent_label(),
            "dev.po4yka.svalnir.development.agent"
        );
    }

    #[test]
    fn the_two_profiles_share_no_location() {
        let release = BuildProfile::Release;
        let development = BuildProfile::Development;
        assert_ne!(release.state_directory(), development.state_directory());
        assert_ne!(release.log_directory(), development.log_directory());
        assert_ne!(
            release.launch_agent_label(),
            development.launch_agent_label()
        );
        for profile in [release, development] {
            assert_eq!(
                profile.launch_agent_file_name(),
                format!("{}.plist", profile.launch_agent_label())
            );
            assert!(
                profile
                    .launch_agent_label()
                    .starts_with(crate::capability::host::SERVICE_IDENTIFIER_PREFIX)
            );
        }
    }

    #[test]
    fn the_test_build_is_a_development_build() {
        // The tests run with `debug_assertions` on.
        assert_eq!(
            BuildProfile::CURRENT,
            if cfg!(debug_assertions) {
                BuildProfile::Development
            } else {
                BuildProfile::Release
            }
        );
    }

    #[test]
    fn an_override_replaces_the_directory_of_each_profile() {
        for profile in [BuildProfile::Release, BuildProfile::Development] {
            assert_eq!(
                resolve_state_directory(
                    Some(OsStr::new("/tmp/state")),
                    Some(Path::new(HOME)),
                    profile
                ),
                Ok(PathBuf::from("/tmp/state"))
            );
            assert_eq!(
                resolve_state_directory(Some(OsStr::new("relative")), None, profile),
                Err(StateLocationError::OverrideNotAbsolute)
            );
            assert_eq!(
                resolve_state_directory(Some(OsStr::new("")), None, profile),
                Err(StateLocationError::OverrideNotAbsolute)
            );
            assert_eq!(
                resolve_state_directory(None, Some(Path::new("home")), profile),
                Err(StateLocationError::HomeUnknown)
            );
            assert_eq!(
                resolve_state_directory(None, None, profile),
                Err(StateLocationError::HomeUnknown)
            );
        }
    }
}
