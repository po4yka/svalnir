//! Display settings of macOS that GPUI does not report.
//!
//! This is the only module of the client that calls `AppKit` or the C
//! library directly. It also opens a fixed pane of System Settings through
//! a port ([`SettingsPort`]).

/// The accessibility display settings that change how the client draws.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DisplayAccessibility {
    /// The user set Reduce Transparency.
    pub reduce_transparency: bool,
    /// The user set Increase Contrast.
    pub increase_contrast: bool,
}

impl DisplayAccessibility {
    /// Reads the settings from the shared workspace. Call it on the main
    /// thread. On a host that is not macOS, each setting is off.
    #[must_use]
    pub fn read() -> Self {
        #[cfg(target_os = "macos")]
        {
            let workspace = objc2_app_kit::NSWorkspace::sharedWorkspace();
            Self {
                reduce_transparency: workspace.accessibilityDisplayShouldReduceTransparency(),
                increase_contrast: workspace.accessibilityDisplayShouldIncreaseContrast(),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::default()
        }
    }
}

/// Whether the system reports Low Power Mode. On a host that is not macOS,
/// it is off.
#[must_use]
pub fn low_power_mode() -> bool {
    #[cfg(target_os = "macos")]
    {
        objc2_foundation::NSProcessInfo::processInfo().isLowPowerModeEnabled()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// A pane of System Settings that the client opens for a privacy cause.
///
/// Each pane has one fixed URL. The client opens the pane only: it changes
/// no permission and no system setting, and the user decides in the pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPane {
    /// Privacy & Security > Full Disk Access.
    FullDiskAccess,
    /// Privacy & Security > Files and Folders.
    FilesAndFolders,
}

impl SettingsPane {
    /// The fixed URL of the pane.
    #[must_use]
    pub const fn url(self) -> &'static str {
        match self {
            Self::FullDiskAccess => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
            }
            Self::FilesAndFolders => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders"
            }
        }
    }

    /// The name of the pane for a label.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::FullDiskAccess => "Full Disk Access",
            Self::FilesAndFolders => "Files and Folders",
        }
    }
}

/// The port that opens a pane of System Settings. A test gives a port that
/// records the request, so no test opens System Settings.
pub trait SettingsPort: Send + Sync + std::fmt::Debug {
    /// Opens `pane`.
    ///
    /// # Errors
    ///
    /// Returns the reason when the system did not open the URL.
    fn open(&self, pane: SettingsPane) -> Result<(), String>;
}

/// The port of the running system: `NSWorkspace` opens the fixed URL of the
/// pane. Call it on the main thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSettings;

impl SettingsPort for SystemSettings {
    fn open(&self, pane: SettingsPane) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let text = objc2_foundation::NSString::from_str(pane.url());
            let Some(url) = objc2_foundation::NSURL::URLWithString(&text) else {
                return Err("the URL of the pane is not valid".to_owned());
            };
            if objc2_app_kit::NSWorkspace::sharedWorkspace().openURL(&url) {
                Ok(())
            } else {
                Err("the system did not open System Settings".to_owned())
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = pane;
            Err("System Settings exists only on macOS".to_owned())
        }
    }
}

/// The settings port of the application.
#[derive(Debug, Clone)]
pub struct SettingsOpener(pub std::sync::Arc<dyn SettingsPort>);

impl gpui_kit::Global for SettingsOpener {}

/// Sets the settings port of the application. The client sets
/// [`SystemSettings`] at its start; a test sets a port that records.
pub fn install_settings_port(port: std::sync::Arc<dyn SettingsPort>, cx: &mut gpui_kit::App) {
    cx.set_global(SettingsOpener(port));
}

/// Opens `pane` through the port of the application.
///
/// # Errors
///
/// Returns the reason when no port is set or the port did not open the
/// pane. With no port, nothing is opened.
pub fn open_settings(pane: SettingsPane, cx: &gpui_kit::App) -> Result<(), String> {
    match cx.try_global::<SettingsOpener>() {
        Some(opener) => opener.0.open(pane),
        None => Err("the client has no port for System Settings".to_owned()),
    }
}

/// The offset of the local time zone from UTC at `time`, in seconds east.
/// `None` when the host cannot give it; the caller then shows UTC.
///
/// The first call can read the time zone file of the host, so a data source
/// calls this function on its background thread, not in a render.
#[must_use]
pub fn utc_offset_seconds(time: std::time::SystemTime) -> Option<i32> {
    #[cfg(unix)]
    {
        let seconds: u64 = time
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let clock: libc::time_t = libc::time_t::try_from(seconds).ok()?;
        let mut parts = std::mem::MaybeUninit::<libc::tm>::zeroed();
        // SAFETY: `clock` and `parts` are valid for the call and are not
        // shared. `localtime_r` writes only into `parts` and keeps no
        // pointer to it. It returns null on failure, and then `parts` is
        // not read.
        let filled = unsafe { libc::localtime_r(&raw const clock, parts.as_mut_ptr()) };
        if filled.is_null() {
            return None;
        }
        // SAFETY: `localtime_r` returned a pointer that is not null, so it
        // wrote each field of `parts`.
        let parts: libc::tm = unsafe { parts.assume_init() };
        i32::try_from(parts.tm_gmtoff)
            .ok()
            // A real zone is within 18 hours of UTC.
            .filter(|offset| offset.abs() <= 18 * 3600)
    }
    #[cfg(not(unix))]
    {
        let _ = time;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn the_local_offset_of_now_is_a_real_zone() {
        let offset = utc_offset_seconds(std::time::SystemTime::now());
        assert!(offset.is_some_and(|seconds| seconds.abs() <= 18 * 3600));
    }

    #[test]
    fn each_pane_has_a_fixed_privacy_url() {
        for pane in [SettingsPane::FullDiskAccess, SettingsPane::FilesAndFolders] {
            assert!(
                pane.url().starts_with(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_"
                ),
                "{}",
                pane.url()
            );
        }
        assert_ne!(
            SettingsPane::FullDiskAccess.url(),
            SettingsPane::FilesAndFolders.url()
        );
    }

    #[test]
    fn a_time_before_the_epoch_has_no_offset() {
        let before = std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(utc_offset_seconds(before), None);
    }
}
