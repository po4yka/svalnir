//! Display settings of macOS that GPUI does not report.
//!
//! This is the only module of the client that calls `AppKit` or the C
//! library directly. It also opens a fixed pane of System Settings through
//! a port ([`SettingsPort`]), and shows an item in Finder and writes plain
//! text to the pasteboard through a second port ([`DesktopPort`]), and
//! keeps the recent scan roots of Storage in the preferences of the client
//! through a third port ([`PreferencesPort`]).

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

/// The port that shows an item in Finder and writes plain text to the
/// pasteboard. A test gives a port that records the request, so no test
/// opens Finder or changes the pasteboard of the host.
pub trait DesktopPort: Send + Sync + std::fmt::Debug {
    /// Shows the item at `path` selected in a Finder window. The port opens
    /// no file and follows no link in the path.
    ///
    /// # Errors
    ///
    /// Returns the reason when the port did not show the item.
    fn show_in_finder(&self, path: &std::path::Path) -> Result<(), String>;

    /// Writes `text` to the general pasteboard as plain text, in place of
    /// its contents.
    ///
    /// # Errors
    ///
    /// Returns the reason when the pasteboard did not take the text.
    fn copy_text(&self, text: &str) -> Result<(), String>;
}

/// Checks a path before Finder shows it: the path is absolute, has no `.`
/// and no `..` component, no folder above the item is a symbolic link, and
/// the item exists. A link as the last component is accepted, because
/// Finder then selects the link itself and does not follow it.
///
/// The check reads the metadata of each folder of the path with `lstat`
/// and opens nothing.
///
/// # Errors
///
/// Returns the reason when the path fails one of the conditions.
pub fn reveal_check(path: &std::path::Path) -> Result<(), String> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    if path
        .components()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(format!("{} has a . or .. component", path.display()));
    }
    let mut ancestors: Vec<&std::path::Path> = path.ancestors().skip(1).collect();
    ancestors.reverse();
    for folder in ancestors {
        match std::fs::symlink_metadata(folder) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "the folder {} in the path is a symbolic link, and Finder would follow it",
                    folder.display()
                ));
            }
            Ok(_) => {}
            Err(error) => {
                return Err(format!(
                    "the folder {} cannot be read: {error}",
                    folder.display()
                ));
            }
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{} is no longer there", path.display()))
        }
        Err(error) => Err(format!("{} cannot be read: {error}", path.display())),
    }
}

/// The port of the running system: `NSWorkspace` selects the item in
/// Finder after [`reveal_check`], and `NSPasteboard` takes the text. Call it
/// on the main thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDesktop;

impl DesktopPort for SystemDesktop {
    fn show_in_finder(&self, path: &std::path::Path) -> Result<(), String> {
        reveal_check(path)?;
        #[cfg(target_os = "macos")]
        {
            let Some(text) = path.to_str() else {
                return Err(format!("{} is not valid UTF-8", path.display()));
            };
            let text = objc2_foundation::NSString::from_str(text);
            // `fileURLWithPath:` makes a file URL of the path as it is: it
            // resolves no link. Finder selects the item in its folder.
            let url = objc2_foundation::NSURL::fileURLWithPath(&text);
            let urls = objc2_foundation::NSArray::from_retained_slice(&[url]);
            objc2_app_kit::NSWorkspace::sharedWorkspace().activateFileViewerSelectingURLs(&urls);
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("Finder exists only on macOS".to_owned())
        }
    }

    fn copy_text(&self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let pasteboard = objc2_app_kit::NSPasteboard::generalPasteboard();
            pasteboard.clearContents();
            let value = objc2_foundation::NSString::from_str(text);
            // SAFETY: `NSPasteboardTypeString` is an immutable constant of
            // AppKit that lives for the process.
            let kind = unsafe { objc2_app_kit::NSPasteboardTypeString };
            if pasteboard.setString_forType(&value, kind) {
                Ok(())
            } else {
                Err("the pasteboard did not take the text".to_owned())
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = text;
            Err("the pasteboard exists only on macOS".to_owned())
        }
    }
}

/// The desktop port of the application.
#[derive(Debug, Clone)]
pub struct DesktopOpener(pub std::sync::Arc<dyn DesktopPort>);

impl gpui_kit::Global for DesktopOpener {}

/// Sets the desktop port of the application. The client sets
/// [`SystemDesktop`] at its start; a test sets a port that records.
pub fn install_desktop_port(port: std::sync::Arc<dyn DesktopPort>, cx: &mut gpui_kit::App) {
    cx.set_global(DesktopOpener(port));
}

/// Shows the item at `path` in Finder through the port of the application.
///
/// # Errors
///
/// Returns the reason when no port is set or the port did not show the
/// item. With no port, nothing is shown.
pub fn show_in_finder(path: &std::path::Path, cx: &gpui_kit::App) -> Result<(), String> {
    match cx.try_global::<DesktopOpener>() {
        Some(opener) => opener.0.show_in_finder(path),
        None => Err("the client has no port for Finder".to_owned()),
    }
}

/// Writes `text` to the pasteboard through the port of the application.
///
/// # Errors
///
/// Returns the reason when no port is set or the pasteboard did not take
/// the text. With no port, the pasteboard does not change.
pub fn copy_text(text: &str, cx: &gpui_kit::App) -> Result<(), String> {
    match cx.try_global::<DesktopOpener>() {
        Some(opener) => opener.0.copy_text(text),
        None => Err("the client has no port for the pasteboard".to_owned()),
    }
}

#[cfg(target_os = "macos")]
mod quick_look;

pub trait PreviewPort: Send + Sync + std::fmt::Debug {
    fn preview(&self, path: &std::path::Path) -> Result<(), String>;
}

pub fn preview_check(path: &std::path::Path) -> Result<(), String> {
    reveal_check(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(format!("{} is not a regular file", path.display())),
        Err(error) => Err(format!("{} cannot be read: {error}", path.display())),
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPreview;

impl PreviewPort for SystemPreview {
    fn preview(&self, path: &std::path::Path) -> Result<(), String> {
        preview_check(path)?;
        #[cfg(target_os = "macos")]
        {
            quick_look::show(path)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("Quick Look exists only on macOS".to_owned())
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreviewOpener(pub std::sync::Arc<dyn PreviewPort>);

impl gpui_kit::Global for PreviewOpener {}

pub fn install_preview_port(port: std::sync::Arc<dyn PreviewPort>, cx: &mut gpui_kit::App) {
    cx.set_global(PreviewOpener(port));
}

pub fn preview_file(path: &std::path::Path, cx: &gpui_kit::App) -> Result<(), String> {
    match cx.try_global::<PreviewOpener>() {
        Some(opener) => opener.0.preview(path),
        None => Err("the client has no port for Quick Look".to_owned()),
    }
}

/// The key of the recent scan roots in the preferences of the client.
pub const RECENT_ROOTS_KEY: &str = "RecentScanRoots";

/// The port of the preferences of the client: the last roots that the user
/// chose for a scan of Storage. They are preferences of the window, not
/// part of the configuration, and no policy reads them. A test gives a port
/// that keeps them in memory, so no test writes the preferences of the
/// host.
pub trait PreferencesPort: Send + Sync + std::fmt::Debug {
    /// The recent scan roots, the newest first. An unreadable value gives
    /// no root.
    fn recent_scan_roots(&self) -> Vec<std::path::PathBuf>;

    /// Replaces the recent scan roots.
    ///
    /// # Errors
    ///
    /// Returns the reason when the preferences did not take the value.
    fn set_recent_scan_roots(&self, roots: &[std::path::PathBuf]) -> Result<(), String>;
}

/// The port of the running system: the standard user defaults of the
/// client process, an array of strings under [`RECENT_ROOTS_KEY`]. A root
/// that is not valid UTF-8 is not kept.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPreferences;

impl PreferencesPort for SystemPreferences {
    fn recent_scan_roots(&self) -> Vec<std::path::PathBuf> {
        #[cfg(target_os = "macos")]
        {
            let defaults = objc2_foundation::NSUserDefaults::standardUserDefaults();
            let key = objc2_foundation::NSString::from_str(RECENT_ROOTS_KEY);
            defaults
                .stringArrayForKey(&key)
                .map_or_else(Vec::new, |array| {
                    array
                        .iter()
                        .map(|text| std::path::PathBuf::from(text.to_string()))
                        .collect()
                })
        }
        #[cfg(not(target_os = "macos"))]
        {
            Vec::new()
        }
    }

    fn set_recent_scan_roots(&self, roots: &[std::path::PathBuf]) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let texts: Vec<objc2::rc::Retained<objc2_foundation::NSString>> = roots
                .iter()
                .filter_map(|root| root.to_str())
                .map(objc2_foundation::NSString::from_str)
                .collect();
            let array = objc2_foundation::NSArray::from_retained_slice(&texts);
            let defaults = objc2_foundation::NSUserDefaults::standardUserDefaults();
            let key = objc2_foundation::NSString::from_str(RECENT_ROOTS_KEY);
            let value: &objc2::runtime::AnyObject = &array;
            // SAFETY: an array of strings is a property list value, which
            // is the type that `setObject:forKey:` takes.
            unsafe { defaults.setObject_forKey(Some(value), &key) };
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = roots;
            Err("the preferences exist only on macOS".to_owned())
        }
    }
}

/// The preferences port of the application.
#[derive(Debug, Clone)]
pub struct PreferencesStore(pub std::sync::Arc<dyn PreferencesPort>);

impl gpui_kit::Global for PreferencesStore {}

/// Sets the preferences port of the application. The client sets
/// [`SystemPreferences`] at its start; a test sets a port in memory.
pub fn install_preferences_port(port: std::sync::Arc<dyn PreferencesPort>, cx: &mut gpui_kit::App) {
    cx.set_global(PreferencesStore(port));
}

/// The recent scan roots through the port of the application; none with no
/// port.
#[must_use]
pub fn recent_scan_roots(cx: &gpui_kit::App) -> Vec<std::path::PathBuf> {
    cx.try_global::<PreferencesStore>()
        .map_or_else(Vec::new, |store| store.0.recent_scan_roots())
}

/// Replaces the recent scan roots through the port of the application.
///
/// # Errors
///
/// Returns the reason when no port is set or the preferences did not take
/// the value.
pub fn set_recent_scan_roots(
    roots: &[std::path::PathBuf],
    cx: &gpui_kit::App,
) -> Result<(), String> {
    match cx.try_global::<PreferencesStore>() {
        Some(store) => store.0.set_recent_scan_roots(roots),
        None => Err("the client has no port for its preferences".to_owned()),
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
    fn the_reveal_check_refuses_a_link_above_the_item_and_a_missing_item() {
        let base = tempfile::tempdir().expect("temporary directory");
        // The temporary directory of macOS is below `/var`, a link, so the
        // check starts from the resolved path.
        let root: std::path::PathBuf = base.path().canonicalize().expect("canonical root");
        let folder = root.join("folder");
        std::fs::create_dir(&folder).expect("folder");
        let file = folder.join("file.bin");
        std::fs::write(&file, b"x").expect("file");
        assert_eq!(reveal_check(&file), Ok(()));
        assert_eq!(reveal_check(&folder), Ok(()));

        #[cfg(unix)]
        {
            let link = root.join("link");
            std::os::unix::fs::symlink(&folder, &link).expect("link");
            // The link itself is selected, not followed.
            assert_eq!(reveal_check(&link), Ok(()));
            let through = reveal_check(&link.join("file.bin")).expect_err("link above");
            assert!(through.contains("symbolic link"), "{through}");
        }

        let gone = reveal_check(&folder.join("gone")).expect_err("missing");
        assert!(gone.contains("no longer there"), "{gone}");
        let relative = reveal_check(std::path::Path::new("folder/file.bin")).expect_err("relative");
        assert!(relative.contains("not an absolute path"), "{relative}");
        let dotted = reveal_check(&folder.join("..").join("folder")).expect_err("dot dot");
        assert!(dotted.contains(".."), "{dotted}");
    }

    #[test]
    fn a_time_before_the_epoch_has_no_offset() {
        let before = std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(utc_offset_seconds(before), None);
    }
}
