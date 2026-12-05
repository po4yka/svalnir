use serde::{Deserialize, Serialize};

use super::kinds::extension;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemLabel {
    RestoreImage,
    VirtualMachineBundle,
    UnfinishedDownload,
    MacosInstaller,
}

pub const INSTALLER_BUNDLE_PREFIX: &str = "com.apple.InstallAssistant.";

pub const SOFTWARE_UPDATE_FOLDERS: [&str; 3] = [
    "Library/iTunes/iPhone Software Updates",
    "Library/iTunes/iPad Software Updates",
    "Library/iTunes/iPod Software Updates",
];

const VIRTUAL_MACHINE_BUNDLES: &[&str] = &["utm", "pvm", "vmwarevm"];
const UNFINISHED_FILES: &[&str] = &["crdownload", "part", "partial"];
const INSTALLER_IMAGES: &[&str] = &["dmg", "pkg", "iso", "xip", "ipsw"];

fn has_extension(name: &[u8], list: &[&str]) -> bool {
    extension(name).is_some_and(|found| list.iter().any(|item| item.eq_ignore_ascii_case(found)))
}

impl ItemLabel {
    pub const ALL: [Self; 4] = [
        Self::RestoreImage,
        Self::VirtualMachineBundle,
        Self::UnfinishedDownload,
        Self::MacosInstaller,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::RestoreImage => "restore_image",
            Self::VirtualMachineBundle => "virtual_machine_bundle",
            Self::UnfinishedDownload => "unfinished_download",
            Self::MacosInstaller => "macos_installer",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::RestoreImage => "Restore image",
            Self::VirtualMachineBundle => "Virtual machine",
            Self::UnfinishedDownload => "Unfinished download",
            Self::MacosInstaller => "macOS installer",
        }
    }

    pub fn of_file(name: &[u8]) -> Option<Self> {
        if has_extension(name, &["ipsw"]) {
            Some(Self::RestoreImage)
        } else if has_extension(name, UNFINISHED_FILES) {
            Some(Self::UnfinishedDownload)
        } else {
            None
        }
    }

    pub fn of_directory(name: &[u8]) -> Option<Self> {
        if has_extension(name, VIRTUAL_MACHINE_BUNDLES) {
            Some(Self::VirtualMachineBundle)
        } else if has_extension(name, &["download"]) {
            Some(Self::UnfinishedDownload)
        } else {
            None
        }
    }

    pub fn is_application_name(name: &[u8]) -> bool {
        has_extension(name, &["app"])
    }

    pub fn of_bundle_identifier(identifier: &str) -> Option<Self> {
        identifier
            .starts_with(INSTALLER_BUNDLE_PREFIX)
            .then_some(Self::MacosInstaller)
    }
}

pub fn is_installer_item(path: &[u8], label: Option<ItemLabel>, home: Option<&[u8]>) -> bool {
    let name: &[u8] = path.rsplit(|byte| *byte == b'/').next().unwrap_or(path);
    if label == Some(ItemLabel::MacosInstaller) || has_extension(name, INSTALLER_IMAGES) {
        return true;
    }
    let Some(home) = home else {
        return false;
    };
    let home: &[u8] = home.strip_suffix(b"/").unwrap_or(home);
    let Some(relative) = path
        .strip_prefix(home)
        .and_then(|rest| rest.strip_prefix(b"/"))
    else {
        return false;
    };
    SOFTWARE_UPDATE_FOLDERS.iter().any(|folder| {
        relative.len() > folder.len()
            && relative[..folder.len()].eq_ignore_ascii_case(folder.as_bytes())
            && relative[folder.len()] == b'/'
    })
}

#[cfg(test)]
mod tests {
    use super::{ItemLabel, is_installer_item};

    #[test]
    fn each_label_has_an_example_and_the_case_is_ignored() {
        assert_eq!(
            ItemLabel::of_file(b"iPhone.IPSW"),
            Some(ItemLabel::RestoreImage)
        );
        assert_eq!(
            ItemLabel::of_file(b"a.zip.crdownload"),
            Some(ItemLabel::UnfinishedDownload)
        );
        assert_eq!(
            ItemLabel::of_file(b"a.iso.part"),
            Some(ItemLabel::UnfinishedDownload)
        );
        assert_eq!(
            ItemLabel::of_file(b"a.partial"),
            Some(ItemLabel::UnfinishedDownload)
        );
        assert_eq!(ItemLabel::of_file(b"movie.mp4"), None);
        assert_eq!(ItemLabel::of_file(b".ipsw"), None);
        assert_eq!(
            ItemLabel::of_directory(b"Linux.utm"),
            Some(ItemLabel::VirtualMachineBundle)
        );
        assert_eq!(
            ItemLabel::of_directory(b"Win.PVM"),
            Some(ItemLabel::VirtualMachineBundle)
        );
        assert_eq!(
            ItemLabel::of_directory(b"x.vmwarevm"),
            Some(ItemLabel::VirtualMachineBundle)
        );
        assert_eq!(
            ItemLabel::of_directory(b"big.dmg.download"),
            Some(ItemLabel::UnfinishedDownload)
        );
        assert_eq!(ItemLabel::of_directory(b"node_modules"), None);
        assert!(ItemLabel::is_application_name(b"Install macOS.app"));
        assert_eq!(
            ItemLabel::of_bundle_identifier("com.apple.InstallAssistant.macOSSequoia"),
            Some(ItemLabel::MacosInstaller)
        );
        assert_eq!(ItemLabel::of_bundle_identifier("com.apple.Safari"), None);
        for label in ItemLabel::ALL {
            assert_eq!(
                serde_json::to_string(&label).unwrap(),
                format!("\"{}\"", label.id())
            );
        }
    }

    #[test]
    fn installer_review_matches_images_installers_and_update_folders() {
        let home: Option<&[u8]> = Some(b"/Users/a");
        assert!(is_installer_item(b"/Users/a/Downloads/X.dmg", None, home));
        assert!(is_installer_item(b"/v/os.XIP", None, home));
        assert!(is_installer_item(
            b"/v/Install.app",
            Some(ItemLabel::MacosInstaller),
            home
        ));
        assert!(is_installer_item(
            b"/Users/a/Library/iTunes/iPhone Software Updates/u.bin",
            None,
            home
        ));
        assert!(!is_installer_item(
            b"/Users/a/Library/iTunes/iPhone Software Updates",
            None,
            home
        ));
        assert!(!is_installer_item(b"/Users/a/movie.mp4", None, home));
        assert!(!is_installer_item(
            b"/Users/a/Library/iTunes/iPhone Software Updates/u.bin",
            None,
            None
        ));
    }
}
