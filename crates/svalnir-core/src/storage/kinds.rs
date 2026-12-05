use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Video,
    Audio,
    Image,
    Pdf,
    Archive,
    Document,
    Model,
    VirtualMachine,
    Other,
}

const VIDEO: &[&str] = &[
    "mp4", "mov", "m4v", "mkv", "avi", "webm", "wmv", "flv", "mpg", "mpeg", "mts", "m2ts", "3gp",
];
const AUDIO: &[&str] = &[
    "mp3", "m4a", "aac", "wav", "aiff", "aif", "flac", "ogg", "opus", "wma", "alac",
];
const IMAGE: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "heic", "heif", "tif", "tiff", "bmp", "webp", "raw", "cr2", "cr3",
    "nef", "arw", "dng", "psd", "svg",
];
const ARCHIVE: &[&str] = &[
    "zip", "tar", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "dmg", "iso", "pkg", "xip", "ipa",
    "apk", "aab", "jar",
];
const DOCUMENT: &[&str] = &[
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pages", "numbers", "key", "odt", "ods", "odp",
    "rtf", "txt", "md", "csv", "epub",
];
const MODEL: &[&str] = &[
    "gguf",
    "ggml",
    "safetensors",
    "onnx",
    "pt",
    "pth",
    "ckpt",
    "mlmodel",
    "mlpackage",
    "tflite",
    "h5",
];
const VIRTUAL_MACHINE: &[&str] = &[
    "vmdk", "vdi", "qcow2", "vhd", "vhdx", "hdd", "img", "utm", "pvm", "vmwarevm",
];

const INSTALLER_IMAGES: &[&str] = &["dmg", "pkg", "iso", "xip", "ipsw"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonalKind {
    Video,
    Image,
    Audio,
    Archive,
    InstallerImage,
    Document,
}

pub(super) fn extension(name: &[u8]) -> Option<&str> {
    let position: usize = name.iter().rposition(|byte| *byte == b'.')?;
    if position == 0 || position + 1 >= name.len() {
        return None;
    }
    std::str::from_utf8(&name[position + 1..]).ok()
}

impl FileKind {
    pub const ALL: [Self; 9] = [
        Self::Video,
        Self::Audio,
        Self::Image,
        Self::Pdf,
        Self::Archive,
        Self::Document,
        Self::Model,
        Self::VirtualMachine,
        Self::Other,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Image => "image",
            Self::Pdf => "pdf",
            Self::Archive => "archive",
            Self::Document => "document",
            Self::Model => "model",
            Self::VirtualMachine => "virtual_machine",
            Self::Other => "other",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }

    pub fn from_name(name: &[u8]) -> Self {
        let Some(extension) = extension(name) else {
            return Self::Other;
        };
        let known = |list: &[&str]| list.iter().any(|item| item.eq_ignore_ascii_case(extension));
        if known(VIDEO) {
            Self::Video
        } else if known(AUDIO) {
            Self::Audio
        } else if known(IMAGE) {
            Self::Image
        } else if extension.eq_ignore_ascii_case("pdf") {
            Self::Pdf
        } else if known(ARCHIVE) {
            Self::Archive
        } else if known(DOCUMENT) {
            Self::Document
        } else if known(MODEL) {
            Self::Model
        } else if known(VIRTUAL_MACHINE) {
            Self::VirtualMachine
        } else {
            Self::Other
        }
    }
}

impl PersonalKind {
    pub const ALL: [Self; 6] = [
        Self::Video,
        Self::Image,
        Self::Audio,
        Self::Archive,
        Self::InstallerImage,
        Self::Document,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Video => "video",
            Self::Image => "image",
            Self::Audio => "audio",
            Self::Archive => "archive",
            Self::InstallerImage => "installer_image",
            Self::Document => "document",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Video => "Video",
            Self::Image => "Images",
            Self::Audio => "Audio",
            Self::Archive => "Archives",
            Self::InstallerImage => "Installer images",
            Self::Document => "Documents",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }

    pub fn from_name(name: &[u8]) -> Option<Self> {
        if extension(name).is_some_and(|found| {
            INSTALLER_IMAGES
                .iter()
                .any(|item| item.eq_ignore_ascii_case(found))
        }) {
            return Some(Self::InstallerImage);
        }
        match FileKind::from_name(name) {
            FileKind::Video => Some(Self::Video),
            FileKind::Image => Some(Self::Image),
            FileKind::Audio => Some(Self::Audio),
            FileKind::Archive => Some(Self::Archive),
            FileKind::Document | FileKind::Pdf => Some(Self::Document),
            FileKind::Model | FileKind::VirtualMachine | FileKind::Other => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FileKind, PersonalKind};

    #[test]
    fn each_personal_kind_has_an_example() {
        let cases: [(&[u8], Option<PersonalKind>); 11] = [
            (b"clip.MOV", Some(PersonalKind::Video)),
            (b"photo.heic", Some(PersonalKind::Image)),
            (b"song.mp3", Some(PersonalKind::Audio)),
            (b"backup.ZIP", Some(PersonalKind::Archive)),
            (b"Xcode.xip", Some(PersonalKind::InstallerImage)),
            (b"tool.dmg", Some(PersonalKind::InstallerImage)),
            (b"iPhone.ipsw", Some(PersonalKind::InstallerImage)),
            (b"paper.pdf", Some(PersonalKind::Document)),
            (b"notes.docx", Some(PersonalKind::Document)),
            (b"llama.gguf", None),
            (b"Makefile", None),
        ];
        for (name, kind) in cases {
            assert_eq!(PersonalKind::from_name(name), kind, "{name:?}");
        }
        for kind in PersonalKind::ALL {
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                format!("\"{}\"", kind.id())
            );
            assert_eq!(PersonalKind::from_id(kind.id()), Some(kind));
        }
    }

    #[test]
    fn each_kind_has_an_example_and_the_case_is_ignored() {
        let cases: [(&[u8], FileKind); 12] = [
            (b"clip.MP4", FileKind::Video),
            (b"song.flac", FileKind::Audio),
            (b"photo.HEIC", FileKind::Image),
            (b"paper.pdf", FileKind::Pdf),
            (b"Xcode.xip", FileKind::Archive),
            (b"report.docx", FileKind::Document),
            (b"llama.gguf", FileKind::Model),
            (b"disk.qcow2", FileKind::VirtualMachine),
            (b"main.rs", FileKind::Other),
            (b"Makefile", FileKind::Other),
            (b".mp4", FileKind::Other),
            (b"name.\xff", FileKind::Other),
        ];
        for (name, kind) in cases {
            assert_eq!(FileKind::from_name(name), kind, "{name:?}");
        }
    }

    #[test]
    fn each_identifier_is_the_serialized_spelling() {
        for kind in FileKind::ALL {
            assert_eq!(
                serde_json::to_string(&kind).unwrap(),
                format!("\"{}\"", kind.id())
            );
            assert_eq!(FileKind::from_id(kind.id()), Some(kind));
        }
        assert_eq!(FileKind::from_id("movie"), None);
    }
}
