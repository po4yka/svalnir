//! The kind of a large file, from its name extension
//! (`docs/RESOURCE_MODEL.md` section 8, "Large-file review").
//!
//! The kind is a label for a review by a person. It reads the name only,
//! not the content, and it is not a policy input: it permits nothing.

use serde::{Deserialize, Serialize};

/// The kind of a file for the large-file review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// A video file, for example `mp4` or `mov`.
    Video,
    /// An audio file, for example `mp3` or `wav`.
    Audio,
    /// An image file, for example `jpg`, `png`, or `heic`.
    Image,
    /// A PDF document.
    Pdf,
    /// An archive or an installer image, for example `zip`, `tar`, or `dmg`.
    Archive,
    /// A document of an office application or text, for example `docx`.
    Document,
    /// A file of a machine learning model, for example `gguf`.
    Model,
    /// A disk image of a virtual machine, for example `vmdk` or `qcow2`.
    VirtualMachine,
    /// No kind above.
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

impl FileKind {
    /// Each kind, in a fixed sequence.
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

    /// The stable identifier, which is the serialized spelling.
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

    /// The kind with the identifier `id`.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }

    /// The kind of the file name `name`, from its extension: the bytes
    /// after the last `.`, when the name has a `.` after its first byte.
    /// The case of ASCII letters is ignored. A name with no extension, or
    /// with an extension that is not UTF-8, is `other`.
    pub fn from_name(name: &[u8]) -> Self {
        let Some(position) = name.iter().rposition(|byte| *byte == b'.') else {
            return Self::Other;
        };
        if position == 0 || position + 1 >= name.len() {
            return Self::Other;
        }
        let Ok(extension) = std::str::from_utf8(&name[position + 1..]) else {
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

#[cfg(test)]
mod tests {
    use super::FileKind;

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
