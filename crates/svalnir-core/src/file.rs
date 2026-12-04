use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::encoding::unsigned_quantity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PathError {
    #[error("the path is empty")]
    Empty,
    #[error("the path has a NUL byte")]
    ContainsNul,
    #[error("the path is not lowercase hexadecimal byte pairs")]
    MalformedHex,
    #[error("the path is valid UTF-8 and must use the `utf8` encoding")]
    NotCanonical,
    #[error("the path has an encoding that is not supported")]
    UnsupportedEncoding,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "PathWire", into = "PathWire")]
pub struct LosslessPath(Vec<u8>);

impl LosslessPath {
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, PathError> {
        let bytes: Vec<u8> = bytes.into();
        if bytes.is_empty() {
            return Err(PathError::Empty);
        }
        if bytes.contains(&0) {
            return Err(PathError::ContainsNul);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_utf8(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    pub fn display_label(&self) -> String {
        let mut label = String::with_capacity(self.0.len());
        for chunk in self.0.utf8_chunks() {
            for character in chunk.valid().chars() {
                if character == '\\' {
                    label.push_str("\\\\");
                } else if character.is_control() || is_invisible_format(character) {
                    label.extend(character.escape_unicode());
                } else {
                    label.push(character);
                }
            }
            for byte in chunk.invalid() {
                label.push_str("\\x");
                push_hex(&mut label, *byte);
            }
        }
        label
    }
}

#[must_use]
pub fn is_invisible_format(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[cfg(unix)]
impl LosslessPath {
    pub fn from_path(path: &std::path::Path) -> Result<Self, PathError> {
        use std::os::unix::ffi::OsStrExt as _;
        Self::from_bytes(path.as_os_str().as_bytes())
    }

    pub fn to_path_buf(&self) -> std::path::PathBuf {
        use std::os::unix::ffi::OsStrExt as _;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&self.0))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathWire {
    encoding: String,
    value: String,
}

const ENCODING_UTF8: &str = "utf8";
const ENCODING_HEX: &str = "hex";

impl From<LosslessPath> for PathWire {
    fn from(path: LosslessPath) -> Self {
        match String::from_utf8(path.0) {
            Ok(text) => Self {
                encoding: ENCODING_UTF8.to_owned(),
                value: text,
            },
            Err(error) => {
                let bytes: &[u8] = error.as_bytes();
                let mut hex = String::with_capacity(bytes.len() * 2);
                for byte in bytes {
                    push_hex(&mut hex, *byte);
                }
                Self {
                    encoding: ENCODING_HEX.to_owned(),
                    value: hex,
                }
            }
        }
    }
}

fn push_hex(text: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    text.push(char::from(DIGITS[usize::from(byte >> 4)]));
    text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl TryFrom<PathWire> for LosslessPath {
    type Error = PathError;

    fn try_from(wire: PathWire) -> Result<Self, Self::Error> {
        match wire.encoding.as_str() {
            ENCODING_UTF8 => Self::from_bytes(wire.value),
            ENCODING_HEX => {
                let (pairs, remainder) = wire.value.as_bytes().as_chunks::<2>();
                if !remainder.is_empty() {
                    return Err(PathError::MalformedHex);
                }
                let bytes: Vec<u8> = pairs
                    .iter()
                    .map(|[high, low]| Some(hex_digit(*high)? << 4 | hex_digit(*low)?))
                    .collect::<Option<Vec<u8>>>()
                    .ok_or(PathError::MalformedHex)?;
                if !bytes.is_empty() && std::str::from_utf8(&bytes).is_ok() {
                    return Err(PathError::NotCanonical);
                }
                Self::from_bytes(bytes)
            }
            _ => Err(PathError::UnsupportedEncoding),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceNumber(i32);

impl DeviceNumber {
    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i32 {
        self.0
    }
}

unsigned_quantity! {
    InodeNumber
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileObjectEvidence {
    pub device: DeviceNumber,
    pub inode: InodeNumber,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath, PathError};

    #[test]
    fn a_utf8_path_round_trips_as_text() {
        let path = LosslessPath::from_bytes("/Users/a/Библиотека").unwrap();
        let value = serde_json::to_value(&path).unwrap();
        assert_eq!(
            value,
            json!({ "encoding": "utf8", "value": "/Users/a/Библиотека" })
        );
        assert_eq!(serde_json::from_value::<LosslessPath>(value).unwrap(), path);
        assert_eq!(path.as_utf8(), Some("/Users/a/Библиотека"));
    }

    #[test]
    fn a_path_that_is_not_utf8_keeps_its_bytes() {
        let path = LosslessPath::from_bytes(b"/f\xff".to_vec()).unwrap();
        let value = serde_json::to_value(&path).unwrap();
        assert_eq!(value, json!({ "encoding": "hex", "value": "2f66ff" }));
        let decoded: LosslessPath = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.as_bytes(), b"/f\xff");
        assert_eq!(decoded.as_utf8(), None);
        assert_eq!(decoded.display_label(), "/f\\xff");
    }

    #[test]
    fn the_display_label_escapes_invisible_format_characters() {
        let path = LosslessPath::from_bytes("/a/\u{202E}gpj.exe\u{200B}".as_bytes()).unwrap();
        assert_eq!(path.display_label(), "/a/\\u{202e}gpj.exe\\u{200b}");
    }

    #[test]
    fn the_display_label_escapes_the_invisible_fillers_and_tags() {
        for character in [
            '\u{00AD}',
            '\u{034F}',
            '\u{115F}',
            '\u{1160}',
            '\u{180E}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFA}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            let path = LosslessPath::from_bytes(format!("/a{character}b").as_bytes()).unwrap();
            let expected: String = character.escape_unicode().to_string();
            assert_eq!(path.display_label(), format!("/a{expected}b"));
        }
    }

    #[test]
    fn the_display_label_escapes_control_characters_and_backslashes() {
        let path = LosslessPath::from_bytes("/a\nb\\c").unwrap();
        assert_eq!(path.display_label(), "/a\\u{a}b\\\\c");
    }

    #[test]
    fn decoding_rejects_a_path_outside_the_contract() {
        for (value, error) in [
            (json!({ "encoding": "utf8", "value": "" }), PathError::Empty),
            (json!({ "encoding": "hex", "value": "" }), PathError::Empty),
            (
                json!({ "encoding": "utf8", "value": "/a\u{0}b" }),
                PathError::ContainsNul,
            ),
            (
                json!({ "encoding": "hex", "value": "2f00ff" }),
                PathError::ContainsNul,
            ),
            (
                json!({ "encoding": "hex", "value": "2f6" }),
                PathError::MalformedHex,
            ),
            (
                json!({ "encoding": "hex", "value": "2F66FF" }),
                PathError::MalformedHex,
            ),
            (
                json!({ "encoding": "hex", "value": "zz" }),
                PathError::MalformedHex,
            ),
            (
                json!({ "encoding": "hex", "value": "2f66" }),
                PathError::NotCanonical,
            ),
            (
                json!({ "encoding": "base64", "value": "L2Y=" }),
                PathError::UnsupportedEncoding,
            ),
        ] {
            let message: String = serde_json::from_value::<LosslessPath>(value)
                .unwrap_err()
                .to_string();
            assert_eq!(message, error.to_string());
        }
        assert!(serde_json::from_value::<LosslessPath>(json!("/a")).is_err());
        let competing = json!({ "encoding": "utf8", "value": "/a", "bytes": "2f62" });
        assert!(serde_json::from_value::<LosslessPath>(competing).is_err());
        assert_eq!(LosslessPath::from_bytes(Vec::new()), Err(PathError::Empty));
    }

    #[cfg(unix)]
    #[test]
    fn a_platform_path_converts_without_loss() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        use std::path::Path;

        let native: &Path = Path::new(OsStr::from_bytes(b"/tmp/\xfe name"));
        let path = LosslessPath::from_path(native).unwrap();
        assert_eq!(path.to_path_buf(), native);
    }

    #[test]
    fn file_object_evidence_round_trips() {
        let evidence = FileObjectEvidence {
            device: DeviceNumber::new(16_777_234),
            inode: InodeNumber::new(u64::MAX),
        };
        let value = serde_json::to_value(evidence).unwrap();
        assert_eq!(
            value,
            json!({ "device": 16_777_234, "inode": "18446744073709551615" })
        );
        assert_eq!(
            serde_json::from_value::<FileObjectEvidence>(value).unwrap(),
            evidence
        );
    }
}
