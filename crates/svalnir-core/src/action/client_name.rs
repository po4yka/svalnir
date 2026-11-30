//! The declared client name of a principal (`docs/ACTION_CONTRACTS.md`
//! section 3).
//!
//! A coding agent gives its name in the MCP `initialize` request. The name
//! is a label that the client gives about itself: it is not an identity, it
//! is not authenticated, and no policy decision, admission check,
//! authorization, or protection reads it. It is in the record of a request
//! only so that a user can see which client sent the request.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The largest number of characters (Unicode scalar values) of a name.
pub const MAX_CLIENT_NAME_CHARS: usize = 64;

/// Why a text is not a client name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ClientNameError {
    /// The text is empty or has only white space.
    #[error("the client name is empty")]
    Empty,
    /// The text has more than [`MAX_CLIENT_NAME_CHARS`] characters.
    #[error("the client name has more than {MAX_CLIENT_NAME_CHARS} characters")]
    TooLong,
    /// The text has a character that is not printable.
    #[error("the client name has a character that is not printable")]
    NotPrintable,
}

/// True for a character that a name cannot have: a control character, or a
/// character that changes how the text around it is shown and has no glyph
/// of its own (the list of [`crate::file::is_invisible_format`]: zero-width
/// and filler characters, bidirectional controls, line and paragraph
/// separators, and tag characters). Such a character can make a name look
/// blank or like a different name.
#[must_use]
pub fn is_unprintable(character: char) -> bool {
    character.is_control() || crate::file::is_invisible_format(character)
}

/// A declared client name: 1 to [`MAX_CLIENT_NAME_CHARS`] printable
/// characters, not only white space. A decoded value is checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientName(String);

impl ClientName {
    /// Checks `text` as a client name.
    ///
    /// # Errors
    ///
    /// Returns the first rule that `text` breaks: a character that is not
    /// printable, then the length, then an empty text.
    pub fn new(text: &str) -> Result<Self, ClientNameError> {
        if text.chars().any(is_unprintable) {
            return Err(ClientNameError::NotPrintable);
        }
        if text.chars().count() > MAX_CLIENT_NAME_CHARS {
            return Err(ClientNameError::TooLong);
        }
        if text.trim().is_empty() {
            return Err(ClientNameError::Empty);
        }
        Ok(Self(text.to_owned()))
    }

    /// The name that a client declares in `text`, as the MCP server
    /// records it (`docs/INTERFACES.md` section 17): a text with more than
    /// [`MAX_CLIENT_NAME_CHARS`] characters is cut to its first
    /// [`MAX_CLIENT_NAME_CHARS`] characters; a text with a character that
    /// is not printable, anywhere in it, gives no name; and a text that is
    /// empty or only white space, also after the cut, gives no name.
    ///
    /// # Errors
    ///
    /// Returns [`ClientNameError::NotPrintable`] or
    /// [`ClientNameError::Empty`]; never [`ClientNameError::TooLong`].
    pub fn declared(text: &str) -> Result<Self, ClientNameError> {
        if text.chars().any(is_unprintable) {
            return Err(ClientNameError::NotPrintable);
        }
        let cut: String = text.chars().take(MAX_CLIENT_NAME_CHARS).collect();
        Self::new(&cut)
    }

    /// The text of the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ClientName {
    type Error = ClientNameError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<ClientName> for String {
    fn from(name: ClientName) -> Self {
        name.0
    }
}

impl std::fmt::Display for ClientName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_printable_characters_and_a_bounded_length() {
        assert_eq!(
            ClientName::new("claude-code").unwrap().as_str(),
            "claude-code"
        );
        assert_eq!(
            ClientName::new("Zed Agent ✓").unwrap().as_str(),
            "Zed Agent ✓"
        );
        let longest: String = "é".repeat(MAX_CLIENT_NAME_CHARS);
        assert!(ClientName::new(&longest).is_ok());
        let longer: String = "é".repeat(MAX_CLIENT_NAME_CHARS + 1);
        assert_eq!(ClientName::new(&longer), Err(ClientNameError::TooLong));
        for empty in ["", " ", "\u{3000}"] {
            assert_eq!(ClientName::new(empty), Err(ClientNameError::Empty));
        }
        for unprintable in [
            "a\nb",
            "a\u{1b}[31m",
            "a\u{7f}",
            "a\u{85}",
            "a\u{202e}b",
            "a\u{2066}",
            "a\u{200b}",
            "a\u{2028}",
            "\u{feff}a",
            "a\u{61c}",
            "\u{3164}",
            "a\u{ad}b",
            "a\u{e0041}",
        ] {
            assert_eq!(
                ClientName::new(unprintable),
                Err(ClientNameError::NotPrintable),
                "{unprintable:?}"
            );
        }
    }

    #[test]
    fn a_declared_name_is_cut_or_refused() {
        let long: String = "x".repeat(200);
        let cut = ClientName::declared(&long).unwrap();
        assert_eq!(cut.as_str().chars().count(), MAX_CLIENT_NAME_CHARS);
        // The cut is at a character, not at a byte.
        let wide: String = "名".repeat(70);
        assert_eq!(
            ClientName::declared(&wide).unwrap().as_str(),
            "名".repeat(MAX_CLIENT_NAME_CHARS)
        );
        // A character that is not printable after the cut also refuses
        // the name.
        let hidden: String = format!("{}\u{202e}", "x".repeat(100));
        assert_eq!(
            ClientName::declared(&hidden),
            Err(ClientNameError::NotPrintable)
        );
        assert_eq!(ClientName::declared("   "), Err(ClientNameError::Empty));
        // A cut that leaves only white space gives no name.
        let spaces: String = format!("{}x", " ".repeat(64));
        assert_eq!(ClientName::declared(&spaces), Err(ClientNameError::Empty));
    }

    #[test]
    fn a_stored_principal_has_a_name_only_with_the_role_of_a_coding_agent() {
        use crate::action::{ClientRole, Principal};
        use crate::process::Uid;

        let principal = Principal {
            uid: Uid::new(501),
            session: None,
            role: ClientRole::CodingAgent,
            client_name: Some(ClientName::new("zed").unwrap()),
        };
        let text: String = serde_json::to_string(&principal).unwrap();
        assert!(text.contains("\"client_name\":\"zed\""), "{text}");
        assert_eq!(serde_json::from_str::<Principal>(&text).unwrap(), principal);
        let wrong: String = text.replace("\"coding_agent\"", "\"cli\"");
        assert!(serde_json::from_str::<Principal>(&wrong).is_err());
        let unprintable: String = text.replace("\"zed\"", "\"z\\u202ed\"");
        assert!(serde_json::from_str::<Principal>(&unprintable).is_err());
        let unknown: String = text.replace("\"client_name\"", "\"client_label\"");
        assert!(serde_json::from_str::<Principal>(&unknown).is_err());
    }

    #[test]
    fn a_decoded_name_is_checked() {
        let name: ClientName = serde_json::from_str("\"cursor\"").unwrap();
        assert_eq!(serde_json::to_string(&name).unwrap(), "\"cursor\"");
        assert!(serde_json::from_str::<ClientName>("\"a\\u0007\"").is_err());
        assert!(serde_json::from_str::<ClientName>("\"\"").is_err());
    }
}
