use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_CLIENT_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ClientNameError {
    #[error("the client name is empty")]
    Empty,
    #[error("the client name has more than {MAX_CLIENT_NAME_CHARS} characters")]
    TooLong,
    #[error("the client name has a character that is not printable")]
    NotPrintable,
}

#[must_use]
pub fn is_unprintable(character: char) -> bool {
    character.is_control() || crate::file::is_invisible_format(character)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientName(String);

impl ClientName {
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

    pub fn declared(text: &str) -> Result<Self, ClientNameError> {
        if text.chars().any(is_unprintable) {
            return Err(ClientNameError::NotPrintable);
        }
        let cut: String = text.chars().take(MAX_CLIENT_NAME_CHARS).collect();
        Self::new(&cut)
    }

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
        let wide: String = "名".repeat(70);
        assert_eq!(
            ClientName::declared(&wide).unwrap().as_str(),
            "名".repeat(MAX_CLIENT_NAME_CHARS)
        );
        let hidden: String = format!("{}\u{202e}", "x".repeat(100));
        assert_eq!(
            ClientName::declared(&hidden),
            Err(ClientNameError::NotPrintable)
        );
        assert_eq!(ClientName::declared("   "), Err(ClientNameError::Empty));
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
