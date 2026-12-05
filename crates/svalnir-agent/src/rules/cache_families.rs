use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

pub const CATALOG_TEXT: &str = include_str!("../../data/cache-families.toml");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheFamily {
    pub key: String,
    pub identifiers: Vec<String>,
    pub aliases: Vec<String>,
    pub display_name: String,
    pub kind: String,
    pub consequence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    family: Vec<CacheFamily>,
}

#[must_use]
pub fn parse_catalog(text: &str) -> Option<Vec<CacheFamily>> {
    toml::from_str::<Catalog>(text)
        .ok()
        .map(|catalog| catalog.family)
}

static FAMILIES: LazyLock<Vec<CacheFamily>> =
    LazyLock::new(|| parse_catalog(CATALOG_TEXT).unwrap_or_default());

#[must_use]
pub fn families() -> &'static [CacheFamily] {
    &FAMILIES
}

#[must_use]
pub fn family_of(name: &str) -> Option<&'static CacheFamily> {
    families().iter().find(|family| {
        family
            .identifiers
            .iter()
            .chain(&family.aliases)
            .any(|known| known.eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::app_caches::has_identifier_form;

    #[test]
    fn each_entry_has_all_fields_and_a_unique_key_and_name() {
        let families: Vec<CacheFamily> = parse_catalog(CATALOG_TEXT).expect("catalog parses");
        assert_ne!(families.len(), 0);
        let mut keys: Vec<&str> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        for family in &families {
            assert_ne!(family.key.len(), 0);
            assert!(
                family
                    .key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
                "{}",
                family.key
            );
            assert!(!keys.contains(&family.key.as_str()), "{}", family.key);
            keys.push(&family.key);
            assert!(!family.display_name.is_empty(), "{}", family.key);
            assert!(!family.kind.is_empty(), "{}", family.key);
            assert!(family.consequence.ends_with('.'), "{}", family.key);
            assert!(
                !family.identifiers.is_empty() || !family.aliases.is_empty(),
                "{}",
                family.key
            );
            for identifier in &family.identifiers {
                assert!(has_identifier_form(identifier), "{identifier}");
                assert!(!identifier.starts_with("com.apple."), "{identifier}");
            }
            for name in family.identifiers.iter().chain(&family.aliases) {
                let folded: String = name.to_ascii_lowercase();
                assert_ne!(folded.len(), 0);
                assert!(!names.contains(&folded), "{name}");
                names.push(folded);
            }
        }
        assert_eq!(families, super::families());
    }

    #[test]
    fn a_unit_name_finds_its_family_by_identifier_or_alias() {
        assert_eq!(
            family_of("com.google.chrome").map(|family| family.key.as_str()),
            Some("google-chrome")
        );
        assert_eq!(
            family_of("JetBrains").map(|family| family.key.as_str()),
            Some("jetbrains")
        );
        assert!(family_of("com.example.Unknown").is_none());
    }

    #[test]
    fn a_malformed_catalog_is_refused() {
        assert!(parse_catalog("[[family]]\nkey = \"x\"\n").is_none());
        assert!(parse_catalog("[[family]]\nkey = \"x\"\nidentifiers = []\naliases = []\ndisplay_name = \"X\"\nkind = \"k\"\nconsequence = \"c.\"\nextra = 1\n").is_none());
    }
}
