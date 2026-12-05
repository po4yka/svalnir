use std::io::Read;
use std::path::Path;

use serde::Serialize;

pub const MAX_DEFAULT_RECORD_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultSource {
    VersionFile,
    RustupSettings,
    NvmAlias,
    Absent,
}

struct Inventory {
    rule: &'static str,
    source: DefaultSource,
    command: Option<&'static str>,
    suffix: Option<&'static str>,
    depth: usize,
}

const INVENTORIES: [Inventory; 7] = [
    Inventory {
        rule: super::PYENV_VERSIONS_RULE_ID,
        source: DefaultSource::VersionFile,
        command: Some("pyenv uninstall"),
        suffix: None,
        depth: 2,
    },
    Inventory {
        rule: super::RBENV_VERSIONS_RULE_ID,
        source: DefaultSource::VersionFile,
        command: Some("rbenv uninstall"),
        suffix: None,
        depth: 2,
    },
    Inventory {
        rule: super::NODENV_VERSIONS_RULE_ID,
        source: DefaultSource::VersionFile,
        command: Some("nodenv uninstall"),
        suffix: None,
        depth: 2,
    },
    Inventory {
        rule: super::RUSTUP_TOOLCHAINS_RULE_ID,
        source: DefaultSource::RustupSettings,
        command: Some("rustup toolchain uninstall"),
        suffix: None,
        depth: 2,
    },
    Inventory {
        rule: super::ANDROID_AVD_RULE_ID,
        source: DefaultSource::Absent,
        command: Some("avdmanager delete avd -n"),
        suffix: Some(".avd"),
        depth: 2,
    },
    Inventory {
        rule: super::NVM_VERSIONS_RULE_ID,
        source: DefaultSource::NvmAlias,
        command: Some("nvm uninstall"),
        suffix: None,
        depth: 3,
    },
    Inventory {
        rule: super::USER_JDKS_RULE_ID,
        source: DefaultSource::Absent,
        command: None,
        suffix: Some(".jdk"),
        depth: 2,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionEntry {
    pub default: bool,
    pub owner_command: Option<String>,
}

#[must_use]
pub fn is_inventory_rule(rule: &str) -> bool {
    INVENTORIES.iter().any(|inventory| inventory.rule == rule)
}

#[must_use]
pub fn version_entry(rule: &str, unit: &Path) -> Option<VersionEntry> {
    let inventory: &Inventory = INVENTORIES
        .iter()
        .find(|inventory| inventory.rule == rule)?;
    let name: &str = unit.file_name()?.to_str()?;
    let version: &str = inventory
        .suffix
        .and_then(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name);
    let manager: Option<&Path> = unit.ancestors().nth(inventory.depth);
    let default: bool = match (inventory.source, manager) {
        (DefaultSource::VersionFile, Some(manager)) => read_bounded(&manager.join("version"))
            .is_some_and(|text| version_file_names(&text).contains(&name)),
        (DefaultSource::RustupSettings, Some(manager)) => {
            read_bounded(&manager.join("settings.toml"))
                .and_then(|text| rustup_default(&text))
                .is_some_and(|toolchain| {
                    name == toolchain
                        || name
                            .strip_prefix(toolchain.as_str())
                            .is_some_and(|rest| rest.starts_with('-'))
                })
        }
        (DefaultSource::NvmAlias, Some(manager)) => read_bounded(&manager.join("alias/default"))
            .is_some_and(|text| nvm_default_matches(text.trim(), name)),
        _ => false,
    };
    Some(VersionEntry {
        default,
        owner_command: inventory
            .command
            .map(|command| format!("{command} {}", shell_word(version))),
    })
}

fn read_bounded(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    if !file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_DEFAULT_RECORD_BYTES)
    {
        return None;
    }
    let mut text: String = String::new();
    file.take(MAX_DEFAULT_RECORD_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

fn nvm_default_matches(alias: &str, name: &str) -> bool {
    if alias.is_empty() {
        return false;
    }
    let bare: &str = alias.strip_prefix('v').unwrap_or(alias);
    let numeric: bool = bare
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.');
    name == alias
        || name.strip_prefix('v') == Some(bare)
        || (numeric
            && name
                .strip_prefix('v')
                .and_then(|rest| rest.strip_prefix(bare))
                .is_some_and(|rest| rest.starts_with('.')))
}

fn version_file_names(text: &str) -> Vec<&str> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(str::split_whitespace)
        .collect()
}

fn rustup_default(text: &str) -> Option<String> {
    text.lines()
        .take_while(|line| !line.trim_start().starts_with('['))
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "default_toolchain").then(|| value.trim().trim_matches('"').to_owned())
        })
        .filter(|toolchain| !toolchain.is_empty())
}

fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-@".contains(&byte))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{rustup_default, shell_word, version_entry, version_file_names};

    fn unit(manager: &Path, root: &str, name: &str) -> PathBuf {
        let path: PathBuf = manager.join(root).join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn the_version_file_marks_the_default_and_the_command_names_the_version() {
        let home = tempfile::tempdir().unwrap();
        let pyenv: PathBuf = home.path().join(".pyenv");
        let current: PathBuf = unit(&pyenv, "versions", "3.12.4");
        let older: PathBuf = unit(&pyenv, "versions", "3.9.19");
        std::fs::write(pyenv.join("version"), "3.12.4 system\n").unwrap();
        let entry = version_entry("pyenv.versions", &current).unwrap();
        assert!(entry.default);
        assert_eq!(
            entry.owner_command.as_deref(),
            Some("pyenv uninstall 3.12.4")
        );
        assert!(!version_entry("pyenv.versions", &older).unwrap().default);
        std::fs::remove_file(pyenv.join("version")).unwrap();
        assert!(!version_entry("pyenv.versions", &current).unwrap().default);
        assert_eq!(version_entry("cargo.registry-cache", &current), None);
    }

    #[test]
    fn the_rustup_default_matches_the_toolchain_with_its_host() {
        let home = tempfile::tempdir().unwrap();
        let rustup: PathBuf = home.path().join(".rustup");
        let stable: PathBuf = unit(&rustup, "toolchains", "stable-aarch64-apple-darwin");
        let stable_old: PathBuf = unit(&rustup, "toolchains", "stablex-aarch64-apple-darwin");
        let nightly: PathBuf = unit(&rustup, "toolchains", "nightly-aarch64-apple-darwin");
        std::fs::write(
            rustup.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable\"\n\n[overrides]\n",
        )
        .unwrap();
        assert!(version_entry("rustup.toolchains", &stable).unwrap().default);
        assert!(
            !version_entry("rustup.toolchains", &stable_old)
                .unwrap()
                .default
        );
        let entry = version_entry("rustup.toolchains", &nightly).unwrap();
        assert!(!entry.default);
        assert_eq!(
            entry.owner_command.as_deref(),
            Some("rustup toolchain uninstall nightly-aarch64-apple-darwin")
        );
    }

    #[test]
    fn a_virtual_device_has_no_default_and_its_command_has_the_name() {
        let home = tempfile::tempdir().unwrap();
        let android: PathBuf = home.path().join(".android");
        let device: PathBuf = unit(&android, "avd", "Pixel 8 API.avd");
        let entry = version_entry("android.avd", &device).unwrap();
        assert!(!entry.default);
        assert_eq!(
            entry.owner_command.as_deref(),
            Some("avdmanager delete avd -n 'Pixel 8 API'")
        );
    }

    #[test]
    fn the_parsers_read_only_the_documented_forms() {
        assert_eq!(
            version_file_names("3.12.4 # pinned\n\n3.11.9\n"),
            ["3.12.4", "3.11.9"]
        );
        assert_eq!(
            rustup_default("[overrides]\ndefault_toolchain = \"x\"\n"),
            None
        );
        assert_eq!(rustup_default("default_toolchain = \"\"\n"), None);
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_word(""), "''");
    }

    #[test]
    fn the_nvm_alias_marks_the_default_and_a_user_jdk_has_no_command() {
        let home = tempfile::tempdir().unwrap();
        let nvm: PathBuf = home.path().join(".nvm");
        let current: PathBuf = unit(&nvm, "versions/node", "v20.11.1");
        let other: PathBuf = unit(&nvm, "versions/node", "v200.0.0");
        std::fs::create_dir_all(nvm.join("alias")).unwrap();
        std::fs::write(nvm.join("alias/default"), "20\n").unwrap();
        let entry = version_entry("nvm.versions", &current).unwrap();
        assert!(entry.default);
        assert_eq!(
            entry.owner_command.as_deref(),
            Some("nvm uninstall v20.11.1")
        );
        assert!(!version_entry("nvm.versions", &other).unwrap().default);
        std::fs::write(nvm.join("alias/default"), "lts/*\n").unwrap();
        assert!(!version_entry("nvm.versions", &current).unwrap().default);
        let jdk: PathBuf = unit(
            home.path(),
            "Library/Java/JavaVirtualMachines",
            "temurin-21.jdk",
        );
        let entry = version_entry("java.user-jdks", &jdk).unwrap();
        assert!(!entry.default);
        assert_eq!(entry.owner_command, None);
    }
}
