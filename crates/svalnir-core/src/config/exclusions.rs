use std::time::Duration;
use thiserror::Error;
use toml_edit::{Array, DocumentMut, Item, Table, Value};

use super::template::PERSONAL_FOLDERS;
use super::{ConfigPath, GuardedFolder, ValidatedConfig, parse_and_validate};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionScope {
    ManualAndAutomatic,
    Automatic,
}

impl ExclusionScope {
    const fn key(self) -> (&'static [&'static str], &'static str) {
        match self {
            Self::ManualAndAutomatic => (&["protections"], "excluded_paths"),
            Self::Automatic => (&["disk_guard", "exclusions"], "paths"),
        }
    }

    #[must_use]
    pub const fn key_path(self) -> &'static str {
        match self {
            Self::ManualAndAutomatic => "protections.excluded_paths",
            Self::Automatic => "disk_guard.exclusions.paths",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    pub path: ConfigPath,
    pub scope: ExclusionScope,
    pub default_protection: bool,
}

#[must_use]
pub fn is_default_protection(path: &ConfigPath) -> bool {
    PERSONAL_FOLDERS
        .iter()
        .filter_map(|text| ConfigPath::parse(text).ok())
        .any(|folder| folder == *path)
}

#[must_use]
pub fn exclusions(config: &ValidatedConfig) -> Vec<Exclusion> {
    let manual = config
        .protections()
        .excluded_paths
        .iter()
        .map(|path| Exclusion {
            path: path.clone(),
            scope: ExclusionScope::ManualAndAutomatic,
            default_protection: is_default_protection(path),
        });
    let automatic = config
        .disk_guard()
        .exclusions
        .paths
        .iter()
        .map(|path| Exclusion {
            path: path.clone(),
            scope: ExclusionScope::Automatic,
            default_protection: false,
        });
    manual.chain(automatic).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExclusionEditError {
    #[error("the path is not valid: {0}")]
    InvalidPath(String),
    #[error("the list already has the path")]
    AlreadyPresent,
    #[error("the list does not have the path")]
    NotPresent,
    #[error("the path is a default protection, which this editor cannot remove")]
    DefaultProtection,
    #[error("the document cannot be edited: {0}")]
    Document(String),
    #[error("the new document is not valid: {0}")]
    Invalid(String),
}

impl ExclusionEditError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "invalid_exclusion_path",
            Self::AlreadyPresent => "exclusion_already_present",
            Self::NotPresent => "exclusion_not_present",
            Self::DefaultProtection => "default_protection",
            Self::Document(_) => "configuration_not_editable",
            Self::Invalid(_) => "invalid_configuration",
        }
    }
}

fn parse_path(text: &str) -> Result<ConfigPath, ExclusionEditError> {
    ConfigPath::parse(text).map_err(|error| ExclusionEditError::InvalidPath(error.to_string()))
}

fn table_mut<'a>(
    document: &'a mut DocumentMut,
    path: &[&str],
) -> Result<&'a mut Table, ExclusionEditError> {
    let mut table: &mut Table = document.as_table_mut();
    for name in path {
        let entry: &mut Item = table
            .entry(name)
            .or_insert_with(|| Item::Table(Table::new()));
        table = entry
            .as_table_mut()
            .ok_or_else(|| ExclusionEditError::Document(format!("`{name}` is not a table")))?;
    }
    Ok(table)
}

fn texts(array: &Array, key: &str) -> Result<Vec<String>, ExclusionEditError> {
    array
        .iter()
        .map(|value| {
            value.as_str().map(str::to_owned).ok_or_else(|| {
                ExclusionEditError::Document(format!("`{key}` has a value that is not text"))
            })
        })
        .collect()
}

fn parsed(texts: &[String]) -> Vec<Option<ConfigPath>> {
    texts
        .iter()
        .map(|text| ConfigPath::parse(text).ok())
        .collect()
}

fn validated(text: String) -> Result<String, ExclusionEditError> {
    match parse_and_validate(&text).result {
        Ok(_) => Ok(text),
        Err(findings) => Err(ExclusionEditError::Invalid(
            findings
                .first()
                .map_or_else(String::new, |finding| finding.message.clone()),
        )),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MonitoringSchedule {
    pub scan: Option<(String, Duration)>,
    pub inspection: Option<Duration>,
}

impl MonitoringSchedule {
    #[must_use]
    pub fn from_config(config: &ValidatedConfig) -> Self {
        let scan = config.scan();
        Self {
            scan: scan
                .scheduled_root
                .as_ref()
                .map(|root| (root.to_string(), scan.scheduled_interval)),
            inspection: scan.inspection_interval,
        }
    }

    pub fn apply_to(&self, base: &str) -> Result<String, ExclusionEditError> {
        let invalid = || ExclusionEditError::Invalid("Invalid monitoring schedule".to_owned());
        let parsed = parse_and_validate(base);
        let original = Self::from_config(parsed.config().ok_or_else(invalid)?);
        if &original == self {
            return Ok(base.to_owned());
        }
        let mut document = base
            .parse::<DocumentMut>()
            .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
        let scan = document
            .entry("scan")
            .or_insert_with(|| Item::Table(Table::new()))
            .as_table_like_mut()
            .ok_or_else(invalid)?;
        if self.scan != original.scan {
            if let Some((root, interval)) = &self.scan {
                let text = match *interval {
                    day if day == Duration::from_hours(24) => "1d",
                    week if week == Duration::from_hours(168) => "7d",
                    _ => return Err(invalid()),
                };
                scan.insert("scheduled_root", toml_edit::value(root.clone()));
                scan.insert("scheduled_interval", toml_edit::value(text.to_owned()));
            } else {
                scan.remove("scheduled_root");
                scan.remove("scheduled_interval");
            }
        }
        if self.inspection != original.inspection {
            if let Some(interval) = self.inspection {
                scan.insert(
                    "inspection_interval",
                    toml_edit::value(format!("{}ms", interval.as_millis())),
                );
            } else {
                scan.remove("inspection_interval");
            }
        }
        let text = document.to_string();
        let validated = parse_and_validate(&text);
        if Self::from_config(validated.config().ok_or_else(invalid)?) != *self {
            return Err(invalid());
        }
        Ok(text)
    }
}
pub fn set_guarded_folders(
    document: &str,
    folders: &[GuardedFolder],
) -> Result<String, ExclusionEditError> {
    let mut edited: DocumentMut = document
        .parse::<DocumentMut>()
        .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
    let table: &mut Table = table_mut(&mut edited, &["scan"])?;
    let array: Array = GuardedFolder::ALL
        .into_iter()
        .filter(|folder| folders.contains(folder))
        .map(GuardedFolder::as_str)
        .collect();
    table.insert("guarded_folders", Item::Value(Value::Array(array)));
    validated(edited.to_string())
}

pub fn add_exclusion(
    document: &str,
    scope: ExclusionScope,
    path: &str,
) -> Result<String, ExclusionEditError> {
    let added: ConfigPath = parse_path(path)?;
    let mut edited: DocumentMut = document
        .parse::<DocumentMut>()
        .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
    let (tables, key) = scope.key();
    let table: &mut Table = table_mut(&mut edited, tables)?;
    if let Some(item) = table.get_mut(key) {
        let array: &mut Array = item
            .as_array_mut()
            .ok_or_else(|| ExclusionEditError::Document(format!("`{key}` is not a list")))?;
        let list: Vec<String> = texts(array, key)?;
        if parsed(&list).iter().flatten().any(|known| *known == added) {
            return Err(ExclusionEditError::AlreadyPresent);
        }
        array.push(path);
    } else {
        let mut list: Vec<&str> = if scope == ExclusionScope::ManualAndAutomatic {
            PERSONAL_FOLDERS.to_vec()
        } else {
            Vec::new()
        };
        if list
            .iter()
            .filter_map(|text| ConfigPath::parse(text).ok())
            .any(|known| known == added)
        {
            return Err(ExclusionEditError::AlreadyPresent);
        }
        list.push(path);
        let array: Array = list.into_iter().collect();
        table.insert(key, Item::Value(Value::Array(array)));
    }
    validated(edited.to_string())
}

pub fn remove_exclusion(
    document: &str,
    scope: ExclusionScope,
    path: &str,
    home: Option<&std::path::Path>,
) -> Result<String, ExclusionEditError> {
    let removed: ConfigPath = parse_path(path)?;
    if scope == ExclusionScope::ManualAndAutomatic && is_default_protection(&removed) {
        return Err(ExclusionEditError::DefaultProtection);
    }
    let mut edited: DocumentMut = document
        .parse::<DocumentMut>()
        .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
    let (tables, key) = scope.key();
    let table: &mut Table = table_mut(&mut edited, tables)?;
    let Some(item) = table.get_mut(key) else {
        return Err(ExclusionEditError::NotPresent);
    };
    let array: &mut Array = item
        .as_array_mut()
        .ok_or_else(|| ExclusionEditError::Document(format!("`{key}` is not a list")))?;
    let list: Vec<String> = texts(array, key)?;
    let Some(index) = parsed(&list)
        .iter()
        .position(|known| known.as_ref() == Some(&removed))
    else {
        return Err(ExclusionEditError::NotPresent);
    };
    array.remove(index);
    let text: String = validated(edited.to_string())?;
    if scope == ExclusionScope::ManualAndAutomatic {
        let unprotected = |document: &str| {
            parse_and_validate(document)
                .result
                .map_or(usize::MAX, |config| {
                    config.unprotected_personal_folders(home).len()
                })
        };
        if unprotected(&text) > unprotected(document) {
            return Err(ExclusionEditError::DefaultProtection);
        }
    }
    Ok(text)
}

pub fn add_protected_executable(document: &str, path: &str) -> Result<String, ExclusionEditError> {
    let added: ConfigPath = parse_path(path)?;
    let mut edited: DocumentMut = document
        .parse::<DocumentMut>()
        .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
    let table: &mut Table = table_mut(&mut edited, &["protections"])?;
    let key: &str = PROTECTED_EXECUTABLES_KEY;
    if let Some(item) = table.get_mut(key) {
        let array: &mut Array = item
            .as_array_mut()
            .ok_or_else(|| ExclusionEditError::Document(format!("`{key}` is not a list")))?;
        let list: Vec<String> = texts(array, key)?;
        if parsed(&list).iter().flatten().any(|known| *known == added) {
            return Err(ExclusionEditError::AlreadyPresent);
        }
        array.push(path);
    } else {
        let array: Array = std::iter::once(path).collect();
        table.insert(key, Item::Value(Value::Array(array)));
    }
    validated(edited.to_string())
}

pub fn remove_protected_executable(
    document: &str,
    path: &str,
) -> Result<String, ExclusionEditError> {
    let removed: ConfigPath = parse_path(path)?;
    let mut edited: DocumentMut = document
        .parse::<DocumentMut>()
        .map_err(|error| ExclusionEditError::Document(error.to_string()))?;
    let table: &mut Table = table_mut(&mut edited, &["protections"])?;
    let key: &str = PROTECTED_EXECUTABLES_KEY;
    let Some(item) = table.get_mut(key) else {
        return Err(ExclusionEditError::NotPresent);
    };
    let array: &mut Array = item
        .as_array_mut()
        .ok_or_else(|| ExclusionEditError::Document(format!("`{key}` is not a list")))?;
    let list: Vec<String> = texts(array, key)?;
    let Some(index) = parsed(&list)
        .iter()
        .position(|known| known.as_ref() == Some(&removed))
    else {
        return Err(ExclusionEditError::NotPresent);
    };
    array.remove(index);
    validated(edited.to_string())
}

const PROTECTED_EXECUTABLES_KEY: &str = "protected_executable_paths";

#[cfg(test)]
#[path = "exclusions_tests.rs"]
mod tests;
