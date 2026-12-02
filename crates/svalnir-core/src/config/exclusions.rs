//! The path exclusions of a configuration, and the new configuration
//! document of one change of them (`docs/POLICY_SPEC.md` section 12, "Path
//! exclusions editor").
//!
//! A change only adds protection or removes a path that the user added: a
//! personal folder of the template default of `[protections].excluded_paths`
//! cannot be removed through these functions. Each change gives a new
//! document that the caller activates through validation and `config
//! apply`; the edit keeps each other key, comment, and format of the
//! document.

use thiserror::Error;
use toml_edit::{Array, DocumentMut, Item, Table, Value};

use super::template::PERSONAL_FOLDERS;
use super::{ConfigPath, GuardedFolder, ValidatedConfig, parse_and_validate};

/// The list of a path exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionScope {
    /// `[protections].excluded_paths`: manual and automatic actions.
    ManualAndAutomatic,
    /// `[disk_guard.exclusions].paths`: automatic disk-guard work.
    Automatic,
}

impl ExclusionScope {
    /// The table and the key of the list.
    const fn key(self) -> (&'static [&'static str], &'static str) {
        match self {
            Self::ManualAndAutomatic => (&["protections"], "excluded_paths"),
            Self::Automatic => (&["disk_guard", "exclusions"], "paths"),
        }
    }

    /// The key path, for example `protections.excluded_paths`.
    #[must_use]
    pub const fn key_path(self) -> &'static str {
        match self {
            Self::ManualAndAutomatic => "protections.excluded_paths",
            Self::Automatic => "disk_guard.exclusions.paths",
        }
    }
}

/// One path exclusion of a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    /// The path as the configuration gives it.
    pub path: ConfigPath,
    /// The list that has it.
    pub scope: ExclusionScope,
    /// True for a personal folder of the template default, which an edit
    /// cannot remove.
    pub default_protection: bool,
}

/// Whether `path` is a personal folder of the template default.
#[must_use]
pub fn is_default_protection(path: &ConfigPath) -> bool {
    PERSONAL_FOLDERS
        .iter()
        .filter_map(|text| ConfigPath::parse(text).ok())
        .any(|folder| folder == *path)
}

/// Each path exclusion of `config`: `[protections].excluded_paths`, then
/// `[disk_guard.exclusions].paths`.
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

/// Why a change of an exclusion gives no new document.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExclusionEditError {
    /// The path is not a path of the configuration grammar.
    #[error("the path is not valid: {0}")]
    InvalidPath(String),
    /// The list already has the path.
    #[error("the list already has the path")]
    AlreadyPresent,
    /// The list does not have the path.
    #[error("the list does not have the path")]
    NotPresent,
    /// The path is a personal folder of the template default, which this
    /// editor cannot remove.
    #[error("the path is a default protection, which this editor cannot remove")]
    DefaultProtection,
    /// The document cannot be read as TOML, or the list has a value that
    /// is not text.
    #[error("the document cannot be edited: {0}")]
    Document(String),
    /// The new document does not pass the validation.
    #[error("the new document is not valid: {0}")]
    Invalid(String),
}

impl ExclusionEditError {
    /// The stable code.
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

/// The table of `path` in `document`, made when it is absent.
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

/// The paths of the list, as text.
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

/// The parsed paths of a list.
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

/// The new document of `document` with `[scan].guarded_folders` set to
/// `folders`, in the sequence of [`GuardedFolder::ALL`]
/// (`docs/POLICY_SPEC.md` section 3, "Guarded folders of a scan"). The edit
/// keeps the comments and the layout of the rest of the document.
///
/// # Errors
///
/// Returns the reason when the document cannot be edited or the new
/// document is not valid.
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

/// The new document of `document` with `path` added to the list of
/// `scope`. A document with no `[protections].excluded_paths` has the
/// template default, so the new list has the personal folders and the path.
///
/// # Errors
///
/// Returns the reason when the path is not valid, the list has it, the
/// document cannot be edited, or the new document is not valid.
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
    // The list of the document is changed in place, so its comments and its
    // layout stay.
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
        // The default of `excluded_paths` is the personal folders, so a new
        // list has them and the path; the default of `paths` is empty.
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

/// The new document of `document` with `path` removed from the list of
/// `scope`. A personal folder of the template default is not removed, in
/// any spelling: a remove that leaves a personal folder with no protection
/// that it had ([`ValidatedConfig::unprotected_personal_folders`], with
/// `home`) is refused.
///
/// # Errors
///
/// Returns the reason when the path is not valid, is a default protection,
/// is not in the list, the document cannot be edited, or the new document is
/// not valid.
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

/// The new document of `document` with the executable path `path` added to
/// `[protections].protected_executable_paths` (`GUI-01`): a process whose
/// executable is at or below the path is not a target of a manual or an
/// automatic stop (`docs/POLICY_SPEC.md` section 12). The edit changes that
/// one entry and keeps the comments and the layout of the rest of the
/// document.
///
/// # Errors
///
/// Returns the reason when the path is not valid, the list has it, the
/// document cannot be edited, or the new document is not valid.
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

/// The new document of `document` with the executable path `path` removed
/// from `[protections].protected_executable_paths` (`GUI-01`): the first
/// entry that is the same location, also in another spelling. The edit
/// removes one entry only; another entry of the same location stays and
/// keeps its protection. A hard protection is not in this list, so no edit
/// removes one.
///
/// # Errors
///
/// Returns the reason when the path is not valid, is not in the list, the
/// document cannot be edited, or the new document is not valid.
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

/// The key of the protected executable paths in `[protections]`.
const PROTECTED_EXECUTABLES_KEY: &str = "protected_executable_paths";

#[cfg(test)]
#[path = "exclusions_tests.rs"]
mod tests;
