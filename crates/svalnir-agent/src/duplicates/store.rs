//! The saved duplicate results, in `duplicates/` of the state directory
//! (`docs/INTERFACES.md` section 4, `duplicates`).
//!
//! Each result is one JSON file `RESULT_ID.json` with mode `0600`. The
//! directory keeps the newest results; a result older than the retention is
//! removed. A saved result is an observation: a plan measures each member
//! again, and gives no authority.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use svalnir_core::duplicate::{DUPLICATE_RESULT_SCHEMA_VERSION, DuplicateResult};
use svalnir_core::id::DuplicateResultId;
use thiserror::Error;

use crate::client::{StateDirectoryError, create_state_directory, is_private_directory};

/// The directory of the results in the state directory.
pub const RESULTS_DIRECTORY: &str = "duplicates";

/// The largest number of results that the directory keeps.
pub const MAX_RESULTS: usize = 32;

/// The age after which a result is removed.
pub const RETENTION: Duration = Duration::from_hours(7 * 24);

/// The largest result that this build reads.
const MAX_RESULT_BYTES: u64 = 64 * 1024 * 1024;

/// The largest number of directory entries that one removal pass reads.
const MAX_PRUNE_ENTRIES: usize = 4096;

/// Why a result was not saved or not read.
#[derive(Debug, Error)]
pub enum StoreError {
    /// No result has the identity.
    #[error("no saved duplicate result has this identity")]
    NotFound,
    /// The result has a different schema version, or cannot be decoded.
    #[error("the saved duplicate result cannot be used by this build")]
    NotUsable,
    /// The state directory or the results directory is not private.
    #[error("the state directory is not private")]
    NotPrivate,
    /// A filesystem call failed.
    #[error("the saved duplicate results are not available: {0}")]
    Unavailable(#[source] std::io::Error),
}

impl From<StateDirectoryError> for StoreError {
    fn from(error: StateDirectoryError) -> Self {
        match error {
            StateDirectoryError::NotPrivate => Self::NotPrivate,
            StateDirectoryError::NotWritable(kind) => Self::Unavailable(kind.into()),
        }
    }
}

/// The file name of a result. The identity has only letters, digits, `.`,
/// `_`, `:`, and `-`; an identity that starts with `.` has no file.
fn file_name(id: &DuplicateResultId) -> Option<String> {
    (!id.as_str().starts_with('.')).then(|| format!("{}.json", id.as_str()))
}

/// Saves `result` in the state directory `state_directory`, which this
/// function makes private when it is absent, and removes the results above
/// the bounds.
///
/// # Errors
///
/// Returns a [`StoreError`] when a directory is not private or a call
/// fails. A result that was written stays when the removal pass fails.
pub fn save(state_directory: &Path, result: &DuplicateResult) -> Result<PathBuf, StoreError> {
    create_state_directory(state_directory)?;
    let directory: PathBuf = state_directory.join(RESULTS_DIRECTORY);
    create_state_directory(&directory)?;
    let name: String = file_name(&result.result_id).ok_or(StoreError::NotUsable)?;
    let text: Vec<u8> = serde_json::to_vec(result).map_err(|_| StoreError::NotUsable)?;
    let temporary: PathBuf = directory.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(StoreError::Unavailable)?;
    let written = file
        .write_all(&text)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, directory.join(&name)));
    if let Err(error) = written {
        let _removed = std::fs::remove_file(&temporary);
        return Err(StoreError::Unavailable(error));
    }
    prune(&directory, SystemTime::now());
    Ok(directory.join(name))
}

/// Reads the result `id` from the state directory `state_directory`.
///
/// # Errors
///
/// Returns [`StoreError::NotFound`] for an unknown identity,
/// [`StoreError::NotUsable`] for a result of a different schema version or
/// one that cannot be decoded, and [`StoreError::NotPrivate`] for a results
/// directory that is not private.
pub fn load(state_directory: &Path, id: &DuplicateResultId) -> Result<DuplicateResult, StoreError> {
    let directory: PathBuf = state_directory.join(RESULTS_DIRECTORY);
    let name: String = file_name(id).ok_or(StoreError::NotFound)?;
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound);
        }
        Err(error) => return Err(StoreError::Unavailable(error)),
        Ok(_) if !is_private_directory(&directory) => return Err(StoreError::NotPrivate),
        Ok(_) => {}
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(directory.join(name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound);
        }
        Err(error) => return Err(StoreError::Unavailable(error)),
    };
    let metadata = file.metadata().map_err(StoreError::Unavailable)?;
    if !metadata.is_file() || metadata.len() > MAX_RESULT_BYTES {
        return Err(StoreError::NotUsable);
    }
    let mut text: Vec<u8> = Vec::new();
    file.take(MAX_RESULT_BYTES)
        .read_to_end(&mut text)
        .map_err(StoreError::Unavailable)?;
    // The version is read before each other field: a result of a different
    // version is not decoded.
    let value: serde_json::Value =
        serde_json::from_slice(&text).map_err(|_| StoreError::NotUsable)?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(u64::from(DUPLICATE_RESULT_SCHEMA_VERSION))
    {
        return Err(StoreError::NotUsable);
    }
    let result: DuplicateResult =
        serde_json::from_value(value).map_err(|_| StoreError::NotUsable)?;
    if &result.result_id != id {
        return Err(StoreError::NotUsable);
    }
    Ok(result)
}

/// Removes the results older than [`RETENTION`] and the results above
/// [`MAX_RESULTS`], the oldest first. A failure leaves the file.
fn prune(directory: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut results: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.take(MAX_PRUNE_ENTRIES).flatten() {
        let path: PathBuf = entry.path();
        let is_result: bool = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| !name.starts_with('.'))
            && path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_result || !metadata.is_file() {
            continue;
        }
        let modified: SystemTime = metadata.modified().unwrap_or(now);
        results.push((modified, path));
    }
    results.sort_by_key(|(modified, _)| std::cmp::Reverse(*modified));
    for (index, (modified, path)) in results.into_iter().enumerate() {
        let expired: bool = now
            .duration_since(modified)
            .is_ok_and(|age| age > RETENTION);
        if expired || index >= MAX_RESULTS {
            let _removed = std::fs::remove_file(path);
        }
    }
}
