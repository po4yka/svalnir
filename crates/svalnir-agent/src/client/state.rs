//! The versions of a state directory, and the set-aside of a state
//! directory that this build does not read.
//!
//! `docs/INTERFACES.md` section 2 lists the base versions of the stored
//! formats, and section 4 owns `svalnir state set-aside` and the
//! `state_versions` of `doctor`. The CLI calls this module; the version
//! errors of the agent, of the CLI, and of the GPUI client name
//! [`SET_ASIDE_COMMAND`].
//!
//! The set-aside has two steps, so that the caller can ask for an approval
//! between them while the coordinator lock is held:
//! [`prepare_set_aside`] takes the lock, binds the open state directory,
//! and reads the versions; [`PreparedSetAside::commit`] renames the bound
//! directory in its open parent directory, with no replacement of an
//! existing name. Nothing is removed.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::file::DeviceNumber;
use svalnir_core::time::WallTime;

use crate::executor::fs::native::{self, Metadata};
use crate::journal::{
    CoordinatorLock, CoordinatorLockError, CoordinatorRole, JOURNAL_VERSION, OperationJournal,
    OperationJournalError, coordinator_lock_path,
};
use crate::runtime::journal_path;
use crate::store::{STATE_STORE_VERSION, Store, StoreError};

/// The command that sets aside a state directory that a build does not
/// read. Each version error names it.
pub const SET_ASIDE_COMMAND: &str = "svalnir state set-aside";

/// The file name of the catalog store in the state directory.
pub const CATALOG_FILE_NAME: &str = "catalog.sqlite";

/// The largest number of a name suffix (`-2` to this value) when the first
/// name beside the state directory exists.
const MAX_NAME_SUFFIX: u32 = 99;

/// What a read of the version of one stored database shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionState {
    /// The version of this build.
    Current,
    /// A version that the next writable open can migrate.
    Migratable,
    /// An earlier version that this build cannot read.
    Older,
    /// A later version, which this build does not read.
    Newer,
    /// No file is at the path, or the file is a new, empty database, which
    /// this build makes a database of its version.
    Absent,
    /// The file is not a database of this kind.
    NotRecognized,
    /// The file cannot be read now, for example because it is busy or
    /// corrupt.
    NotReadable,
}

/// The version of one stored database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StoredVersion {
    /// What the read shows.
    pub state: VersionState,
    /// The recorded version, when the read found one.
    pub found: Option<u32>,
    /// The version that this build reads and writes.
    pub supported: u32,
}

impl StoredVersion {
    fn of(found: u32, supported: u32) -> Self {
        let state: VersionState = match found.cmp(&supported) {
            std::cmp::Ordering::Equal => VersionState::Current,
            std::cmp::Ordering::Less => VersionState::Older,
            std::cmp::Ordering::Greater => VersionState::Newer,
        };
        Self {
            state,
            found: Some(found),
            supported,
        }
    }

    const fn without_version(state: VersionState, supported: u32) -> Self {
        Self {
            state,
            found: None,
            supported,
        }
    }
}

/// The versions of the stored databases of a state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StateVersions {
    /// The operation journal `operations.sqlite`.
    pub journal: StoredVersion,
    /// The catalog store `catalog.sqlite`.
    pub catalog: StoredVersion,
    /// Whether this build does not read the state directory: the journal
    /// or the catalog store has an unsupported version.
    pub set_aside: bool,
    /// [`SET_ASIDE_COMMAND`] when [`Self::set_aside`] is true.
    pub set_aside_command: Option<&'static str>,
}

impl StateVersions {
    /// Reads the versions of the databases of `state_directory`. Each read
    /// opens its database read-only and makes no database and no directory;
    /// `SQLite` can make the `-wal` and `-shm` files of a database in the
    /// write-ahead log mode.
    #[must_use]
    pub fn read(state_directory: &Path) -> Self {
        let journal: StoredVersion =
            match OperationJournal::stored_version(&journal_path(state_directory)) {
                // A version of 0 is a new, empty database, which an agent makes
                // a journal of this build: it is not an earlier version.
                Ok(None | Some(0)) => {
                    StoredVersion::without_version(VersionState::Absent, JOURNAL_VERSION)
                }
                Ok(Some(found)) => StoredVersion::of(found, JOURNAL_VERSION),
                Err(OperationJournalError::NotAJournal) => {
                    StoredVersion::without_version(VersionState::NotRecognized, JOURNAL_VERSION)
                }
                Err(_) => {
                    StoredVersion::without_version(VersionState::NotReadable, JOURNAL_VERSION)
                }
            };
        let catalog: StoredVersion =
            match Store::stored_version(&state_directory.join(CATALOG_FILE_NAME)) {
                Ok(None) => {
                    StoredVersion::without_version(VersionState::Absent, STATE_STORE_VERSION)
                }
                Ok(Some(4)) => StoredVersion {
                    state: VersionState::Migratable,
                    found: Some(4),
                    supported: STATE_STORE_VERSION,
                },
                Ok(Some(found)) => StoredVersion::of(found, STATE_STORE_VERSION),
                Err(StoreError::NotAStateStore) => {
                    StoredVersion::without_version(VersionState::NotRecognized, STATE_STORE_VERSION)
                }
                Err(_) => {
                    StoredVersion::without_version(VersionState::NotReadable, STATE_STORE_VERSION)
                }
            };
        let set_aside: bool = matches!(journal.state, VersionState::Older | VersionState::Newer)
            || matches!(catalog.state, VersionState::Older | VersionState::Newer);
        Self {
            journal,
            catalog,
            set_aside,
            set_aside_command: set_aside.then_some(SET_ASIDE_COMMAND),
        }
    }

    /// The part of the new name that names the version: `journal-vN` for
    /// a journal of a different version, else `catalog-vN`.
    fn version_label(&self) -> String {
        match (self.journal.state, self.journal.found, self.catalog.found) {
            (VersionState::Older | VersionState::Newer, Some(found), _) => {
                format!("journal-v{found}")
            }
            (_, _, Some(found)) => format!("catalog-v{found}"),
            _ => "unknown".to_owned(),
        }
    }
}

/// Why no state directory was set aside. The state directory stays at its
/// path in each case.
#[derive(Debug, thiserror::Error)]
pub enum SetAsideError {
    /// No state directory is at the path.
    #[error("no state directory exists")]
    Absent,
    /// The path is a symbolic link or not a directory, has a different
    /// owner, or permits access to the group or to other users.
    #[error("the state directory is not a private directory of this user")]
    NotPrivate,
    /// A process holds the coordinator lock of the journal.
    #[error("a process holds the coordinator lock of the journal")]
    InUse,
    /// The journal cannot be read or is not a journal, so its version is
    /// not known.
    #[error("the version of the journal is not known")]
    VersionUnknown(StateVersions),
    /// This build reads the state directory, so it is not set aside.
    #[error("this build reads the state directory")]
    Current(StateVersions),
    /// The object at the path is not the directory that the command
    /// opened, or the lock file is not in it.
    #[error("the state directory changed while the command ran")]
    Changed,
    /// A different object took the path of the state directory and was
    /// renamed; it could not be moved back and stays at `at`.
    #[error(
        "a different object at the path of the state directory was renamed and stays at a new name"
    )]
    ChangedNotRestored {
        /// The path of that object.
        at: PathBuf,
    },
    /// Each name beside the state directory is in use.
    #[error("each name for the set-aside directory is in use")]
    NameUnavailable,
    /// The state directory or its parent cannot be opened, or the lock file
    /// cannot be opened or locked.
    #[error("the state directory cannot be opened: {0}")]
    Open(#[source] io::Error),
    /// The rename failed; the directory did not move.
    #[error("the state directory cannot be renamed: {0}")]
    Rename(#[source] io::Error),
}

/// The result of a set-aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// The path of the state directory before the rename.
    pub from: PathBuf,
    /// The path of the state directory after the rename.
    pub to: PathBuf,
    /// The versions that the command read.
    pub versions: StateVersions,
}

/// A state directory that is ready to be set aside. The coordinator lock
/// of its journal is held while the value exists, so no agent and no
/// transient coordinator starts on it.
#[derive(Debug)]
pub struct PreparedSetAside {
    path: PathBuf,
    parent_path: PathBuf,
    parent: OwnedFd,
    name: CString,
    identity: (DeviceNumber, u64),
    versions: StateVersions,
    suffix: String,
    // The lock is held until the value is dropped, after the rename.
    _lock: CoordinatorLock,
}

/// The device and the inode of an object. `None` when the device number
/// is not known: then no comparison can show that two objects are one.
fn identity_of(metadata: &Metadata) -> Option<(DeviceNumber, u64)> {
    metadata.device.map(|device| (device, metadata.inode))
}

fn open_parent(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file: File = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?;
    Ok(OwnedFd::from(file))
}

fn c_name(name: &OsStr) -> Result<CString, SetAsideError> {
    CString::new(name.as_bytes()).map_err(|_| SetAsideError::NotPrivate)
}

/// Whether the open directory is private to the effective user: a
/// directory of this user with no permission for the group or for other
/// users.
fn is_private(directory: BorrowedFd<'_>) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let file: File = File::from(directory.try_clone_to_owned()?);
    let metadata: std::fs::Metadata = file.metadata()?;
    Ok(metadata.is_dir()
        && metadata.uid() == crate::observe::current_uid().get()
        && metadata.mode().trailing_zeros() >= 6)
}

/// Renames `from` to `to` in the open directory `parent`. The call fails
/// with `EEXIST` when an object has the name `to`, and replaces nothing.
#[cfg(target_os = "macos")]
fn rename_exclusive(parent: BorrowedFd<'_>, from: &CStr, to: &CStr) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `parent` is an open descriptor for the call, and `from` and
    // `to` are NUL-terminated strings that live for the call. The call
    // reads the two strings and writes no memory of this process.
    let status: libc::c_int = unsafe {
        libc::renameatx_np(
            parent.as_raw_fd(),
            from.as_ptr(),
            parent.as_raw_fd(),
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A system with no exclusive rename call renames nothing.
#[cfg(not(target_os = "macos"))]
fn rename_exclusive(_parent: BorrowedFd<'_>, _from: &CStr, _to: &CStr) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The date of `now` in UTC as `YYYY-MM-DD`.
fn utc_date(now: WallTime) -> String {
    let text: String = now.to_string();
    text.split_once('T')
        .map_or(text.clone(), |(date, _)| date.to_owned())
}

/// Takes the coordinator lock of the journal of `state_directory` as a
/// client, binds the open directory, and reads its versions.
///
/// The function changes no file except the lock file of the journal, which
/// it makes when it does not exist; the read of the journal version can
/// make the `-wal` and `-shm` files of the journal.
///
/// # Errors
///
/// Returns [`SetAsideError::Absent`] with no directory at the path,
/// [`SetAsideError::NotPrivate`] for a symbolic link, an object that is not
/// a directory, or a directory that is not private,
/// [`SetAsideError::InUse`] when a process holds the lock,
/// [`SetAsideError::Changed`] when the lock file is not in the opened
/// directory or the path names a different object,
/// [`SetAsideError::VersionUnknown`] for a journal that cannot be read,
/// [`SetAsideError::Current`] for a state directory that this build reads,
/// and [`SetAsideError::Open`] when a directory or the lock file cannot be
/// opened, also for an error of the open of the state directory other than
/// `ENOENT`, `ELOOP`, and `ENOTDIR`.
pub fn prepare_set_aside(
    state_directory: &Path,
    now: WallTime,
) -> Result<PreparedSetAside, SetAsideError> {
    let (Some(parent_path), Some(name)) = (state_directory.parent(), state_directory.file_name())
    else {
        return Err(SetAsideError::NotPrivate);
    };
    match std::fs::symlink_metadata(state_directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(SetAsideError::Absent),
        Err(error) => return Err(SetAsideError::Open(error)),
        Ok(metadata) if !metadata.is_dir() => return Err(SetAsideError::NotPrivate),
        Ok(_) => {}
    }
    let name: CString = c_name(name)?;
    let parent: OwnedFd = open_parent(parent_path).map_err(SetAsideError::Open)?;
    // The last name is opened with no symbolic link: a link or an object
    // that is not a directory fails here.
    let directory: OwnedFd = native::open_directory_at(parent.as_fd(), &name).map_err(|error| {
        match error.raw_os_error() {
            Some(libc::ENOENT) => SetAsideError::Absent,
            Some(libc::ELOOP | libc::ENOTDIR) => SetAsideError::NotPrivate,
            _ => SetAsideError::Open(error),
        }
    })?;
    if !is_private(directory.as_fd()).map_err(SetAsideError::Open)? {
        return Err(SetAsideError::NotPrivate);
    }
    let identity: (DeviceNumber, u64) = native::stat_descriptor(directory.as_fd())
        .ok()
        .as_ref()
        .and_then(identity_of)
        .ok_or(SetAsideError::Changed)?;

    let journal: PathBuf = journal_path(state_directory);
    // The lock file is opened by its name in the opened directory, so the
    // lock is the lock of that directory and no symbolic link of the path
    // is followed.
    let lock: CoordinatorLock =
        match CoordinatorLock::try_acquire_at(directory.as_fd(), &journal, CoordinatorRole::Client)
        {
            Ok(lock) => lock,
            Err(CoordinatorLockError::Held) => return Err(SetAsideError::InUse),
            Err(CoordinatorLockError::Io(error)) => return Err(SetAsideError::Open(error)),
        };
    // The lock that the process holds must be the lock file of the opened
    // directory, so that no agent starts on the directory that moves.
    let lock_path: PathBuf = coordinator_lock_path(&journal);
    let lock_name: CString = c_name(lock_path.file_name().unwrap_or_default())?;
    let held: Option<(DeviceNumber, u64)> = native::stat_descriptor(lock.as_fd())
        .ok()
        .as_ref()
        .and_then(identity_of);
    let in_directory: Option<(DeviceNumber, u64)> = native::stat_at(directory.as_fd(), &lock_name)
        .ok()
        .as_ref()
        .and_then(identity_of);
    if held.is_none() || held != in_directory {
        return Err(SetAsideError::Changed);
    }
    let at_path: Option<(DeviceNumber, u64)> = native::stat_at(parent.as_fd(), &name)
        .ok()
        .as_ref()
        .and_then(identity_of);
    if at_path != Some(identity) {
        return Err(SetAsideError::Changed);
    }

    let versions: StateVersions = StateVersions::read(state_directory);
    // The read follows the path: the path must still name the bound
    // directory after it, so the decision is of that directory.
    let after_read: Option<(DeviceNumber, u64)> = native::stat_at(parent.as_fd(), &name)
        .ok()
        .as_ref()
        .and_then(identity_of);
    if after_read != Some(identity) {
        return Err(SetAsideError::Changed);
    }
    if matches!(
        versions.journal.state,
        VersionState::NotRecognized | VersionState::NotReadable
    ) {
        return Err(SetAsideError::VersionUnknown(versions));
    }
    if !versions.set_aside {
        return Err(SetAsideError::Current(versions));
    }
    let suffix: String = format!(".set-aside-{}-{}", utc_date(now), versions.version_label());
    Ok(PreparedSetAside {
        path: state_directory.to_path_buf(),
        parent_path: parent_path.to_path_buf(),
        parent,
        name,
        identity,
        versions,
        suffix,
        _lock: lock,
    })
}

impl PreparedSetAside {
    /// The versions that the preparation read.
    #[must_use]
    pub const fn versions(&self) -> &StateVersions {
        &self.versions
    }

    /// The path of the state directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The first name that the rename tries, beside the state directory.
    /// A later name has `-2` to `-99` after it.
    #[must_use]
    pub fn proposed_path(&self) -> PathBuf {
        self.parent_path.join(self.candidate(1))
    }

    fn candidate(&self, number: u32) -> std::ffi::OsString {
        let mut name: std::ffi::OsString = OsStr::from_bytes(self.name.as_bytes()).to_owned();
        name.push(&self.suffix);
        if number > 1 {
            name.push(format!("-{number}"));
        }
        name
    }

    /// Renames the bound state directory to the first free name beside it.
    /// The rename does not replace an object. When the moved object is not
    /// the bound directory, it is moved back.
    ///
    /// # Errors
    ///
    /// Returns [`SetAsideError::Changed`] when the path names a different
    /// object, before or after the rename, [`SetAsideError::NameUnavailable`]
    /// when each name is in use, [`SetAsideError::ChangedNotRestored`] when
    /// a different object was renamed and could not be moved back, and
    /// [`SetAsideError::Rename`] when the
    /// rename fails. The directory did not move in each case, except that a
    /// moved object that could not be moved back stays at its new name.
    pub fn commit(self) -> Result<SetAside, SetAsideError> {
        let at_path: Option<(DeviceNumber, u64)> = native::stat_at(self.parent.as_fd(), &self.name)
            .ok()
            .as_ref()
            .and_then(identity_of);
        if at_path != Some(self.identity) {
            return Err(SetAsideError::Changed);
        }
        for number in 1..=MAX_NAME_SUFFIX {
            let candidate: std::ffi::OsString = self.candidate(number);
            let target: CString = c_name(&candidate)?;
            match rename_exclusive(self.parent.as_fd(), &self.name, &target) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(SetAsideError::Rename(error)),
            }
            let moved: Option<(DeviceNumber, u64)> = native::stat_at(self.parent.as_fd(), &target)
                .ok()
                .as_ref()
                .and_then(identity_of);
            if moved != Some(self.identity) {
                // A different object took the path between the check and
                // the rename. It goes back to its name; a failure leaves
                // it at the new name, which the error reports.
                return Err(
                    match rename_exclusive(self.parent.as_fd(), &target, &self.name) {
                        Ok(()) => SetAsideError::Changed,
                        Err(_) => SetAsideError::ChangedNotRestored {
                            at: self.parent_path.join(candidate),
                        },
                    },
                );
            }
            return Ok(SetAside {
                from: self.path.clone(),
                to: self.parent_path.join(candidate),
                versions: self.versions,
            });
        }
        Err(SetAsideError::NameUnavailable)
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
