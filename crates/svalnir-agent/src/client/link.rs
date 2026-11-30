//! The link of the CLI: `~/.local/bin/svalnir`, a symbolic link to the
//! `svalnir` executable of the application bundle.
//!
//! The CLI (`svalnir cli link` and `svalnir cli unlink`) and the GPUI client
//! use these functions. A make never replaces an object at the path of the
//! link, and a removal removes only a symbolic link whose destination is
//! the executable that a make writes. Nothing here changes a file other
//! than the link and the directories `~/.local` and `~/.local/bin` when
//! they do not exist.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

/// The directory of the link, below the home directory.
pub const LINK_DIRECTORY: &str = ".local/bin";

/// The file name of the link and of the executable that it names.
pub const CLI_PROGRAM_NAME: &str = "svalnir";

/// The path of the link below `home`.
#[must_use]
pub fn link_path(home: &Path) -> PathBuf {
    home.join(LINK_DIRECTORY).join(CLI_PROGRAM_NAME)
}

/// The object at the path of the link that a make did not write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Occupant {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link to a different destination.
    OtherLink(PathBuf),
    /// A different kind of object.
    Other,
}

impl fmt::Display for Occupant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File => formatter.write_str("a file"),
            Self::Directory => formatter.write_str("a directory"),
            Self::OtherLink(destination) => {
                write!(formatter, "a symbolic link to {}", destination.display())
            }
            Self::Other => formatter.write_str("an object that is not a file or a link"),
        }
    }
}

/// The state of the path of the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    /// No object is at the path.
    Absent,
    /// A symbolic link to the executable is at the path.
    Linked,
    /// A different object is at the path.
    Occupied(Occupant),
}

/// The reason that a make or a removal did not occur. Each reason has a
/// stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// No `svalnir` executable is beside the executable of this process.
    ExecutableNotFound,
    /// A different user can change the executable or its directory.
    ExecutableNotTrusted,
    /// The directory of the link cannot be made, or it is not a directory
    /// of this user.
    DirectoryUnavailable(String),
    /// A make found an object that it did not write at the path.
    Occupied(Occupant),
    /// A removal found an object that a make did not write at the path.
    NotMadeBySvalnir(Occupant),
    /// The file system refused the change.
    Failed(String),
}

impl LinkError {
    /// The stable code of the reason.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ExecutableNotFound => "cli_executable_not_found",
            Self::ExecutableNotTrusted => "cli_executable_not_trusted",
            Self::DirectoryUnavailable(_) => "link_directory_unavailable",
            Self::Occupied(_) => "link_path_occupied",
            Self::NotMadeBySvalnir(_) => "link_not_made_by_svalnir",
            Self::Failed(_) => "link_change_failed",
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExecutableNotFound => formatter.write_str(
                "no `svalnir` executable is beside the executable of this process; nothing changed",
            ),
            Self::ExecutableNotTrusted => formatter.write_str(
                "a different user can change the `svalnir` executable or its directory, so a link to it is not made; nothing changed",
            ),
            Self::DirectoryUnavailable(reason) => {
                write!(formatter, "{reason}; nothing changed")
            }
            Self::Occupied(occupant) => write!(
                formatter,
                "the path of the link has {occupant}, which Svalnir did not make; Svalnir does not replace it; nothing changed"
            ),
            Self::NotMadeBySvalnir(occupant) => write!(
                formatter,
                "the path of the link has {occupant}, not a link to the `svalnir` executable of this installation; Svalnir removes only its own link; nothing changed"
            ),
            Self::Failed(reason) => formatter.write_str(reason),
        }
    }
}

/// The result of a make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadeLink {
    /// The make wrote the link.
    Made,
    /// The link existed with the same destination; nothing changed.
    AlreadyLinked,
}

/// The result of a removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovedLink {
    /// The removal removed the link.
    Removed,
    /// No object was at the path; nothing changed.
    Absent,
}

/// The `svalnir` executable beside `own`, the executable of this process,
/// as a path with no symbolic link.
///
/// The file must be a regular file that its owner can execute. The file
/// and its directory must have `uid` or the superuser as owner and no
/// write permission for the group or for other users, so that a link in
/// the search path of the user does not name a file that a different user
/// can replace.
///
/// # Errors
///
/// Returns [`LinkError::ExecutableNotFound`] or
/// [`LinkError::ExecutableNotTrusted`].
pub fn cli_executable(own: &Path, uid: u32) -> Result<PathBuf, LinkError> {
    use std::os::unix::fs::MetadataExt as _;

    /// The write permission of the group and of each user.
    const WRITE_BY_OTHERS: u32 = 0o022;
    /// The execute permission of the owner.
    const EXECUTE_BY_OWNER: u32 = 0o100;

    let directory: &Path = own.parent().ok_or(LinkError::ExecutableNotFound)?;
    let program: PathBuf = directory
        .join(CLI_PROGRAM_NAME)
        .canonicalize()
        .map_err(|_| LinkError::ExecutableNotFound)?;
    let file = program
        .symlink_metadata()
        .map_err(|_| LinkError::ExecutableNotFound)?;
    if !file.is_file() || file.mode() & EXECUTE_BY_OWNER == 0 {
        return Err(LinkError::ExecutableNotFound);
    }
    let parent = program
        .parent()
        .ok_or(LinkError::ExecutableNotFound)?
        .symlink_metadata()
        .map_err(|_| LinkError::ExecutableNotFound)?;
    let trusted = |metadata: &std::fs::Metadata| {
        (metadata.uid() == uid || metadata.uid() == 0) && metadata.mode() & WRITE_BY_OTHERS == 0
    };
    if trusted(&file) && trusted(&parent) {
        Ok(program)
    } else {
        Err(LinkError::ExecutableNotTrusted)
    }
}

/// Whether `program` is inside an application bundle: a directory with the
/// extension `.app` that has `Contents/MacOS/` with the program.
#[must_use]
pub fn in_application_bundle(program: &Path) -> bool {
    let mut parts = program.ancestors().skip(1);
    let macos = parts.next();
    let contents = parts.next();
    let bundle = parts.next();
    macos.and_then(Path::file_name) == Some(OsStr::new("MacOS"))
        && contents.and_then(Path::file_name) == Some(OsStr::new("Contents"))
        && bundle
            .and_then(Path::extension)
            .is_some_and(|extension| extension == "app")
}

/// The state of the path `link`, for a link to `target`.
///
/// # Errors
///
/// Returns [`LinkError::Failed`] when the path cannot be examined.
pub fn link_state(link: &Path, target: &Path) -> Result<LinkState, LinkError> {
    let metadata = match link.symlink_metadata() {
        Ok(metadata) => metadata,
        // A directory of the link that is a file has no link in it.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(LinkState::Absent);
        }
        Err(error) => {
            return Err(LinkError::Failed(format!(
                "the path of the link cannot be examined: {}",
                error.kind()
            )));
        }
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        let destination: PathBuf = std::fs::read_link(link).map_err(|error| {
            LinkError::Failed(format!("the link cannot be read: {}", error.kind()))
        })?;
        return Ok(if destination == target {
            LinkState::Linked
        } else {
            LinkState::Occupied(Occupant::OtherLink(destination))
        });
    }
    Ok(LinkState::Occupied(if file_type.is_file() {
        Occupant::File
    } else if file_type.is_dir() {
        Occupant::Directory
    } else {
        Occupant::Other
    }))
}

/// Makes the directory of the link when it does not exist, and checks that
/// it is a directory that `uid` owns.
fn prepared_directory(directory: &Path, uid: u32) -> Result<(), LinkError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o755);
    builder.create(directory).map_err(|error| {
        LinkError::DirectoryUnavailable(format!(
            "the directory of the link cannot be made: {}",
            error.kind()
        ))
    })?;
    // The directory can be a symbolic link to a directory of this user, as
    // the configuration of some users has it.
    let metadata = directory.metadata().map_err(|error| {
        LinkError::DirectoryUnavailable(format!(
            "the directory of the link cannot be examined: {}",
            error.kind()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(LinkError::DirectoryUnavailable(
            "the object at the path of the directory of the link is not a directory".to_owned(),
        ));
    }
    if metadata.uid() != uid {
        return Err(LinkError::DirectoryUnavailable(
            "a different user owns the directory of the link".to_owned(),
        ));
    }
    Ok(())
}

/// Makes the link `~/.local/bin/svalnir` below `home` to `target`.
///
/// The link is made only where no object is: an existing file, directory,
/// or link to a different destination is refused and stays as it was. A
/// link to `target` is kept.
///
/// # Errors
///
/// Returns a [`LinkError`].
pub fn make_link(home: &Path, target: &Path, uid: u32) -> Result<MadeLink, LinkError> {
    let link: PathBuf = link_path(home);
    match link_state(&link, target)? {
        LinkState::Linked => return Ok(MadeLink::AlreadyLinked),
        LinkState::Occupied(occupant) => return Err(LinkError::Occupied(occupant)),
        LinkState::Absent => {}
    }
    let directory: &Path = link
        .parent()
        .ok_or_else(|| LinkError::DirectoryUnavailable("the link has no directory".to_owned()))?;
    prepared_directory(directory, uid)?;
    // `symlink` fails when an object is at the path, so an object that
    // came after the check above is not replaced either.
    match std::os::unix::fs::symlink(target, &link) {
        Ok(()) => Ok(MadeLink::Made),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            match link_state(&link, target)? {
                LinkState::Linked => Ok(MadeLink::AlreadyLinked),
                LinkState::Occupied(occupant) => Err(LinkError::Occupied(occupant)),
                LinkState::Absent => Err(LinkError::Failed(
                    "the path of the link changed while the link was made; nothing changed"
                        .to_owned(),
                )),
            }
        }
        Err(error) => Err(LinkError::Failed(format!(
            "the link was not made: {}; nothing changed",
            error.kind()
        ))),
    }
}

/// Removes the link `~/.local/bin/svalnir` below `home` when it is a
/// symbolic link to `target`. Each other object stays.
///
/// # Errors
///
/// Returns [`LinkError::NotMadeBySvalnir`] for an object that is not that
/// link, and [`LinkError::Failed`] when the file system refuses.
pub fn remove_link(home: &Path, target: &Path) -> Result<RemovedLink, LinkError> {
    let link: PathBuf = link_path(home);
    match link_state(&link, target)? {
        LinkState::Absent => Ok(RemovedLink::Absent),
        LinkState::Occupied(occupant) => Err(LinkError::NotMadeBySvalnir(occupant)),
        LinkState::Linked => match std::fs::remove_file(&link) {
            Ok(()) => Ok(RemovedLink::Removed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(RemovedLink::Absent),
            Err(error) => Err(LinkError::Failed(format!(
                "the link was not removed: {}",
                error.kind()
            ))),
        },
    }
}

/// Whether `directory` is an entry of the search path `path_variable` (the
/// value of `PATH`). An entry is compared as text and, when both resolve,
/// as a canonical path.
#[must_use]
pub fn directory_on_path(directory: &Path, path_variable: Option<&OsStr>) -> bool {
    let Some(value) = path_variable else {
        return false;
    };
    let canonical: Option<PathBuf> = directory.canonicalize().ok();
    std::env::split_paths(value).any(|entry| {
        entry == directory
            || canonical
                .as_ref()
                .is_some_and(|canonical| entry.canonicalize().ok().as_ref() == Some(canonical))
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use super::*;

    struct Fixture {
        _root: tempfile::TempDir,
        home: PathBuf,
        target: PathBuf,
        uid: u32,
    }

    /// A home directory and an application bundle with a `svalnir` file.
    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let base: PathBuf = root.path().canonicalize().unwrap();
        let home: PathBuf = base.join("home");
        std::fs::create_dir(&home).unwrap();
        let macos: PathBuf = base.join("Svalnir.app/Contents/MacOS");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::set_permissions(&macos, std::fs::Permissions::from_mode(0o755)).unwrap();
        for name in ["svalnir", "svalnir-gui"] {
            let path = macos.join(name);
            std::fs::write(&path, b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let uid: u32 = home.metadata().unwrap().uid();
        let target: PathBuf = cli_executable(&macos.join("svalnir-gui"), uid).unwrap();
        Fixture {
            _root: root,
            home,
            target,
            uid,
        }
    }

    #[test]
    fn the_executable_is_the_svalnir_file_of_the_bundle() {
        let fixture = fixture();
        assert!(
            fixture
                .target
                .ends_with("Svalnir.app/Contents/MacOS/svalnir")
        );
        assert!(in_application_bundle(&fixture.target));
        assert!(!in_application_bundle(Path::new("/usr/local/bin/svalnir")));
        // The CLI finds itself.
        assert_eq!(
            cli_executable(&fixture.target, fixture.uid),
            Ok(fixture.target.clone())
        );
        // A different owner is not trusted, and a missing file is not found.
        assert_eq!(
            cli_executable(&fixture.target, fixture.uid.wrapping_add(1).max(1)),
            Err(LinkError::ExecutableNotTrusted)
        );
        assert_eq!(
            cli_executable(&fixture.home.join("svalnir-gui"), fixture.uid),
            Err(LinkError::ExecutableNotFound)
        );
    }

    #[test]
    fn a_new_link_is_made_and_a_second_make_keeps_it() {
        let fixture = fixture();
        assert!(!fixture.home.join(".local").exists());
        assert_eq!(
            make_link(&fixture.home, &fixture.target, fixture.uid),
            Ok(MadeLink::Made)
        );
        let link = link_path(&fixture.home);
        assert_eq!(std::fs::read_link(&link).unwrap(), fixture.target);
        assert_eq!(
            make_link(&fixture.home, &fixture.target, fixture.uid),
            Ok(MadeLink::AlreadyLinked)
        );
        assert_eq!(link_state(&link, &fixture.target), Ok(LinkState::Linked));
    }

    #[test]
    fn a_foreign_object_at_the_path_is_refused_and_kept() {
        let fixture = fixture();
        let link = link_path(&fixture.home);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();

        std::fs::write(&link, b"a different program").unwrap();
        let refused = make_link(&fixture.home, &fixture.target, fixture.uid).unwrap_err();
        assert_eq!(refused, LinkError::Occupied(Occupant::File));
        assert_eq!(refused.code(), "link_path_occupied");
        assert_eq!(std::fs::read(&link).unwrap(), b"a different program");
        std::fs::remove_file(&link).unwrap();

        let other: PathBuf = fixture.home.join("other-svalnir");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert_eq!(
            make_link(&fixture.home, &fixture.target, fixture.uid),
            Err(LinkError::Occupied(Occupant::OtherLink(other.clone())))
        );
        assert_eq!(std::fs::read_link(&link).unwrap(), other);
    }

    #[test]
    fn the_removal_removes_only_the_link_to_the_executable() {
        let fixture = fixture();
        let link = link_path(&fixture.home);
        // No object: nothing to remove.
        assert_eq!(
            remove_link(&fixture.home, &fixture.target),
            Ok(RemovedLink::Absent)
        );
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();

        // A link to a different destination stays.
        let other: PathBuf = fixture.home.join("other-svalnir");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let refused = remove_link(&fixture.home, &fixture.target).unwrap_err();
        assert_eq!(refused.code(), "link_not_made_by_svalnir");
        assert_eq!(std::fs::read_link(&link).unwrap(), other);
        std::fs::remove_file(&link).unwrap();

        // A file stays.
        std::fs::write(&link, b"a different program").unwrap();
        assert_eq!(
            remove_link(&fixture.home, &fixture.target),
            Err(LinkError::NotMadeBySvalnir(Occupant::File))
        );
        assert!(link.is_file());
        std::fs::remove_file(&link).unwrap();

        // The link of a make is removed, and the executable stays.
        make_link(&fixture.home, &fixture.target, fixture.uid).unwrap();
        assert_eq!(
            remove_link(&fixture.home, &fixture.target),
            Ok(RemovedLink::Removed)
        );
        assert!(link.symlink_metadata().is_err());
        assert!(fixture.target.is_file());
    }

    #[test]
    fn a_directory_of_the_link_that_is_a_file_is_refused() {
        let fixture = fixture();
        std::fs::create_dir_all(fixture.home.join(".local")).unwrap();
        std::fs::write(fixture.home.join(".local/bin"), b"").unwrap();
        let refused = make_link(&fixture.home, &fixture.target, fixture.uid).unwrap_err();
        assert_eq!(refused.code(), "link_directory_unavailable");
    }

    #[test]
    fn the_search_path_is_compared_by_entry() {
        let fixture = fixture();
        let directory: PathBuf = fixture.home.join(LINK_DIRECTORY);
        std::fs::create_dir_all(&directory).unwrap();
        let joined = std::env::join_paths([Path::new("/usr/bin"), &directory]).unwrap();
        assert!(directory_on_path(&directory, Some(&joined)));
        assert!(!directory_on_path(
            &directory,
            Some(OsStr::new("/usr/bin:/bin"))
        ));
        assert!(!directory_on_path(&directory, None));
    }
}
