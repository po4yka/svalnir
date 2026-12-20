//! The set-aside of a fixture state directory. Each test uses a temporary
//! directory only.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::*;
use crate::journal::JournalOptions;
use crate::store::StoreOptions;

/// 2026-12-02T12:00:00Z.
const NOW: i64 = 1_796_212_800;

fn now() -> WallTime {
    WallTime::from_unix(NOW, 0).unwrap()
}

struct Fixture {
    _temp: TempDir,
    base: PathBuf,
    state: PathBuf,
}

impl Fixture {
    /// A private state directory `Svalnir` with a journal of this build,
    /// a configuration file, and a plan document.
    fn new() -> Self {
        let temp: TempDir = tempfile::tempdir().unwrap();
        let base: PathBuf = fs::canonicalize(temp.path()).unwrap();
        let state: PathBuf = base.join("Svalnir");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        drop(OperationJournal::open(&journal_path(&state), &JournalOptions::default()).unwrap());
        fs::write(state.join("config.toml"), "schema_version = 1\n").unwrap();
        fs::create_dir(state.join("plans")).unwrap();
        fs::write(state.join("plans/plan-1.json"), "{}").unwrap();
        Self {
            _temp: temp,
            base,
            state,
        }
    }

    fn journal(&self) -> PathBuf {
        journal_path(&self.state)
    }

    fn set_journal_version(&self, version: u32) {
        set_version(&self.journal(), version);
    }
}

fn set_version(path: &Path, version: u32) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .pragma_update(None, "user_version", version)
        .unwrap();
}

/// Each file below `root` with its content, with no lock file and no
/// `-wal` or `-shm` file: the command can make those.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path: PathBuf = entry.unwrap().path();
            let name: String = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with("-lock") {
                continue;
            }
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_date_is_the_utc_date_of_the_time() {
    assert_eq!(utc_date(now()), "2026-12-02");
}

#[test]
fn a_journal_of_an_earlier_version_moves_with_each_file_and_nothing_is_removed() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    let before = files(&fixture.state);

    let prepared = prepare_set_aside(&fixture.state, now()).unwrap();
    assert_eq!(prepared.versions().journal.state, VersionState::Older);
    assert_eq!(prepared.versions().journal.found, Some(JOURNAL_VERSION - 1));
    assert_eq!(
        prepared.versions().set_aside_command,
        Some(SET_ASIDE_COMMAND)
    );
    let expected: PathBuf = fixture.base.join(format!(
        "Svalnir.set-aside-2026-12-02-journal-v{}",
        JOURNAL_VERSION - 1
    ));
    assert_eq!(prepared.proposed_path(), expected);
    let done: SetAside = prepared.commit().unwrap();

    assert_eq!(done.from, fixture.state);
    assert_eq!(done.to, expected);
    assert!(!fixture.state.exists());
    // Each file is in the moved directory with its content.
    assert_eq!(files(&expected), before);
    // The moved journal keeps its version.
    assert_eq!(
        OperationJournal::stored_version(&journal_path(&expected)).unwrap(),
        Some(JOURNAL_VERSION - 1)
    );
}

#[test]
fn a_journal_of_a_later_version_moves() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION + 1);
    let before = files(&fixture.state);
    let done = prepare_set_aside(&fixture.state, now())
        .unwrap()
        .commit()
        .unwrap();
    assert_eq!(done.versions.journal.state, VersionState::Newer);
    assert!(
        done.to
            .to_string_lossy()
            .ends_with(&format!("-journal-v{}", JOURNAL_VERSION + 1))
    );
    assert_eq!(files(&done.to), before);
    assert!(!fixture.state.exists());
}

#[test]
fn a_catalog_that_can_migrate_does_not_require_a_set_aside() {
    let fixture = Fixture::new();
    let catalog = fixture.state.join(CATALOG_FILE_NAME);
    drop(Store::open(&catalog, &StoreOptions::default()).unwrap());
    set_version(&catalog, 4);
    let versions = StateVersions::read(&fixture.state);
    assert_eq!(versions.catalog.state, VersionState::Migratable);
    assert!(!versions.set_aside);
    assert!(matches!(
        prepare_set_aside(&fixture.state, now()),
        Err(SetAsideError::Current(_))
    ));
}

#[test]
fn a_catalog_store_of_an_earlier_version_moves_the_directory() {
    let fixture = Fixture::new();
    let catalog: PathBuf = fixture.state.join(CATALOG_FILE_NAME);
    drop(Store::open(&catalog, &StoreOptions::default()).unwrap());
    set_version(&catalog, 3);
    let versions = StateVersions::read(&fixture.state);
    assert_eq!(versions.catalog.state, VersionState::Older);
    assert!(versions.set_aside);
    let done = prepare_set_aside(&fixture.state, now())
        .unwrap()
        .commit()
        .unwrap();
    assert!(done.to.to_string_lossy().ends_with("-catalog-v3"));
}

#[test]
fn a_catalog_store_of_a_later_version_moves_the_directory() {
    let fixture = Fixture::new();
    let catalog: PathBuf = fixture.state.join(CATALOG_FILE_NAME);
    drop(Store::open(&catalog, &StoreOptions::default()).unwrap());
    set_version(&catalog, STATE_STORE_VERSION + 1);
    let versions = StateVersions::read(&fixture.state);
    assert_eq!(versions.journal.state, VersionState::Current);
    assert_eq!(versions.catalog.state, VersionState::Newer);
    assert!(versions.set_aside);
    let done = prepare_set_aside(&fixture.state, now())
        .unwrap()
        .commit()
        .unwrap();
    assert!(
        done.to
            .to_string_lossy()
            .ends_with(&format!("-catalog-v{}", STATE_STORE_VERSION + 1))
    );
}

#[test]
fn an_existing_name_is_not_replaced() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    let first: PathBuf = fixture.base.join(format!(
        "Svalnir.set-aside-2026-12-02-journal-v{}",
        JOURNAL_VERSION - 1
    ));
    fs::create_dir(&first).unwrap();
    fs::write(first.join("earlier"), "kept").unwrap();
    let done = prepare_set_aside(&fixture.state, now())
        .unwrap()
        .commit()
        .unwrap();
    let mut second = first.clone().into_os_string();
    second.push("-2");
    assert_eq!(done.to, PathBuf::from(second));
    assert_eq!(fs::read_to_string(first.join("earlier")).unwrap(), "kept");
    assert_eq!(names(&first), vec!["earlier".to_owned()]);
}

#[test]
fn a_held_coordinator_lock_refuses_the_set_aside() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    // A different open file of the lock, as an agent holds it.
    let held = CoordinatorLock::try_acquire(&fixture.journal(), CoordinatorRole::Agent).unwrap();
    let before = files(&fixture.state);
    assert!(matches!(
        prepare_set_aside(&fixture.state, now()),
        Err(SetAsideError::InUse)
    ));
    assert_eq!(files(&fixture.state), before);
    assert_eq!(names(&fixture.base), vec!["Svalnir".to_owned()]);
    drop(held);
}

#[test]
fn no_state_directory_is_refused_and_nothing_is_made() {
    let temp: TempDir = tempfile::tempdir().unwrap();
    let base: PathBuf = fs::canonicalize(temp.path()).unwrap();
    let state: PathBuf = base.join("Svalnir");
    assert!(matches!(
        prepare_set_aside(&state, now()),
        Err(SetAsideError::Absent)
    ));
    assert_eq!(names(&base), Vec::<String>::new());
    let versions = StateVersions::read(&state);
    assert_eq!(versions.journal.state, VersionState::Absent);
    assert_eq!(versions.catalog.state, VersionState::Absent);
    assert!(!versions.set_aside);
    assert!(!state.exists());
}

#[test]
fn a_state_directory_that_this_build_reads_is_not_moved() {
    let fixture = Fixture::new();
    let before = files(&fixture.state);
    match prepare_set_aside(&fixture.state, now()) {
        Err(SetAsideError::Current(versions)) => {
            assert_eq!(versions.journal.state, VersionState::Current);
            assert_eq!(versions.set_aside_command, None);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(files(&fixture.state), before);
    assert_eq!(names(&fixture.base), vec!["Svalnir".to_owned()]);
}

#[test]
fn a_journal_that_is_not_a_journal_is_refused() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.journal()).unwrap();
    fs::write(fixture.journal(), b"not a database").unwrap();
    assert!(matches!(
        prepare_set_aside(&fixture.state, now()),
        Err(SetAsideError::VersionUnknown(_))
    ));
    assert!(fixture.state.exists());
    assert_eq!(fs::read(fixture.journal()).unwrap(), b"not a database");
}

#[test]
fn a_symbolic_link_at_the_path_is_not_followed() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    let link: PathBuf = fixture.base.join("Link");
    std::os::unix::fs::symlink(&fixture.state, &link).unwrap();
    assert!(matches!(
        prepare_set_aside(&link, now()),
        Err(SetAsideError::NotPrivate)
    ));
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(fixture.state.is_dir());
    // The refusal made no lock file in the directory of the link target.
    assert!(
        !names(&fixture.state)
            .iter()
            .any(|name| name.ends_with("-lock"))
    );
}

#[test]
fn a_directory_that_other_users_can_read_is_refused() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        prepare_set_aside(&fixture.state, now()),
        Err(SetAsideError::NotPrivate)
    ));
    assert!(fixture.state.exists());
}

#[test]
fn a_directory_replaced_after_the_preparation_is_not_moved() {
    let fixture = Fixture::new();
    fixture.set_journal_version(JOURNAL_VERSION - 1);
    let prepared = prepare_set_aside(&fixture.state, now()).unwrap();
    // A different directory takes the path after the check.
    let moved: PathBuf = fixture.base.join("Elsewhere");
    fs::rename(&fixture.state, &moved).unwrap();
    fs::create_dir(&fixture.state).unwrap();
    fs::write(fixture.state.join("other"), "other").unwrap();
    assert!(matches!(prepared.commit(), Err(SetAsideError::Changed)));
    assert_eq!(names(&fixture.state), vec!["other".to_owned()]);
    assert!(moved.join("config.toml").exists());
    let mut sorted = names(&fixture.base);
    sorted.sort();
    assert_eq!(sorted, vec!["Elsewhere".to_owned(), "Svalnir".to_owned()]);
}

#[test]
fn an_empty_journal_is_not_an_earlier_version() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.journal()).unwrap();
    fs::write(fixture.journal(), b"").unwrap();
    let versions = StateVersions::read(&fixture.state);
    assert_eq!(versions.journal.state, VersionState::Absent);
    assert!(!versions.set_aside);
    assert!(matches!(
        prepare_set_aside(&fixture.state, now()),
        Err(SetAsideError::Current(_))
    ));
    assert!(fixture.state.exists());
}
