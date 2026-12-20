//! `state set-aside`, the version errors of the commands, the state
//! versions of `doctor`, and the base versions of `docs/INTERFACES.md`
//! section 2 (REL-04 and REL-13 of `docs/BACKLOG.md`).
//!
//! Each test has its own temporary world. No test registers a service:
//! the service host of the tests answers only the query of the service
//! state.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use svalnir_agent::client::state::SET_ASIDE_COMMAND;
use svalnir_agent::journal::{
    CoordinatorLock, CoordinatorRole, JOURNAL_VERSION, JournalOptions, OperationJournal,
};
use svalnir_agent::runtime::journal_path;

use crate::intervention_tests::{World, json};
use crate::output::ExitStatus;
use crate::seams::{ProgramProblem, ServiceFailure, ServiceHost};

/// A service host that answers the query of the service state and
/// refuses each change.
#[derive(Debug)]
struct QueryHost(Result<bool, ()>);

impl ServiceHost for QueryHost {
    fn agent_program(&self) -> Result<PathBuf, ProgramProblem> {
        Err(ProgramProblem::NotFound)
    }

    fn definition_exists(&self, _path: &Path) -> bool {
        false
    }

    fn prepare_log_directory(&self, _path: &Path) -> Result<(), ServiceFailure> {
        Err(refused("log_directory"))
    }

    fn write_definition(&self, _path: &Path, _text: &str) -> Result<(), ServiceFailure> {
        Err(refused("write"))
    }

    fn remove_definition(&self, _path: &Path) -> Result<(), ServiceFailure> {
        Err(refused("remove"))
    }

    fn load(&self, _uid: u32, _path: &Path) -> Result<(), ServiceFailure> {
        Err(refused("load"))
    }

    fn unload(&self, _uid: u32, _label: &str) -> Result<(), ServiceFailure> {
        Err(refused("unload"))
    }

    fn is_loaded(&self, _uid: u32, _label: &str) -> Result<bool, ServiceFailure> {
        self.0.map_err(|()| refused("print"))
    }

    fn pause(&self, _interval: Duration) {}
}

fn refused(step: &'static str) -> ServiceFailure {
    ServiceFailure {
        step,
        detail: "the test host makes no change".to_owned(),
    }
}

/// A world with a service host that answers `loaded`.
fn world(loaded: Result<bool, ()>) -> World {
    let mut world = World::new();
    world.environment.seams.test.service_host = Some(Arc::new(QueryHost(loaded)));
    world
}

fn state(world: &World) -> PathBuf {
    world.environment.state_directory().unwrap()
}

/// Makes the private state directory with a journal of `version`.
fn make_state(world: &World, version: u32) -> PathBuf {
    let state: PathBuf = state(world);
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(OperationJournal::open(&journal_path(&state), &JournalOptions::default()).unwrap());
    if version != JOURNAL_VERSION {
        // The `user_version` field of the database header: offset 60,
        // big-endian. The closed journal has no write-ahead log.
        let path: PathBuf = journal_path(&state);
        let mut bytes: Vec<u8> = std::fs::read(&path).unwrap();
        bytes[60..64].copy_from_slice(&version.to_be_bytes());
        std::fs::write(&path, bytes).unwrap();
    }
    state
}

/// Each file below `root` with its content, with no `-wal` or `-shm` file
/// of a read and no lock file.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in std::fs::read_dir(directory).unwrap() {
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
                    std::fs::read(&path).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// The entries of the parent of the state directory.
fn siblings(state: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_state_directory_of_an_earlier_version_is_set_aside_with_each_file() {
    let world = world(Ok(false));
    let state: PathBuf = make_state(&world, JOURNAL_VERSION - 1);
    std::fs::write(state.join("config.toml"), "schema_version = 1\n").unwrap();
    let before = files(&state);

    let outcome = json(&world.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    let to: PathBuf = PathBuf::from(result["set_aside_to"]["value"].as_str().unwrap());
    assert!(!state.exists());
    assert_eq!(files(&to), before);
    assert_eq!(to.parent(), state.parent());
    let name: String = to.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.starts_with("state.set-aside-")
            && name.ends_with(&format!("-journal-v{}", JOURNAL_VERSION - 1)),
        "{name}"
    );
    assert_eq!(result["versions"]["journal"]["state"], "older");
    assert_eq!(result["versions"]["set_aside_command"], SET_ASIDE_COMMAND);
}

#[test]
fn the_set_aside_refuses_and_changes_nothing() {
    // No state directory.
    let world_absent = world(Ok(false));
    let outcome = json(&world_absent.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.error_code(), "state_directory_absent");
    assert_eq!(outcome.status, ExitStatus::Conflict);
    assert!(!state(&world_absent).exists());

    // A loaded service of the agent, and a service manager that does not
    // answer.
    for loaded in [Ok(true), Err(())] {
        let world = world(loaded);
        let state: PathBuf = make_state(&world, JOURNAL_VERSION - 1);
        let before = files(&state);
        let outcome = json(&world.environment, &["state", "set-aside", "--yes"]);
        assert_eq!(outcome.error_code(), "agent_registered", "{loaded:?}");
        assert_eq!(outcome.status, ExitStatus::Unavailable);
        assert_eq!(files(&state), before);
    }

    // A process that holds the coordinator lock.
    let world_locked = world(Ok(false));
    let state_locked: PathBuf = make_state(&world_locked, JOURNAL_VERSION - 1);
    let lock =
        CoordinatorLock::try_acquire(&journal_path(&state_locked), CoordinatorRole::Agent).unwrap();
    let siblings_before = siblings(&state_locked);
    let outcome = json(&world_locked.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.error_code(), "state_in_use");
    assert_eq!(outcome.status, ExitStatus::Conflict);
    assert_eq!(siblings(&state_locked), siblings_before);
    drop(lock);

    // A state directory that this build reads.
    let world_current = world(Ok(false));
    let state_current: PathBuf = make_state(&world_current, JOURNAL_VERSION);
    let outcome = json(&world_current.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.error_code(), "state_version_current");
    assert_eq!(outcome.status, ExitStatus::Usage);
    assert!(state_current.exists());

    // No approval: the session has no terminal and no `--yes`.
    let world_unapproved = world(Ok(false));
    let state_unapproved: PathBuf = make_state(&world_unapproved, JOURNAL_VERSION + 1);
    let siblings_unapproved = siblings(&state_unapproved);
    let outcome = json(&world_unapproved.environment, &["state", "set-aside"]);
    assert_eq!(outcome.error_code(), "approval_required");
    assert_eq!(outcome.status, ExitStatus::Unavailable);
    assert!(state_unapproved.exists());
    assert_eq!(siblings(&state_unapproved), siblings_unapproved);

    // A state directory that other users can read.
    let world_open = world(Ok(false));
    let state_open: PathBuf = make_state(&world_open, JOURNAL_VERSION - 1);
    std::fs::set_permissions(&state_open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let outcome = json(&world_open.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.error_code(), "state_directory_not_private");
    assert_eq!(outcome.status, ExitStatus::Unavailable);
    assert!(state_open.exists());

    // A journal that is not a journal: its version is not known.
    let world_unknown = world(Ok(false));
    let state_unknown: PathBuf = make_state(&world_unknown, JOURNAL_VERSION);
    std::fs::write(journal_path(&state_unknown), b"not a database").unwrap();
    let outcome = json(&world_unknown.environment, &["state", "set-aside", "--yes"]);
    assert_eq!(outcome.error_code(), "state_version_unknown");
    assert_eq!(outcome.status, ExitStatus::Failure);
    assert_eq!(
        std::fs::read(journal_path(&state_unknown)).unwrap(),
        b"not a database"
    );
}

/// The commands that read or write the journal refuse a journal of a
/// different version with its code, name the set-aside command, and change
/// no file of the state directory.
#[test]
fn the_commands_refuse_a_journal_of_a_different_version_and_write_nothing() {
    for (version, code) in [
        (JOURNAL_VERSION - 1, "journal_older_version"),
        (JOURNAL_VERSION + 1, "journal_newer_version"),
    ] {
        let world = world(Ok(false));
        let state: PathBuf = make_state(&world, version);
        let before = files(&state);
        for arguments in [
            &["agent", "pause"][..],
            &["agent", "resume"],
            &["policy", "disable", "memory-guard"],
            &["history"],
            &["operations", "cancel", "--operation", "operation_1"],
        ] {
            let outcome = json(&world.environment, arguments);
            assert_eq!(
                outcome.error_code(),
                code,
                "{arguments:?}: {}",
                outcome.stdout
            );
            let message: String = outcome.envelope()["error"]["message"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(
                message.contains(SET_ASIDE_COMMAND),
                "{arguments:?}: {message}"
            );
            assert_eq!(files(&state), before, "{arguments:?}");
        }
        // `doctor` names the command.
        let doctor = json(&world.environment, &["doctor"]).result();
        assert_eq!(doctor["state_versions"]["set_aside"], true);
        assert_eq!(
            doctor["state_versions"]["set_aside_command"],
            SET_ASIDE_COMMAND
        );
        assert_eq!(doctor["state_versions"]["journal"]["found"], version);
        assert_eq!(files(&state), before);
    }
}

#[test]
fn doctor_names_no_command_for_a_state_that_this_build_reads() {
    let world = world(Ok(false));
    make_state(&world, JOURNAL_VERSION);
    let doctor = json(&world.environment, &["doctor"]).result();
    assert_eq!(doctor["state_versions"]["set_aside"], false);
    assert!(doctor["state_versions"]["set_aside_command"].is_null());
    assert_eq!(doctor["state_versions"]["journal"]["state"], "current");
}

/// The table "Base versions of the stored formats" of
/// `docs/INTERFACES.md` section 2 agrees with the constants of the build.
#[test]
fn the_base_versions_agree_with_the_constants_of_the_build() {
    const INTERFACES: &str = include_str!("../../../docs/INTERFACES.md");
    let section: &str = INTERFACES
        .split_once("### Base versions of the stored formats")
        .unwrap()
        .1
        .split_once("\n## ")
        .unwrap()
        .0;
    let table: BTreeMap<&str, u32> = section
        .lines()
        .filter(|line| line.starts_with("| ") && !line.starts_with("| Stored format"))
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            Some((cells[1], cells[3].parse::<u32>().ok()?))
        })
        .collect();
    let constants: BTreeMap<&str, u32> = BTreeMap::from([
        ("Operation journal", JOURNAL_VERSION),
        (
            "Catalog store of metric samples, scan records, directory indexes, and rule totals",
            svalnir_agent::store::STATE_STORE_VERSION,
        ),
        (
            "Sealed plan and request envelope",
            svalnir_core::action::PLAN_SCHEMA_VERSION,
        ),
        (
            "Plan document",
            crate::commands::plan_store::DOCUMENT_VERSION,
        ),
        (
            "Saved scan result",
            svalnir_agent::scan::SCAN_RESULT_SCHEMA_VERSION,
        ),
        (
            "Duplicate result",
            svalnir_core::duplicate::DUPLICATE_RESULT_SCHEMA_VERSION,
        ),
        ("Scan digest", svalnir_agent::scan::SCAN_DIGEST_VERSION),
        (
            "Status record of the agent",
            svalnir_agent::runtime::AGENT_STATUS_VERSION,
        ),
        (
            "Lifecycle record of the agent",
            svalnir_agent::runtime::LIFECYCLE_VERSION,
        ),
        (
            "Controller record",
            svalnir_agent::controller::CONTROLLER_STATE_VERSION,
        ),
        (
            "Controller status",
            svalnir_agent::controller::CONTROLLER_STATUS_VERSION,
        ),
        (
            "Start-failure record",
            svalnir_agent::runtime::start_failure::START_FAILURE_VERSION,
        ),
        (
            "Configuration document",
            svalnir_core::config::SCHEMA_VERSION,
        ),
        (
            "Temporary-root marker",
            svalnir_agent::rules::TEMPORARY_SCHEMA_VERSION,
        ),
    ]);
    assert_eq!(table, constants);
}

fn inspect_upgrade(world: &World) -> crate::intervention_tests::Outcome {
    json(&world.environment, &["state", "check-upgrade"])
}

#[test]
fn upgrade_requires_a_stopped_service_a_free_lock_and_a_durable_pause() {
    let mut client = world(Ok(true));
    client.activate("schema_version = 1\n", "none");
    let blocked = inspect_upgrade(&client);
    assert_eq!(blocked.status, ExitStatus::Conflict, "{}", blocked.stdout);
    assert_eq!(
        blocked.result()["blockers"],
        serde_json::json!(["agent_registered", "pause_required"])
    );
    client.environment.seams.test.service_host = Some(Arc::new(QueryHost(Err(()))));
    assert_eq!(
        inspect_upgrade(&client).result()["blockers"][0],
        "service_unknown"
    );
    client.environment.seams.test.service_host = Some(Arc::new(QueryHost(Ok(false))));
    let database = journal_path(&state(&client));
    let lock = CoordinatorLock::try_acquire(&database, CoordinatorRole::Client).unwrap();
    assert_eq!(
        inspect_upgrade(&client).result()["blockers"][0],
        "coordinator_busy"
    );
    drop(lock);
    let tree = client.tree();
    let scan = client.scan(&tree);
    let id = client.plan(&scan, "trash");
    assert_eq!(
        json(&client.environment, &["agent", "pause"]).status,
        ExitStatus::Success
    );
    let before = std::fs::read(&database).unwrap();
    let ready = inspect_upgrade(&client);
    assert_eq!(ready.status, ExitStatus::Success, "{}", ready.stdout);
    assert_eq!(ready.result()["ready"], true);
    assert_eq!(ready.result()["work"]["pending_plans"], 1);
    assert_eq!(ready.result()["work"]["incompatible_plans"], 0);
    assert!(!ready.stdout.contains(&id));
    assert_eq!(std::fs::read(&database).unwrap(), before);
    assert!(tree.join("notes.txt").is_file());
    assert_eq!(
        json(&client.environment, &["clean", "show", "--plan", &id]).status,
        ExitStatus::Success
    );
}

#[test]
fn upgrade_refuses_incompatible_or_absent_state_without_creating_or_moving_it() {
    let client = world(Ok(false));
    let missing = inspect_upgrade(&client);
    assert_eq!(missing.status, ExitStatus::Conflict);
    assert_eq!(missing.result()["blockers"][0], "state_absent");
    assert!(!state(&client).exists());
    let directory = make_state(&client, JOURNAL_VERSION + 1);
    let db = journal_path(&directory);
    let before = std::fs::read(&db).unwrap();
    let result = inspect_upgrade(&client);
    assert_eq!(result.status, ExitStatus::Conflict);
    assert_eq!(result.result()["blockers"][0], "journal_incompatible");
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[test]
fn upgrade_preserves_queued_requests_and_requires_drain() {
    let client = world(Ok(false));
    client.activate("schema_version = 1\n", "none");
    let scan = client.scan(&client.tree());
    let plan = client.plan(&scan, "trash");
    let db = journal_path(&state(&client));
    let lock = CoordinatorLock::try_acquire(&db, CoordinatorRole::Agent).unwrap();
    let submitted = json(
        &client.environment,
        &["clean", "apply", "--plan", &plan, "--yes", "--no-wait"],
    );
    assert_eq!(submitted.result()["state"], "queued");
    drop(lock);
    assert_eq!(
        json(&client.environment, &["agent", "pause"]).status,
        ExitStatus::Success
    );
    for _ in 0..2 {
        let result = inspect_upgrade(&client);
        assert_eq!(result.status, ExitStatus::Conflict);
        assert_eq!(result.result()["work"]["open_requests"], 1);
        assert_eq!(
            result.result()["blockers"],
            serde_json::json!(["open_requests"])
        );
    }
}

#[test]
fn upgrade_refuses_a_timed_pause_and_a_link_in_place_of_a_database() {
    let client = world(Ok(false));
    client.activate("schema_version = 1\n", "none");
    assert_eq!(
        json(&client.environment, &["agent", "pause", "--for", "1h"]).status,
        ExitStatus::Success
    );
    assert_eq!(
        inspect_upgrade(&client).result()["blockers"][0],
        "pause_required"
    );
    let directory = state(&client);
    let catalog = directory.join("catalog.sqlite");
    std::os::unix::fs::symlink(journal_path(&directory), &catalog).unwrap();
    assert_eq!(
        inspect_upgrade(&client).result()["blockers"][0],
        "unsafe_database"
    );
    assert!(catalog.is_symlink());
}
