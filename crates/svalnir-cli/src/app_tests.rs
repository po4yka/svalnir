//! Tests of the application commands and of `application.cache-inventory`
//! with fixture bundles and caches in a temporary home directory.

#![cfg(debug_assertions)]

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use svalnir_agent::rules::fixture::{FixtureEnvironment, FixtureUse};
use svalnir_agent::scan::FullDiskAccess;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::seams::TestEnvironment;
use crate::test_support::{TempDirectory, environment};

pub(crate) struct Outcome {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: String,
}

impl Outcome {
    pub(crate) fn envelope(&self) -> Value {
        assert_eq!(self.stdout.lines().count(), 1, "{}", self.stdout);
        serde_json::from_str(&self.stdout).unwrap()
    }

    pub(crate) fn error_code(&self) -> String {
        self.envelope()["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    pub(crate) fn result(&self) -> Value {
        let envelope = self.envelope();
        assert!(envelope["error"].is_null(), "{}", self.stdout);
        envelope["result"].clone()
    }
}

static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn json(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new(format!(
        "request_app_{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
    .unwrap();
    let status = run_in(
        std::iter::once("svalnir")
            .chain(arguments.iter().copied())
            .chain(["--format", "json"]),
        request_id,
        environment,
        &mut stdout,
        &mut stderr,
    );
    Outcome {
        status,
        stdout: String::from_utf8(stdout).unwrap(),
    }
}

pub(crate) struct World {
    pub(crate) environment: Environment,
    pub(crate) _directory: TempDirectory,
    pub(crate) home: PathBuf,
    /// The fixture process evidence of the use check.
    pub(crate) evidence: FixtureEnvironment,
    /// The fixture Trash: a transfer is a rename into it.
    pub(crate) trash: PathBuf,
}

impl World {
    pub(crate) fn new() -> Self {
        Self::with_config("schema_version = 1\n")
    }

    /// A world whose configuration in effect is `config`.
    pub(crate) fn with_config(config_text: &str) -> Self {
        let (mut environment, directory) = environment();
        let evidence = FixtureEnvironment::days_later(0);
        evidence.set_use(FixtureUse::NotInUse);
        environment.seams.test.discovery_environment =
            Some(TestEnvironment(Arc::new(evidence.clone())));
        let trash: PathBuf = directory.path().join("trash");
        std::fs::create_dir_all(&trash).unwrap();
        environment.seams.test.trash_directory = Some(trash.clone());
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        let config: PathBuf = directory.path().join("config.toml");
        std::fs::write(&config, config_text).unwrap();
        let world = Self {
            environment,
            _directory: directory,
            home,
            evidence,
            trash,
        };
        let outcome = json(
            &world.environment,
            &[
                "config",
                "apply",
                "--config",
                config.to_str().unwrap(),
                "--expected-revision",
                "none",
            ],
        );
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        world
    }

    pub(crate) fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path: PathBuf = self.home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    /// A fixture bundle in `~/Applications`.
    pub(crate) fn bundle(&self, name: &str, identifier: &str) -> PathBuf {
        let bundle: PathBuf = self.home.join("Applications").join(format!("{name}.app"));
        let info: String = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>CFBundleIdentifier</key><string>{identifier}</string>\
             <key>CFBundleName</key><string>{name}</string></dict></plist>\n"
        );
        std::fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        std::fs::write(bundle.join("Contents/Info.plist"), info).unwrap();
        std::fs::write(bundle.join("Contents/MacOS").join(name), vec![7_u8; 3_000]).unwrap();
        bundle
    }
}

fn unit<'a>(root: &'a Value, name: &str) -> &'a Value {
    root["units"]
        .as_array()
        .unwrap()
        .iter()
        .find(|unit| unit["name"] == name)
        .unwrap_or_else(|| panic!("no unit {name}: {root}"))
}

#[test]
fn clean_inspect_lists_application_caches_with_owner_evidence() {
    let mut world = World::new();
    world.bundle("Example", "com.example.App");
    world.write("Library/Caches/com.example.App/blob", b"x");
    world.write("Library/Caches/org.other.Tool/blob", b"x");
    world.write("Library/Caches/Homebrew/blob", b"x");
    world.write(
        "Library/Containers/com.example.App/Data/Library/Caches/blob",
        b"x",
    );
    let arguments = ["clean", "inspect", "--rule", "application.cache-inventory"];
    // The test seam reports no Full Disk Access: the container root is not
    // opened.
    let outcome = json(&world.environment, &arguments);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    assert_eq!(result["kind"], "application_caches");
    let inspection = &result["application_caches"];
    let caches = &inspection["roots"][0];
    assert_eq!(
        unit(caches, "com.example.App")["owner"]["kind"],
        "installed_application"
    );
    assert_eq!(
        unit(caches, "org.other.Tool")["owner"]["kind"],
        "identifier_in_name"
    );
    assert_eq!(unit(caches, "Homebrew")["owner"]["kind"], "no_owner_found");
    let containers = &inspection["roots"][1];
    assert_eq!(containers["needs_full_disk_access"], true);
    assert_eq!(containers["outcome"]["reason"], "access_not_granted");
    assert_eq!(containers["units"].as_array().unwrap().len(), 0);
    // With Full Disk Access, the container cache is a unit.
    world.environment.seams.test.full_disk_access = Some(FullDiskAccess::Granted);
    let result: Value = json(&world.environment, &arguments).result();
    let containers = &result["application_caches"]["roots"][1];
    assert_eq!(
        unit(containers, "com.example.App")["owner"]["kind"],
        "installed_application"
    );
    // The inspection removes nothing.
    assert!(world.home.join("Library/Caches/Homebrew/blob").exists());
}

#[test]
fn clean_inspect_all_has_a_row_for_application_caches() {
    let world = World::new();
    world.write("Library/Caches/Homebrew/blob", b"x");
    let result: Value = json(&world.environment, &["clean", "inspect", "--all"]).result();
    let row = result["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule"] == "application.cache-inventory")
        .unwrap()
        .clone();
    assert_eq!(row["units"], 1);
    assert_eq!(row["reclaim_estimate_bytes"], 0);
    // The container root needs Full Disk Access, which the test seam does
    // not report, so the inspection is not complete.
    assert_eq!(row["complete"], false);
}

// ---------------------------------------------------------------------
// APP-05: the uninstall plan of one application.
// ---------------------------------------------------------------------

/// A world with `~/Applications/Example.app` and its data.
fn uninstall_world() -> (World, PathBuf) {
    uninstall_world_with("schema_version = 1\n")
}

/// [`uninstall_world`] with the configuration `config`.
fn uninstall_world_with(config: &str) -> (World, PathBuf) {
    let world = World::with_config(config);
    let bundle: PathBuf = world.bundle("Example", "com.example.App");
    world.write("Library/Caches/com.example.App/blob", b"cache");
    world.write("Library/Preferences/com.example.App.plist", b"prefs");
    world.write("Library/Application Support/Example/kept", b"weak");
    (world, bundle)
}

fn planned(world: &World, extra: &[&str]) -> (String, Value) {
    let mut arguments: Vec<&str> = vec!["apps", "uninstall", "com.example.App"];
    arguments.extend_from_slice(extra);
    let outcome = json(&world.environment, &arguments);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    let plan: String = result["explanation"]["plan"]["plan_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan: {}", outcome.stdout))
        .to_owned();
    (plan, result)
}

fn apply(world: &World, plan: &str, extra: &[&str]) -> Outcome {
    let mut arguments: Vec<&str> = vec!["clean", "apply", "--plan", plan, "--yes"];
    arguments.extend_from_slice(extra);
    json(&world.environment, &arguments)
}

fn trashed(world: &World) -> usize {
    std::fs::read_dir(&world.trash).unwrap().count()
}

/// The failure code of each target result, in the sequence of the plan.
fn failures(applied: &Outcome) -> Vec<String> {
    let operation: Value = applied.result()["operation"].clone();
    operation["target_results"]
        .as_array()
        .unwrap_or_else(|| panic!("{operation}"))
        .iter()
        .map(|target| {
            target["failure"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[test]
fn an_application_and_its_default_data_go_to_the_trash() {
    let (world, bundle) = uninstall_world();
    let (plan, result) = planned(&world, &[]);
    assert_eq!(
        result["explanation"]["targets"].as_array().unwrap().len(),
        3,
        "{result}"
    );
    let weak = result["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["evidence"] == "name_only")
        .unwrap()
        .clone();
    assert_eq!(weak["selected"], false);
    // A coding agent never applies an uninstall plan.
    let agent = apply(&world, &plan, &["--coding-agent"]);
    assert_eq!(agent.error_code(), "coding_agent_not_permitted");
    assert!(bundle.exists());
    let applied = apply(&world, &plan, &[]);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!bundle.exists());
    assert!(!world.home.join("Library/Caches/com.example.App").exists());
    assert!(
        world
            .home
            .join("Library/Application Support/Example/kept")
            .exists()
    );
    assert_eq!(trashed(&world), 3);
}

#[test]
fn an_application_that_runs_at_the_step_is_not_moved() {
    let (world, bundle) = uninstall_world();
    let (plan, _) = planned(&world, &[]);
    // The application starts after the plan.
    world.evidence.set_use(FixtureUse::InUse);
    let applied = apply(&world, &plan, &[]);
    assert_eq!(
        failures(&applied),
        vec![
            "application_running",
            "application_bundle_not_moved",
            "application_bundle_not_moved",
        ],
        "{}",
        applied.stdout
    );
    assert!(bundle.exists());
    assert_eq!(trashed(&world), 0);
    // A running application is refused at the plan, and nothing is stored.
    let refused = json(
        &world.environment,
        &["apps", "uninstall", "com.example.App"],
    );
    assert_eq!(refused.error_code(), "application_running");
}

#[test]
fn a_replaced_bundle_is_not_moved_and_its_data_stays() {
    let (world, bundle) = uninstall_world();
    let (plan, _) = planned(&world, &[]);
    // Another bundle takes the name of the planned one.
    std::fs::rename(&bundle, world.home.join("Applications/Moved.app")).unwrap();
    world.bundle("Example", "com.example.App");
    let applied = apply(&world, &plan, &[]);
    let codes: Vec<String> = failures(&applied);
    assert!(!codes[0].is_empty(), "{}", applied.stdout);
    assert_eq!(
        codes[1..],
        [
            "application_bundle_not_moved",
            "application_bundle_not_moved"
        ]
    );
    assert!(bundle.exists());
    assert!(world.home.join("Applications/Moved.app").exists());
    assert_eq!(trashed(&world), 0);
}

#[test]
fn a_bundle_that_the_user_cannot_move_fails_with_a_stated_reason() {
    use std::os::unix::fs::PermissionsExt as _;
    let (world, bundle) = uninstall_world();
    let (plan, _) = planned(&world, &[]);
    let folder: PathBuf = world.home.join("Applications");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
    let applied = apply(&world, &plan, &[]);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    let codes: Vec<String> = failures(&applied);
    assert!(!codes[0].is_empty(), "{}", applied.stdout);
    assert_eq!(
        codes[1..],
        [
            "application_bundle_not_moved",
            "application_bundle_not_moved"
        ]
    );
    assert!(bundle.exists());
    assert!(world.home.join("Library/Caches/com.example.App").exists());
}

#[test]
fn a_stale_plan_is_refused_and_moves_nothing() {
    let (world, bundle) =
        uninstall_world_with("schema_version = 1\n\n[agent]\nmanual_plan_ttl = \"1s\"\n");
    let (plan, _) = planned(&world, &[]);
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let applied = apply(&world, &plan, &[]);
    assert_eq!(applied.error_code(), "plan_expired", "{}", applied.stdout);
    assert!(bundle.exists());
    assert_eq!(trashed(&world), 0);
}

#[test]
fn refused_applications_and_entries_give_a_stable_code() {
    let (world, _) = uninstall_world();
    let other = world.bundle("Notes", "com.apple.Notes");
    let protected = json(
        &world.environment,
        &["apps", "uninstall", "com.apple.Notes"],
    );
    assert_eq!(protected.error_code(), "application_protected");
    assert!(other.exists());
    let missing = json(
        &world.environment,
        &["apps", "uninstall", "com.example.None"],
    );
    assert_eq!(missing.error_code(), "application_not_found");
    // The name-only entry is selected only when the user names it.
    let weak: PathBuf = world.home.join("Library/Application Support/Example");
    let (_, result) = planned(&world, &["--entry", weak.to_str().unwrap()]);
    assert_eq!(
        result["explanation"]["targets"].as_array().unwrap().len(),
        4,
        "{result}"
    );
}

/// A review finding: the process that makes the Trash call checks its own
/// Full Disk Access before a step in a location that macOS guards. The
/// coordinator of a test build has no Full Disk Access.
#[test]
fn a_guarded_entry_is_not_moved_by_a_process_without_full_disk_access() {
    let (mut world, bundle) = uninstall_world();
    world.write("Library/Containers/com.example.App/Data/blob", b"container");
    world.environment.seams.test.full_disk_access = Some(FullDiskAccess::Granted);
    let (plan, result) = planned(&world, &[]);
    assert_eq!(
        result["explanation"]["targets"].as_array().unwrap().len(),
        4,
        "{result}"
    );
    let applied = apply(&world, &plan, &[]);
    assert_eq!(
        failures(&applied)[1],
        "access_not_granted",
        "{}",
        applied.stdout
    );
    assert!(!bundle.exists());
    assert!(
        world
            .home
            .join("Library/Containers/com.example.App")
            .exists()
    );
}
