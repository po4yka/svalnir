//! Tests of the application commands and of `application.cache-inventory`
//! with fixture bundles and caches in a temporary home directory.

#![cfg(debug_assertions)]

use std::path::PathBuf;

use serde_json::Value;
use svalnir_agent::scan::FullDiskAccess;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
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
}

impl World {
    pub(crate) fn new() -> Self {
        let (environment, directory) = environment();
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        let config: PathBuf = directory.path().join("config.toml");
        std::fs::write(&config, "schema_version = 1\n").unwrap();
        let world = Self {
            environment,
            _directory: directory,
            home,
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
