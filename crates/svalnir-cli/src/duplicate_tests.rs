//! End-to-end tests of `duplicates find`, `duplicates show`, and `clean plan
//! --mode trash --duplicates` with its apply (backlog tasks `DUP-01` and
//! `DUP-02`).
//!
//! Each test has its own temporary directory with the state directory, a
//! home directory with the copies, and a Trash directory of the test: a
//! test build never has the Trash of the system.

#![cfg(debug_assertions)]

use std::path::PathBuf;

use serde_json::Value;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::{TempDirectory, environment};

struct Outcome {
    status: ExitStatus,
    stdout: String,
}

impl Outcome {
    fn envelope(&self) -> Value {
        assert_eq!(self.stdout.lines().count(), 1, "{}", self.stdout);
        serde_json::from_str(&self.stdout).unwrap()
    }

    fn result(&self) -> Value {
        let envelope = self.envelope();
        assert!(envelope["error"].is_null(), "{}", self.stdout);
        envelope["result"].clone()
    }

    fn error_code(&self) -> String {
        self.envelope()["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn json(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new(format!(
        "request_duplicates_{}",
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

/// The content of the copies.
fn copy_content() -> Vec<u8> {
    (0..300_000_u32)
        .map(|index| u8::try_from(index % 253).unwrap())
        .collect()
}

/// A world with a policy revision in effect, a Trash directory of the
/// test, and three copies below `~/Data`: `a/one.bin`, `b/two.bin`, and
/// `c/three.bin`.
struct World {
    environment: Environment,
    directory: TempDirectory,
    data: PathBuf,
    trash: PathBuf,
}

impl World {
    fn new(config: &str) -> Self {
        let (mut environment, directory) = environment();
        let trash: PathBuf = directory.path().join("trash");
        std::fs::create_dir_all(&trash).unwrap();
        environment.seams.test.trash_directory = Some(trash.clone());
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        let data: PathBuf = home.join("Data");
        for name in ["a/one.bin", "b/two.bin", "c/three.bin"] {
            let path: PathBuf = data.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, copy_content()).unwrap();
        }
        let world = Self {
            environment,
            directory,
            data,
            trash,
        };
        let file: PathBuf = world.directory.path().join("config.toml");
        std::fs::write(&file, config).unwrap();
        let outcome = json(
            &world.environment,
            &[
                "config",
                "apply",
                "--config",
                file.to_str().unwrap(),
                "--expected-revision",
                "none",
            ],
        );
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.data.join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_owned()
    }

    /// Finds and saves the groups below `~/Data`, and returns the result ID.
    fn saved(&self) -> String {
        let outcome = json(
            &self.environment,
            &[
                "duplicates",
                "find",
                "--save",
                "--min-size",
                "1KiB",
                self.data.to_str().unwrap(),
            ],
        );
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        assert_eq!(result["save"], "saved");
        result["result_id"].as_str().unwrap().to_owned()
    }

    fn plan(&self, result: &str, entries: &[&str]) -> Outcome {
        let mut arguments: Vec<String> =
            ["clean", "plan", "--mode", "trash", "--duplicates", result]
                .map(str::to_owned)
                .to_vec();
        for entry in entries {
            arguments.push("--entry".to_owned());
            arguments.push(self.text(entry));
        }
        let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
        json(&self.environment, &borrowed)
    }

    fn planned(&self, result: &str, entries: &[&str]) -> (String, Value) {
        let outcome = self.plan(result, entries);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        let plan: String = result["explanation"]["plan"]["plan_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no plan: {}", outcome.stdout))
            .to_owned();
        (plan, result)
    }

    fn apply(&self, plan: &str) -> Outcome {
        json(
            &self.environment,
            &["clean", "apply", "--plan", plan, "--yes"],
        )
    }

    fn trashed(&self) -> usize {
        std::fs::read_dir(&self.trash).unwrap().count()
    }
}

const CONFIG: &str = "schema_version = 1\n";

#[test]
fn find_saves_the_groups_and_show_reads_them_again() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    let shown = json(&world.environment, &["duplicates", "show", &id]);
    assert_eq!(shown.status, ExitStatus::Success, "{}", shown.stdout);
    let result: Value = shown.result();
    assert_eq!(result["result_id"], id.as_str());
    let groups = result["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["members"].as_array().unwrap().len(), 3);
    assert_eq!(groups[0]["logical_bytes"], "300000");
    let unknown = json(&world.environment, &["duplicates", "show", "dup-unknown"]);
    assert_eq!(unknown.error_code(), "duplicate_result_not_found");
}

#[test]
fn find_needs_exactly_one_source() {
    let world = World::new(CONFIG);
    let none = json(&world.environment, &["duplicates", "find"]);
    assert_eq!(none.error_code(), "duplicates_source_required");
    assert_eq!(none.status, ExitStatus::Usage);
    let both = json(
        &world.environment,
        &[
            "duplicates",
            "find",
            "--scan",
            "scan_1",
            world.data.to_str().unwrap(),
        ],
    );
    assert_eq!(both.error_code(), "option_not_accepted");
}

#[test]
fn a_copy_goes_to_the_trash_and_the_kept_copy_stays() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    let (plan, result) = world.planned(&id, &["b/two.bin", "c/three.bin"]);
    let kept = result["duplicates"]["kept"].as_array().unwrap();
    assert_eq!(kept.len(), 2);
    for record in kept {
        assert_eq!(
            record["kept_path"]["value"],
            world.text("a/one.bin").as_str()
        );
    }
    // `clean show` gives the kept copies from the sealed plan.
    let shown = json(&world.environment, &["clean", "show", "--plan", &plan]);
    assert_eq!(shown.result()["duplicates"], result["duplicates"]);
    let applied = world.apply(&plan);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!world.path("b/two.bin").exists());
    assert!(!world.path("c/three.bin").exists());
    assert_eq!(
        std::fs::read(world.path("a/one.bin")).unwrap(),
        copy_content()
    );
    assert_eq!(world.trashed(), 2);
}

#[test]
fn a_selection_of_each_copy_of_a_group_is_refused_at_the_plan() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    let outcome = world.plan(&id, &["a/one.bin", "b/two.bin", "c/three.bin"]);
    assert_eq!(
        outcome.error_code(),
        "duplicate_selection_all_copies",
        "{}",
        outcome.stdout
    );
    assert_eq!(outcome.status, ExitStatus::Usage);
    assert_eq!(world.trashed(), 0);
}

#[test]
fn a_path_that_is_not_a_member_is_refused() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    std::fs::write(world.path("other.bin"), b"other").unwrap();
    let outcome = world.plan(&id, &["other.bin"]);
    assert_eq!(outcome.error_code(), "entry_not_in_result");
    let none = json(
        &world.environment,
        &["clean", "plan", "--mode", "trash", "--duplicates", &id],
    );
    assert_eq!(none.error_code(), "entry_required");
    let permanent = json(
        &world.environment,
        &[
            "clean",
            "plan",
            "--mode",
            "permanent",
            "--duplicates",
            &id,
            "--entry",
            &world.text("a/one.bin"),
        ],
    );
    assert_eq!(permanent.error_code(), "option_not_accepted");
}

#[test]
fn a_kept_copy_that_changed_before_the_step_keeps_the_target() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    let (plan, _) = world.planned(&id, &["c/three.bin"]);
    // The kept copy is `a/one.bin`: the first member that is not named.
    let mut changed: Vec<u8> = copy_content();
    changed[150_000] ^= 0xff;
    std::fs::write(world.path("a/one.bin"), changed).unwrap();
    let applied = world.apply(&plan);
    assert!(
        applied.stdout.contains("duplicate_kept_copy_changed"),
        "{}",
        applied.stdout
    );
    assert!(world.path("c/three.bin").exists());
    assert_eq!(world.trashed(), 0);
}

#[test]
fn a_kept_copy_that_is_gone_before_the_step_keeps_the_target() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    let (plan, _) = world.planned(&id, &["c/three.bin"]);
    std::fs::remove_file(world.path("a/one.bin")).unwrap();
    let applied = world.apply(&plan);
    assert!(
        applied.stdout.contains("duplicate_kept_copy_absent"),
        "{}",
        applied.stdout
    );
    assert!(world.path("c/three.bin").exists());
    assert_eq!(world.trashed(), 0);
}

#[test]
fn a_member_that_changed_after_the_detection_is_not_planned() {
    let world = World::new(CONFIG);
    let id: String = world.saved();
    // The kept copy is the first usable member that is not named, so the
    // changed `a/one.bin` is not kept: `b/two.bin` is.
    std::fs::write(world.path("a/one.bin"), b"changed").unwrap();
    let (_, result) = world.planned(&id, &["c/three.bin"]);
    assert_eq!(
        result["duplicates"]["kept"][0]["kept_path"]["value"],
        world.text("b/two.bin").as_str()
    );
    // A named member that changed is a stale entry, and no plan moves it.
    std::fs::write(world.path("c/three.bin"), b"changed").unwrap();
    let outcome = world.plan(&id, &["c/three.bin"]);
    let result: Value = outcome.result();
    assert_eq!(
        result["stale_entries"][0]["reason"],
        "changed_since_detection"
    );
    assert!(
        result["explanation"]["plan"].is_null(),
        "{}",
        outcome.stdout
    );
}

#[test]
fn a_copy_in_an_excluded_path_is_refused_and_can_be_kept() {
    let world = World::new("schema_version = 1\n[protections]\nexcluded_paths = [\"~/Data/a\"]\n");
    let id: String = world.saved();
    let shown: Value = json(&world.environment, &["duplicates", "show", &id]).result();
    let excluded: Vec<bool> = shown["groups"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member["excluded_path"].as_bool().unwrap())
        .collect();
    assert_eq!(excluded, vec![true, false, false]);
    let refused = world.plan(&id, &["a/one.bin"]);
    assert_eq!(
        refused.error_code(),
        "target_protected",
        "{}",
        refused.stdout
    );
    let (_, result) = world.planned(&id, &["b/two.bin"]);
    assert_eq!(
        result["duplicates"]["kept"][0]["kept_path"]["value"],
        world.text("a/one.bin").as_str()
    );
}
