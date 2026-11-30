//! End-to-end tests of `clean plan --mode trash --rule git.linked-worktree`
//! and of its apply.
//!
//! Each test has its own temporary directory with the state directory, a
//! home directory with a disposable Git repository and its linked
//! worktrees, and a Trash directory of the test: a test build never has the
//! Trash of the system. The rule has a lifecycle state that only a test
//! build can give. No test reads or changes a repository of the host.

#![cfg(debug_assertions)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use serde_json::Value;
use svalnir_agent::rules::fixture::{FixtureEnvironment, manual_action_validated};
use svalnir_agent::rules::git::GitTool;
use svalnir_core::rule::LifecycleState;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::seams::TestEnvironment;
use crate::test_support::{TempDirectory, environment};

const RULE: &str = "git.linked-worktree";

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
        "request_worktree_{}",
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

/// Runs the Git of the developer tools in `directory`, with no
/// configuration of the host.
fn git(directory: &Path, arguments: &[&str]) {
    let tool: GitTool = GitTool::locate().expect("the developer tools of the host have Git");
    let status = Command::new(tool.executable())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir(directory)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// A world with a repository `~/Code/repo` and a linked worktree
/// `~/Code/feature` with no work.
struct World {
    environment: Environment,
    directory: TempDirectory,
    worktree: PathBuf,
    record: PathBuf,
    trash: PathBuf,
}

impl World {
    fn new(lifecycle: Option<LifecycleState>) -> Self {
        let (mut environment, directory) = environment();
        environment.seams.test.rule_lifecycle = lifecycle;
        environment.seams.test.discovery_environment =
            Some(TestEnvironment(Arc::new(FixtureEnvironment::days_later(0))));
        let trash: PathBuf = directory.path().join("trash");
        std::fs::create_dir_all(&trash).unwrap();
        environment.seams.test.trash_directory = Some(trash.clone());
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        let repo: PathBuf = home.join("Code/repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("README"), b"start\n").unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-q", "-m", "start"]);
        git(
            &repo,
            &["worktree", "add", "-q", "-b", "feature", "../feature"],
        );
        // The index of the worktree gets the times of its files, so no
        // entry is racy.
        std::thread::sleep(std::time::Duration::from_millis(1_100));
        let worktree: PathBuf = home.join("Code/feature");
        git(&worktree, &["status", "--porcelain"]);
        let world = Self {
            environment,
            directory,
            record: repo.join(".git/worktrees/feature"),
            worktree,
            trash,
        };
        let config: PathBuf = world.directory.path().join("config.toml");
        std::fs::write(&config, "schema_version = 1\n").unwrap();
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

    fn plan(&self, extra: &[&str]) -> Outcome {
        let mut arguments: Vec<&str> = vec![
            "clean",
            "plan",
            "--mode",
            "trash",
            "--rule",
            RULE,
            "--worktree",
            self.worktree.to_str().unwrap(),
        ];
        arguments.extend_from_slice(extra);
        json(&self.environment, &arguments)
    }

    fn planned(&self, extra: &[&str]) -> (String, Value) {
        let outcome = self.plan(extra);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        let plan: String = result["explanation"]["plan"]["plan_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no plan: {}", outcome.stdout))
            .to_owned();
        (plan, result)
    }

    fn apply(&self, plan: &str, extra: &[&str]) -> Outcome {
        let mut arguments: Vec<&str> = vec!["clean", "apply", "--plan", plan, "--yes"];
        arguments.extend_from_slice(extra);
        json(&self.environment, &arguments)
    }

    fn trashed(&self) -> usize {
        std::fs::read_dir(&self.trash).unwrap().count()
    }
}

#[test]
fn a_released_build_refuses_the_plan_of_a_worktree() {
    let world = World::new(None);
    let outcome = world.plan(&[]);
    assert_eq!(
        outcome.error_code(),
        "rule_mode_not_validated",
        "{}",
        outcome.stdout
    );
    assert!(world.worktree.exists());
}

#[test]
fn a_worktree_with_no_work_goes_to_the_trash_with_its_record() {
    let world = World::new(Some(manual_action_validated()));
    let (plan, result) = world.planned(&[]);
    assert_eq!(result["worktree"]["verdict"], "no_work_seen");
    assert_eq!(result["worktree"]["branch"], "feature");
    assert_eq!(result["worktree"]["staged_content_kept"], false);
    assert_eq!(
        result["explanation"]["targets"].as_array().unwrap().len(),
        2
    );
    // `clean show` has the same confirmation from the sealed plan.
    let shown = json(&world.environment, &["clean", "show", "--plan", &plan]);
    assert_eq!(shown.result()["worktree"], result["worktree"]);
    // A coding agent has no request for this plan.
    let agent = world.apply(&plan, &["--coding-agent"]);
    assert_eq!(agent.error_code(), "coding_agent_repository_target");
    assert!(world.worktree.exists());

    let applied = world.apply(&plan, &[]);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!world.worktree.exists());
    assert!(!world.record.exists());
    assert_eq!(world.trashed(), 2);
}

#[test]
fn a_worktree_with_work_needs_the_explicit_option_at_the_plan_and_at_the_apply() {
    let world = World::new(Some(manual_action_validated()));
    std::fs::write(world.worktree.join("notes.txt"), b"notes\n").unwrap();
    let refused = world.plan(&[]);
    assert_eq!(
        refused.error_code(),
        "worktree_has_work",
        "{}",
        refused.stdout
    );
    let (plan, result) = world.planned(&["--with-work"]);
    assert_eq!(result["worktree"]["verdict"], "has_work");
    assert_eq!(result["worktree"]["untracked"][0]["value"], "notes.txt");
    // A generic approval does not replace the confirmation.
    let unconfirmed = world.apply(&plan, &[]);
    assert_eq!(unconfirmed.error_code(), "worktree_work_not_confirmed");
    assert!(world.worktree.join("notes.txt").exists());
    let applied = world.apply(&plan, &["--with-work"]);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!world.worktree.exists());
    assert_eq!(world.trashed(), 2);
}

#[test]
fn the_worktree_options_belong_to_the_worktree_rule_only() {
    let world = World::new(Some(manual_action_validated()));
    let path: &str = world.worktree.to_str().unwrap();
    let evict = json(
        &world.environment,
        &[
            "clean",
            "plan",
            "--mode",
            "evict",
            "--rule",
            "project.dependency-directory",
            "--worktree",
            path,
        ],
    );
    assert_eq!(evict.error_code(), "option_not_accepted");
    let permanent = json(
        &world.environment,
        &[
            "clean",
            "plan",
            "--mode",
            "permanent",
            "--rule",
            RULE,
            "--worktree",
            path,
        ],
    );
    assert_eq!(permanent.error_code(), "unsupported_rule_selection");
    let no_path = json(
        &world.environment,
        &["clean", "plan", "--mode", "trash", "--rule", RULE],
    );
    assert_eq!(no_path.error_code(), "worktree_required");
    // The main work tree is never a target.
    let main = json(
        &world.environment,
        &[
            "clean",
            "plan",
            "--mode",
            "trash",
            "--rule",
            RULE,
            "--worktree",
            world
                .worktree
                .parent()
                .unwrap()
                .join("repo")
                .to_str()
                .unwrap(),
        ],
    );
    assert_eq!(main.error_code(), "main_work_tree");
    assert!(world.worktree.exists());
}
