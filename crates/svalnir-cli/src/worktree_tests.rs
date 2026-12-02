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
    // A coding agent can apply this plan (two targets, `no_work_seen`, and
    // `landed` yes) when an agent runs; with none, the command is refused
    // by the agent requirement and moves nothing.
    assert_eq!(result["worktree"]["facts"]["landed"]["value"], "yes");
    let agent = world.apply(&plan, &["--coding-agent", "--require-agent"]);
    assert_eq!(agent.error_code(), "agent_not_running", "{}", agent.stdout);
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

impl World {
    fn plan_at(&self, path: &Path, extra: &[&str]) -> Outcome {
        let mut arguments: Vec<&str> = vec![
            "clean",
            "plan",
            "--mode",
            "trash",
            "--rule",
            RULE,
            "--worktree",
            path.to_str().unwrap(),
        ];
        arguments.extend_from_slice(extra);
        json(&self.environment, &arguments)
    }

    /// The mark `removal_plan` of the one worktree of the inspection.
    fn mark(&self) -> Value {
        let root: PathBuf = self.worktree.parent().unwrap().to_path_buf();
        let outcome = json(
            &self.environment,
            &[
                "clean",
                "inspect",
                "--rule",
                RULE,
                "--root",
                root.to_str().unwrap(),
            ],
        );
        let result: Value = outcome.result();
        let worktrees = result["worktrees"]["repositories"][0]["worktrees"]
            .as_array()
            .unwrap_or_else(|| panic!("no worktrees: {}", outcome.stdout));
        assert_eq!(worktrees.len(), 1, "{}", outcome.stdout);
        worktrees[0]["removal_plan"].clone()
    }

    fn apply_as_agent(&self, plan: &str) -> Outcome {
        self.apply(plan, &["--coding-agent", "--require-agent"])
    }
}

#[test]
fn the_inspection_marks_each_worktree_that_can_get_a_plan() {
    // No work seen and landed: a plan, and a coding agent can apply it.
    let world = World::new(None);
    let mark = world.mark();
    assert_eq!(mark["available"], true, "{mark}");
    assert_eq!(mark["needs_with_work"], false, "{mark}");
    assert!(mark["refusal"].is_null(), "{mark}");
    assert_eq!(mark["coding_agent"], true, "{mark}");

    // Work: a plan with the explicit option only, never for a coding agent.
    std::fs::write(world.worktree.join("notes.txt"), b"notes\n").unwrap();
    let mark = world.mark();
    assert_eq!(mark["available"], true, "{mark}");
    assert_eq!(mark["needs_with_work"], true, "{mark}");
    assert_eq!(mark["coding_agent"], false, "{mark}");

    // A locked worktree has no plan.
    let world = World::new(None);
    let repo: PathBuf = world.worktree.parent().unwrap().join("repo");
    git(
        &repo,
        &["worktree", "lock", world.worktree.to_str().unwrap()],
    );
    let mark = world.mark();
    assert_eq!(mark["available"], false, "{mark}");
    assert_eq!(mark["refusal"], "worktree_locked", "{mark}");
    assert_eq!(mark["coding_agent"], false, "{mark}");

    // A record with a `modules` directory has no plan.
    let world = World::new(None);
    std::fs::create_dir(world.record.join("modules")).unwrap();
    let mark = world.mark();
    assert_eq!(mark["refusal"], "worktree_has_modules", "{mark}");
    assert_eq!(mark["available"], false, "{mark}");

    // A commit that the default branch does not have: a plan, `landed` no,
    // so not for a coding agent.
    let world = World::new(None);
    git(
        &world.worktree,
        &["commit", "--allow-empty", "-q", "-m", "more"],
    );
    let mark = world.mark();
    assert_eq!(mark["available"], true, "{mark}");
    assert_eq!(mark["coding_agent"], false, "{mark}");

    // A worktree whose directory is gone: a plan of the record alone, not
    // for a coding agent.
    let world = World::new(None);
    std::fs::remove_dir_all(&world.worktree).unwrap();
    let mark = world.mark();
    assert_eq!(mark["available"], true, "{mark}");
    assert_eq!(mark["needs_with_work"], false, "{mark}");
    assert_eq!(mark["coding_agent"], false, "{mark}");
}

#[test]
fn the_text_of_the_inspection_shows_the_mark() {
    let world = World::new(None);
    let root: PathBuf = world.worktree.parent().unwrap().to_path_buf();
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new("request_worktree_text").unwrap();
    let status = run_in(
        [
            "svalnir",
            "clean",
            "inspect",
            "--rule",
            RULE,
            "--root",
            root.to_str().unwrap(),
        ],
        request_id,
        &world.environment,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(status, ExitStatus::Success);
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("plan: yes, coding agent: yes"), "{text}");
}

#[test]
fn a_coding_agent_applies_only_a_worktree_plan_with_no_work_seen_and_landed() {
    // A worktree with work: the plan with the option, refused for an agent.
    let world = World::new(Some(manual_action_validated()));
    std::fs::write(world.worktree.join("notes.txt"), b"notes\n").unwrap();
    let (plan, _) = world.planned(&["--with-work"]);
    let refused = world.apply_as_agent(&plan);
    assert_eq!(
        refused.error_code(),
        "coding_agent_repository_target",
        "{}",
        refused.stdout
    );
    // `--with-work` and `--coding-agent` together are a usage error.
    let both = world.apply(&plan, &["--coding-agent", "--with-work"]);
    assert_ne!(both.status, ExitStatus::Success, "{}", both.stdout);
    assert!(world.worktree.join("notes.txt").exists());

    // A commit that the default branch does not have: `landed` no.
    let world = World::new(Some(manual_action_validated()));
    git(
        &world.worktree,
        &["commit", "--allow-empty", "-q", "-m", "more"],
    );
    let (plan, result) = world.planned(&[]);
    assert_eq!(result["worktree"]["facts"]["landed"]["value"], "no");
    let refused = world.apply_as_agent(&plan);
    assert_eq!(refused.error_code(), "coding_agent_repository_target");
    assert!(world.worktree.exists());

    // The record alone for a worktree whose directory is gone.
    let world = World::new(Some(manual_action_validated()));
    std::fs::remove_dir_all(&world.worktree).unwrap();
    let outcome = world.plan_at(&world.record, &[]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let plan: String = outcome.result()["explanation"]["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = world.apply_as_agent(&plan);
    assert_eq!(refused.error_code(), "coding_agent_repository_target");
    assert!(world.record.exists());
}

/// One `tools/call` of the MCP server in `world`: its `result`.
fn mcp_call(world: &World, name: &str, arguments: &Value) -> Value {
    let lines: [Value; 3] = [
        serde_json::json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        }}),
        serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": name,
            "arguments": arguments,
        }}),
    ];
    let mut input: Vec<u8> = Vec::new();
    for line in &lines {
        input.extend(serde_json::to_vec(line).unwrap());
        input.push(b'\n');
    }
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    crate::mcp::serve(
        &world.environment,
        Box::new(std::io::Cursor::new(input)),
        &mut stdout,
        &mut stderr,
    )
    .unwrap();
    String::from_utf8(stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|response| response["id"] == 1)
        .map(|response| response["result"].clone())
        .unwrap()
}

#[test]
fn the_plan_tool_makes_the_worktree_plan_and_refuses_a_worktree_with_work() {
    let world = World::new(Some(manual_action_validated()));
    let path: String = world.worktree.to_str().unwrap().to_owned();
    let result = mcp_call(
        &world,
        "plan",
        &serde_json::json!({"mode": "trash", "rule": RULE, "worktree": path}),
    );
    assert_eq!(result["isError"], false, "{result}");
    let plan: &str = result["structuredContent"]["approval"]["plan_id"]
        .as_str()
        .unwrap();
    let digest: String = result["structuredContent"]["approval"]["digest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        result["structuredContent"]["response"]["result"]["worktree"]["verdict"],
        "no_work_seen"
    );
    // The apply tool accepts this plan and is then refused only by the
    // absent agent. The worktree stays.
    let applied = mcp_call(
        &world,
        "apply",
        &serde_json::json!({"plan_id": plan, "digest": digest, "no_wait": true}),
    );
    assert_eq!(
        applied["structuredContent"]["response"]["error"]["code"], "agent_not_running",
        "{applied}"
    );
    assert!(world.worktree.exists());

    // A worktree with work: the tool has no option for it.
    std::fs::write(world.worktree.join("notes.txt"), b"notes\n").unwrap();
    let refused = mcp_call(
        &world,
        "plan",
        &serde_json::json!({"mode": "trash", "rule": RULE, "worktree": path}),
    );
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(
        refused["structuredContent"]["response"]["error"]["code"], "worktree_has_work",
        "{refused}"
    );
}

#[test]
fn a_coding_agent_is_refused_a_worktree_that_holds_another_repository() {
    // A clone in a directory that Git ignores: the inspection lists it as an
    // ignored entry, so the verdict is `no_work_seen`, and its commits are
    // only in that clone.
    let world = World::new(Some(manual_action_validated()));
    let repo: PathBuf = world.worktree.parent().unwrap().join("repo");
    std::fs::write(repo.join(".git/info/exclude"), b"vendor/\n").unwrap();
    let clone: PathBuf = world.worktree.join("vendor/lib");
    std::fs::create_dir_all(&clone).unwrap();
    std::fs::write(clone.join("lib.c"), b"int x;\n").unwrap();
    git(&clone, &["init", "-q"]);
    git(&clone, &["add", "-A"]);
    git(&clone, &["commit", "-q", "-m", "mine"]);
    let (plan, result) = world.planned(&[]);
    assert_eq!(result["worktree"]["verdict"], "no_work_seen", "{result}");
    assert_eq!(result["worktree"]["facts"]["landed"]["value"], "yes");
    let refused = world.apply_as_agent(&plan);
    assert_eq!(
        refused.error_code(),
        "coding_agent_repository_target",
        "{}",
        refused.stdout
    );
    assert!(clone.join(".git").exists());
}

#[test]
fn a_coding_agent_is_refused_a_worktree_whose_landed_fact_is_not_known() {
    let world = World::new(Some(manual_action_validated()));
    let repo: PathBuf = world.worktree.parent().unwrap().join("repo");
    // No remote and no local branch of the default list.
    git(&repo, &["branch", "-m", "main", "trunk"]);
    let (plan, result) = world.planned(&[]);
    assert_eq!(result["worktree"]["verdict"], "no_work_seen", "{result}");
    let landed: &Value = &result["worktree"]["facts"]["landed"];
    assert!(
        landed["value"] != "yes" && landed["value"] != "no",
        "{landed}"
    );
    let refused = world.apply_as_agent(&plan);
    assert_eq!(
        refused.error_code(),
        "coding_agent_repository_target",
        "{}",
        refused.stdout
    );
    assert!(world.worktree.exists());
}

#[test]
fn with_work_and_coding_agent_together_are_a_usage_error() {
    let world = World::new(Some(manual_action_validated()));
    let (plan, _) = world.planned(&[]);
    let both = world.apply(&plan, &["--coding-agent", "--with-work"]);
    assert_eq!(both.status, ExitStatus::Usage, "{}", both.stdout);
    assert!(world.worktree.exists());
}

#[test]
fn a_coding_agent_is_refused_an_accepted_worktree_plan_in_a_protected_location() {
    let world = World::new(Some(manual_action_validated()));
    let repo: PathBuf = world.worktree.parent().unwrap().join("repo");
    let home: PathBuf = repo.parent().unwrap().parent().unwrap().to_path_buf();
    let config: PathBuf = home.join(".config/tool-worktree");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "config",
            config.to_str().unwrap(),
        ],
    );
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    git(&config, &["status", "--porcelain"]);
    let outcome = world.plan_at(&config, &[]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let plan: String = outcome.result()["explanation"]["plan"]["plan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = world.apply_as_agent(&plan);
    assert_eq!(
        refused.error_code(),
        "coding_agent_location_protected",
        "{}",
        refused.stdout
    );
    assert!(config.exists());
}
