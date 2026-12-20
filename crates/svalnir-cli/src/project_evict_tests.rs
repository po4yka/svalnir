//! End-to-end tests of `clean inspect` and of the `evict` mode of
//! `clean plan` for `project.dependency-directory`, and of its apply.
//!
//! Each test has its own temporary directory with the state directory and
//! a home directory with disposable Git repositories. The rule has a
//! lifecycle state that only a test build can give: each reviewed rule of a
//! build is `proposed`. The process evidence comes from a fixture. A removal
//! is only below the temporary directory.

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

const RULE: &str = "project.dependency-directory";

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

fn run(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new(format!(
        "request_projects_{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ))
    .unwrap();
    let status = run_in(
        std::iter::once("svalnir").chain(arguments.iter().copied()),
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

fn json(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut machine: Vec<&str> = arguments.to_vec();
    machine.extend(["--format", "json"]);
    run(environment, &machine)
}

/// One temporary world with a home directory and the search root `Code`.
struct World {
    environment: Environment,
    directory: TempDirectory,
    evidence: FixtureEnvironment,
    home: PathBuf,
    git: GitTool,
    /// The revision of the configuration in effect.
    revision: std::cell::RefCell<String>,
}

impl World {
    fn new(lifecycle: Option<LifecycleState>) -> Self {
        Self::with_config(lifecycle, "schema_version = 1\n")
    }

    /// A world whose configuration in effect is `document`.
    fn with_config(lifecycle: Option<LifecycleState>, document: &str) -> Self {
        let (mut environment, directory) = environment();
        // The fixture is 30 days old for the discovery.
        let evidence = FixtureEnvironment::days_later(30);
        environment.seams.test.rule_lifecycle = lifecycle;
        environment.seams.test.discovery_environment =
            Some(TestEnvironment(Arc::new(evidence.clone())));
        let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
        std::fs::create_dir_all(home.join("Code")).unwrap();
        let world = Self {
            environment,
            directory,
            evidence,
            home,
            git: GitTool::locate().expect("the developer tools of the host have Git"),
            revision: std::cell::RefCell::new(String::new()),
        };
        world.activate(document);
        world
    }

    fn manual() -> Self {
        Self::new(Some(manual_action_validated()))
    }

    fn activate(&self, document: &str) {
        self.activate_over(document, "none");
    }

    /// Applies `document` over the revision `expected` and keeps the
    /// revision that the apply makes.
    fn activate_over(&self, document: &str, expected: &str) {
        let config: PathBuf = self.directory.path().join("config.toml");
        std::fs::write(&config, document).unwrap();
        let outcome = json(
            &self.environment,
            &[
                "config",
                "apply",
                "--config",
                config.to_str().unwrap(),
                "--expected-revision",
                expected,
            ],
        );
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        *self.revision.borrow_mut() = outcome.result()["report"]["revision"]["revision_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
    }

    fn write(&self, relative: &str, content: &[u8]) {
        let path: PathBuf = self.home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A repository at `relative` with one commit of its files, with no
    /// configuration of the host.
    fn repository(&self, relative: &str) {
        for arguments in [
            &["init", "-q"][..],
            &["add", "-A"][..],
            &["commit", "-q", "--allow-empty", "-m", "start"][..],
        ] {
            let status = Command::new(self.git.executable())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &self.home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .current_dir(self.home.join(relative))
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
    }

    /// A Node project at `Code/NAME` with an installed package that Git
    /// ignores.
    fn node_project(&self, name: &str) -> PathBuf {
        let project: String = format!("Code/{name}");
        self.write(&format!("{project}/package.json"), b"{}");
        self.write(&format!("{project}/.gitignore"), b"node_modules/\n");
        self.repository(&project);
        self.write(
            &format!("{project}/node_modules/left-pad/index.js"),
            b"module.exports = 1;\n",
        );
        self.home.join(project)
    }

    /// A Mix project at `Code/NAME` with a `_build` directory that Git
    /// ignores.
    fn mix_project(&self, name: &str) -> PathBuf {
        let project: String = format!("Code/{name}");
        self.write(
            &format!("{project}/mix.exs"),
            b"defmodule App.MixProject do end\n",
        );
        self.write(&format!("{project}/.gitignore"), b"/_build/\n");
        self.repository(&project);
        self.write(
            &format!("{project}/_build/dev/lib/app/ebin/a.beam"),
            b"beam",
        );
        self.home.join(project)
    }

    fn root(&self) -> String {
        self.home.join("Code").to_str().unwrap().to_owned()
    }

    fn plan(&self, extra: &[&str]) -> Outcome {
        let mut arguments: Vec<&str> = vec!["clean", "plan", "--mode", "evict", "--rule", RULE];
        arguments.extend_from_slice(extra);
        json(&self.environment, &arguments)
    }

    fn planned(&self) -> (String, Value) {
        let root: String = self.root();
        let outcome = self.plan(&["--root", &root, "--no-mise"]);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        let plan_id: String = result["explanation"]["plan"]["plan_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no plan: {}", outcome.stdout))
            .to_owned();
        (plan_id, result)
    }

    fn apply(&self, plan: &str) -> Outcome {
        json(
            &self.environment,
            &["clean", "apply", "--plan", plan, "--yes"],
        )
    }
}

fn target_paths(result: &Value) -> Vec<String> {
    let mut paths: Vec<String> = result["explanation"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|target| target["path"]["value"].as_str().unwrap().to_owned())
        .collect();
    paths.sort();
    paths
}

fn text(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

#[test]
fn the_rule_of_a_build_is_proposed_and_its_evict_mode_is_refused() {
    let world = World::new(None);
    world.node_project("app");
    let root: String = world.root();
    let outcome = world.plan(&["--root", &root]);
    assert_eq!(
        outcome.status,
        ExitStatus::Unavailable,
        "{}",
        outcome.stdout
    );
    assert_eq!(outcome.error_code(), "rule_mode_not_validated");
    assert!(world.home.join("Code/app/node_modules").exists());
}

#[test]
fn an_evict_plan_has_the_eligible_units_and_its_apply_removes_only_them() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    let mix: PathBuf = world.mix_project("mix");
    // A release of Mix in a second project: its unit is refused.
    let release: PathBuf = world.mix_project("release");
    world.write("Code/release/_build/dev/rel/app/bin/app", b"#!/bin/sh\n");
    let (plan_id, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&app.join("node_modules")), text(&mix.join("_build"))]
    );
    let discovery = &result["discovery"];
    assert_eq!(discovery["rule"]["id"], RULE);
    assert_eq!(discovery["rule"]["revision"], "r16");
    assert_eq!(discovery["complete"], true, "{discovery}");
    assert_eq!(discovery["project_roots"][0]["kind"], "search");
    assert_eq!(discovery["project_roots"][0]["source"]["kind"], "argument");
    assert_eq!(discovery["mise"]["state"]["kind"], "off");
    let skipped = &discovery["roots"][0]["skipped"];
    assert_eq!(
        skipped[0]["relative_entry"]["value"], "release/_build",
        "{discovery}"
    );
    assert_eq!(skipped[0]["reasons"][0], "protected_data");
    assert_eq!(result["cleanup_roots"][0]["value"], world.root());

    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!app.join("node_modules").exists());
    assert!(!mix.join("_build").exists());
    // The sources, the refused unit, and its release stay.
    assert!(app.join("package.json").exists());
    assert!(mix.join("mix.exs").exists());
    assert!(release.join("_build/dev/rel/app/bin/app").exists());
    let history = json(&world.environment, &["history"]);
    let record = &history.result()["records"][0];
    assert_eq!(record["effects"]["permanently_removed"], 2, "{record}");
}

#[test]
fn the_step_checks_the_layout_and_the_protected_children_again() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    let mix: PathBuf = world.mix_project("mix");
    let crate_dir: PathBuf = world.home.join("Code/crate");
    world.write("Code/crate/Cargo.toml", b"[package]\n");
    world.write("Code/crate/.gitignore", b"/target/\n");
    world.repository("Code/crate");
    world.write(
        "Code/crate/target/CACHEDIR.TAG",
        b"Signature: 8a477f597d28d172789f06886806bc55",
    );
    world.write("Code/crate/target/debug/app", b"binary");
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result).len(), 3, "{result}");
    // After the plan: the project marker of one unit is gone, a protected
    // child appears in another, and the third keeps its layout.
    std::fs::remove_file(app.join("package.json")).unwrap();
    world.write("Code/mix/_build/dev/rel/app/bin/app", b"#!/bin/sh\n");
    let applied = world.apply(&plan_id);
    // Two of the three targets are skipped.
    assert_eq!(applied.status, ExitStatus::Partial, "{}", applied.stdout);
    let output: &str = &applied.stdout;
    assert!(output.contains("project_marker_missing"), "{output}");
    assert!(output.contains("protected_child"), "{output}");
    assert!(app.join("node_modules/left-pad/index.js").exists());
    assert!(mix.join("_build/dev/rel/app/bin/app").exists());
    assert!(!crate_dir.join("target").exists());
}

#[test]
fn a_unit_of_a_layout_of_the_configuration_is_planned_and_checked_with_that_layout() {
    let world = World::with_config(
        Some(manual_action_validated()),
        "schema_version = 1\n\n[[cleanup.projects.layouts]]\ndirectory = \"builddir\"\nmarkers = [\"meson.build\"]\n",
    );
    world.write("Code/meson/meson.build", b"project('a')\n");
    world.write("Code/meson/.gitignore", b"/builddir/\n");
    world.repository("Code/meson");
    world.write("Code/meson/builddir/build.ninja", b"rule cc\n");
    let (plan_id, result) = world.planned();
    let out: PathBuf = world.home.join("Code/meson/builddir");
    assert_eq!(target_paths(&result), [text(&out)]);
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!out.exists());
    assert!(world.home.join("Code/meson/meson.build").exists());
}

#[test]
fn a_symbolic_link_in_a_unit_is_removed_and_its_target_stays() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    world.write(
        "Code/app/node_modules/tool/cli.js",
        b"#!/usr/bin/env node\n",
    );
    std::fs::create_dir_all(app.join("node_modules/.bin")).unwrap();
    std::os::unix::fs::symlink("../tool/cli.js", app.join("node_modules/.bin/tool")).unwrap();
    // A link to a directory outside the home directory.
    let outside: PathBuf = world.directory.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink(&outside, app.join("node_modules/linked")).unwrap();
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result), [text(&app.join("node_modules"))]);
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!app.join("node_modules").exists());
    assert!(std::fs::symlink_metadata(app.join("node_modules")).is_err());
    // The target of the link outside the unit stays with its content.
    assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn a_unit_that_is_gone_at_its_step_is_already_absent_and_not_skipped() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    let (plan_id, _) = world.planned();
    std::fs::remove_dir_all(app.join("node_modules")).unwrap();
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(
        !applied.stdout.contains("unit_absent"),
        "{}",
        applied.stdout
    );
    assert!(
        applied.stdout.contains("AlreadyAbsent"),
        "{}",
        applied.stdout
    );
}

#[test]
fn a_build_process_after_the_plan_skips_the_step() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    let (plan_id, _) = world.planned();
    world.evidence.set_build_process(Some(app.clone()));
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(
        applied.stdout.contains("producer_active"),
        "{}",
        applied.stdout
    );
    assert!(app.join("node_modules/left-pad/index.js").exists());
}

#[test]
fn min_size_leaves_out_the_small_candidates() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    let root: String = world.root();
    let outcome = world.plan(&["--root", &root, "--no-mise", "--min-size", "1GiB"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    assert!(result["explanation"]["plan"].is_null(), "{result}");
    assert_eq!(
        result["discovery"]["below_minimum_size"][0]["value"],
        text(&app.join("node_modules"))
    );
}

#[test]
fn the_roots_come_from_the_configuration_and_from_mise() {
    let mut world = World::with_config(
        Some(manual_action_validated()),
        "schema_version = 1\n[cleanup.projects]\nsearch_roots = [\"Code\"]\n",
    );
    let app: PathBuf = world.node_project("app");
    // A project that mise records, outside the search root.
    let other: PathBuf = world.home.join("Other/tool");
    world.write("Other/tool/package.json", b"{}");
    world.write("Other/tool/.gitignore", b"node_modules/\nmise.toml\n");
    world.write("Other/tool/mise.toml", b"[tools]\n");
    world.repository("Other/tool");
    world.write("Other/tool/node_modules/a/index.js", b"1");
    let state_home: PathBuf = world.home.join(".local/state-x");
    let tracked: PathBuf = state_home.join("mise/tracked-configs");
    std::fs::create_dir_all(&tracked).unwrap();
    std::os::unix::fs::symlink(other.join("mise.toml"), tracked.join("abc")).unwrap();
    world.environment.xdg_state_home = Some(state_home.into_os_string());
    let outcome = world.plan(&[]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    assert_eq!(
        target_paths(&result),
        [
            text(&app.join("node_modules")),
            text(&other.join("node_modules"))
        ]
    );
    let roots = &result["discovery"]["project_roots"];
    assert_eq!(roots[0]["source"]["kind"], "configuration");
    assert_eq!(roots[1]["kind"], "project");
    assert_eq!(roots[1]["source"]["kind"], "mise");
    assert_eq!(roots[1]["source"]["config"], text(&other.join("mise.toml")));
    // `--no-mise` leaves the project of mise out.
    let without = world.plan(&["--no-mise"]);
    assert_eq!(
        target_paths(&without.result()),
        [text(&app.join("node_modules"))]
    );
}

#[test]
fn the_project_options_are_checked_before_a_directory_is_read() {
    let world = World::manual();
    let outside: String = world
        .directory
        .path()
        .join("outside")
        .to_str()
        .unwrap()
        .to_owned();
    std::fs::create_dir_all(&outside).unwrap();
    let missing: String = world.home.join("Code/missing").to_str().unwrap().to_owned();
    // A `..` component is refused, also when the text stays below home.
    let parent: String = world.home.join("Code/../Code").to_str().unwrap().to_owned();
    let cases: [(&[&str], ExitStatus, &str); 5] = [
        (
            &["--root", &parent],
            ExitStatus::Usage,
            "invalid_search_root",
        ),
        (
            &["--root", &outside],
            ExitStatus::Usage,
            "invalid_search_root",
        ),
        (
            &["--root", &missing],
            ExitStatus::Usage,
            "search_root_not_found",
        ),
        (&["--no-mise"], ExitStatus::Usage, "no_search_roots"),
        (&["--root", "home/Code"], ExitStatus::Success, ""),
    ];
    for (extra, status, code) in cases {
        let outcome = world.plan(extra);
        assert_eq!(outcome.status, status, "{extra:?}: {}", outcome.stdout);
        if !code.is_empty() {
            assert_eq!(outcome.error_code(), code, "{extra:?}");
        }
    }
    // The options of the rule with another rule or another mode.
    for arguments in [
        &[
            "clean",
            "plan",
            "--mode",
            "evict",
            "--rule",
            "xcode.inactive-derived-data",
            "--no-mise",
        ][..],
        &["clean", "plan", "--scan", "s", "--include-active"][..],
    ] {
        let outcome = json(&world.environment, arguments);
        assert_eq!(outcome.status, ExitStatus::Usage, "{}", outcome.stdout);
        assert_eq!(outcome.error_code(), "option_not_accepted");
    }
}

#[test]
fn clean_inspect_reports_the_units_of_the_rules_that_have_an_inspection() {
    let world = World::new(None);
    let app: PathBuf = world.node_project("app");
    let root: String = world.root();
    let outcome = json(
        &world.environment,
        &[
            "clean",
            "inspect",
            "--rule",
            RULE,
            "--root",
            &root,
            "--no-mise",
        ],
    );
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    assert_eq!(result["kind"], "project");
    let unit = &result["projects"]["units"][0];
    assert_eq!(unit["path"], text(&app.join("node_modules")));
    assert_eq!(unit["outcome"]["kind"], "measured", "{unit}");
    assert_eq!(result["projects"]["roots"][0]["source"]["kind"], "argument");
    let shown = run(
        &world.environment,
        &[
            "clean",
            "inspect",
            "--rule",
            RULE,
            "--root",
            &root,
            "--no-mise",
        ],
    );
    assert_eq!(shown.status, ExitStatus::Success);
    assert!(
        shown
            .stdout
            .contains("Inspection: project.dependency-directory"),
        "{}",
        shown.stdout
    );
    assert!(shown.stdout.contains("node-modules"), "{}", shown.stdout);
    // A cache rule and the worktrees.
    let cache = json(
        &world.environment,
        &["clean", "inspect", "--rule", "uv.cache"],
    );
    assert_eq!(cache.status, ExitStatus::Success, "{}", cache.stdout);
    assert_eq!(cache.result()["kind"], "cache");
    let worktrees = json(
        &world.environment,
        &[
            "clean",
            "inspect",
            "--rule",
            "git.linked-worktree",
            "--root",
            &root,
        ],
    );
    assert_eq!(
        worktrees.status,
        ExitStatus::Success,
        "{}",
        worktrees.stdout
    );
    assert_eq!(worktrees.result()["kind"], "worktree");
    for rule in ["xcode.inactive-derived-data", "svalnir.expired-temporary"] {
        let found = json(&world.environment, &["clean", "inspect", "--rule", rule]);
        assert_eq!(found.status, ExitStatus::Success, "{}", found.stdout);
        assert_eq!(found.result()["kind"], "discovery");
        assert_eq!(
            found.result()["discovery"]["roots"][0]["problem"],
            "root_absent"
        );
        assert_eq!(found.result()["discovery"]["units"], serde_json::json!([]));
    }
    let outcome = json(
        &world.environment,
        &["clean", "inspect", "--rule", "all.caches"],
    );
    assert_eq!(outcome.status, ExitStatus::Usage, "{}", outcome.stdout);
    assert_eq!(outcome.error_code(), "unknown_rule");
    // The inspection removed nothing.
    assert!(app.join("node_modules/left-pad/index.js").exists());
}

#[test]
fn clean_inspect_and_an_evict_plan_show_the_shared_blocks_of_a_complete_clone_family() {
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    world.write("Code/app/node_modules/big/a.bin", &vec![9_u8; 512 * 1024]);
    let original: PathBuf = app.join("node_modules/big/a.bin");
    // A clone in the same unit: the family is complete in the unit.
    let cloned: bool = Command::new("/bin/cp")
        .arg("-c")
        .arg(&original)
        .arg(app.join("node_modules/big/b.bin"))
        .status()
        .is_ok_and(|status| status.success());
    if !cloned {
        // The volume of the temporary directory has no clones.
        return;
    }
    let root: String = world.root();
    let arguments: [&str; 7] = [
        "clean",
        "inspect",
        "--rule",
        RULE,
        "--root",
        &root,
        "--no-mise",
    ];
    let outcome = json(&world.environment, &arguments);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let measured: Value = outcome.result()["projects"]["units"][0]["outcome"].clone();
    assert_eq!(measured["kind"], "measured", "{measured}");
    assert_eq!(
        measured["private_allocated_bytes"]["availability"], "available",
        "{measured}"
    );
    // The private figure has no shared block; the shared blocks are a
    // separate value, one time.
    // Bytes are base-10 strings in JSON.
    let number = |value: &Value| -> u64 { value.as_str().unwrap().parse().unwrap() };
    let shared: u64 = number(&measured["complete_family_shared_bytes"]["bytes"]);
    assert!(shared >= 512 * 1024, "{measured}");
    assert_eq!(
        measured["reclaim"]["kind"], "private_allocated",
        "{measured}"
    );
    assert!(
        number(&measured["reclaim"]["bytes"]) < number(&measured["allocated_bytes"]) - shared,
        "{measured}"
    );
    let shown = run(&world.environment, &arguments);
    assert!(
        shown.stdout.contains("private allocated")
            && shown
                .stdout
                .contains("more shared in complete clone families"),
        "{}",
        shown.stdout
    );
    // The plan reports the shared blocks apart from its estimate.
    let (_, result) = world.planned();
    let discovery = &result["discovery"];
    assert_eq!(
        number(&discovery["complete_family_shared_bytes"]),
        shared,
        "{discovery}"
    );
    assert_eq!(discovery["complete_family_shared_unavailable"], 0);
}

#[test]
fn clean_inspect_shows_an_unmarked_directory_only_with_allow_unmarked() {
    let world = World::new(None);
    world.write("Code/scripts/.gitignore", b"/.venv/\n");
    world.repository("Code/scripts");
    world.write("Code/scripts/.venv/pyvenv.cfg", b"home = /usr/bin\n");
    let venv: PathBuf = world.home.join("Code/scripts/.venv");
    let root: String = world.root();
    let inspect = |extra: &[&str]| {
        let mut arguments: Vec<&str> = vec![
            "clean",
            "inspect",
            "--rule",
            RULE,
            "--root",
            &root,
            "--no-mise",
        ];
        arguments.extend_from_slice(extra);
        json(&world.environment, &arguments)
    };
    let unit_of = |result: &Value| {
        result["projects"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|unit| unit["path"] == text(&venv))
            .cloned()
            .unwrap()
    };
    let plain = inspect(&[]);
    assert_eq!(plain.status, ExitStatus::Success, "{}", plain.stdout);
    let unit: Value = unit_of(&plain.result());
    assert_eq!(unit["layout"], "python-venv");
    assert_eq!(
        unit["outcome"]["reason"], "project_marker_missing",
        "{unit}"
    );
    assert_eq!(unit["marker_allowance"], Value::Null);
    let allowed = inspect(&["--allow-unmarked"]);
    assert_eq!(allowed.status, ExitStatus::Success, "{}", allowed.stdout);
    let unit: Value = unit_of(&allowed.result());
    assert_eq!(unit["layout"], "python-venv+unmarked");
    assert_eq!(unit["marker_allowance"], "project_marker_absent_allowed");
    assert_eq!(unit["outcome"]["kind"], "measured", "{unit}");
    // The option with another rule or another mode.
    for arguments in [
        &[
            "clean",
            "inspect",
            "--rule",
            "go.build-cache",
            "--allow-unmarked",
        ][..],
        &[
            "clean",
            "plan",
            "--mode",
            "evict",
            "--rule",
            "xcode.inactive-derived-data",
            "--allow-unmarked",
        ][..],
        &["clean", "plan", "--scan", "s", "--allow-unmarked"][..],
    ] {
        let outcome = json(&world.environment, arguments);
        assert_eq!(outcome.status, ExitStatus::Usage, "{}", outcome.stdout);
        assert_eq!(outcome.error_code(), "option_not_accepted");
    }
}

// ---------------------------------------------------------------------
// The clean clones of Swift Package Manager (`docs/CLEANUP_RULES.md`
// section 6).
// ---------------------------------------------------------------------

impl World {
    fn git_in(&self, relative: &str, arguments: &[&str]) -> String {
        crate::test_support::fixture_git(&self.home, &self.home.join(relative), arguments)
    }

    /// The upstream repository `Upstream/dep` and its commit.
    fn upstream(&self) -> (PathBuf, String) {
        self.write("Upstream/dep/Sources.swift", b"let value = 1\n");
        self.repository("Upstream/dep");
        let commit: String = self.git_in("Upstream/dep", &["rev-parse", "HEAD"]);
        (self.home.join("Upstream/dep"), commit)
    }

    /// The pin file with one pin of version 2.
    fn pin(&self, relative: &str, upstream: &Path, commit: &str) {
        let resolved = serde_json::json!({
            "pins": [{
                "identity": "dep",
                "kind": "localSourceControl",
                "location": upstream.to_str().unwrap(),
                "state": {"revision": commit},
            }],
            "version": 2,
        });
        self.write(relative, serde_json::to_vec(&resolved).unwrap().as_slice());
    }

    /// A package `Code/NAME` with a `.build` directory that Git ignores and
    /// a clone of `Upstream/dep` at the pin in `.build/checkouts/dep`.
    fn swift_package(&self, name: &str) -> PathBuf {
        let (upstream, commit) = self.upstream();
        let project: String = format!("Code/{name}");
        self.write(&format!("{project}/Package.swift"), b"// tools 5.9\n");
        self.write(&format!("{project}/.gitignore"), b"/.build/\n");
        self.pin(&format!("{project}/Package.resolved"), &upstream, &commit);
        self.repository(&project);
        self.write(&format!("{project}/.build/workspace-state.json"), b"{}");
        self.write(&format!("{project}/.build/debug/out.o"), b"object");
        let checkouts: String = format!("{project}/.build/checkouts");
        std::fs::create_dir_all(self.home.join(&checkouts)).unwrap();
        self.git_in(
            &checkouts,
            &[
                "clone",
                "-q",
                "--no-hardlinks",
                upstream.to_str().unwrap(),
                "dep",
            ],
        );
        self.git_in(
            &format!("{checkouts}/dep"),
            &["checkout", "-q", "--detach", &commit],
        );
        self.home.join(project)
    }

    /// A project `Code/NAME` with `App.xcodeproj` and a `DerivedData`
    /// directory with a clone of `Upstream/dep` at the pin in
    /// `SourcePackages/checkouts/dep`.
    fn xcode_project(&self, name: &str) -> PathBuf {
        let (upstream, commit) = self.upstream();
        let project: String = format!("Code/{name}");
        self.write(&format!("{project}/App.xcodeproj/project.pbxproj"), b"{}");
        self.write(&format!("{project}/.gitignore"), b"/DerivedData/\n");
        self.pin(
            &format!(
                "{project}/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
            ),
            &upstream,
            &commit,
        );
        self.repository(&project);
        self.write(
            &format!("{project}/DerivedData/Build/Products/a.o"),
            b"object",
        );
        let checkouts: String = format!("{project}/DerivedData/SourcePackages/checkouts");
        std::fs::create_dir_all(self.home.join(&checkouts)).unwrap();
        self.git_in(
            &checkouts,
            &[
                "clone",
                "-q",
                "--no-hardlinks",
                upstream.to_str().unwrap(),
                "dep",
            ],
        );
        self.git_in(
            &format!("{checkouts}/dep"),
            &["checkout", "-q", "--detach", &commit],
        );
        self.home.join(project)
    }
}

#[test]
fn a_clean_swift_checkout_is_removed_with_its_build_directory() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result), [text(&package.join(".build"))]);
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!package.join(".build").exists());
    assert!(package.join("Package.swift").exists());
    assert!(world.home.join("Upstream/dep/Sources.swift").exists());
}

#[test]
fn a_clean_swift_checkout_of_an_xcode_project_is_removed_with_its_derived_data() {
    let world = World::manual();
    let project: PathBuf = world.xcode_project("xp");
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result), [text(&project.join("DerivedData"))]);
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!project.join("DerivedData").exists());
    assert!(project.join("App.xcodeproj/project.pbxproj").exists());
}

#[test]
fn a_swift_checkout_with_no_pin_file_keeps_its_build_directory() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    std::fs::remove_file(package.join("Package.resolved")).unwrap();
    let root: String = world.root();
    let outcome = world.plan(&["--root", &root, "--no-mise"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    assert!(
        target_paths(&outcome.result()).is_empty(),
        "{}",
        outcome.stdout
    );
    assert!(package.join(".build/checkouts/dep/.git").exists());
}

#[test]
fn a_new_commit_in_an_admitted_checkout_skips_the_step() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result), [text(&package.join(".build"))]);
    world.git_in(
        "Code/sp/.build/checkouts/dep",
        &["commit", "-q", "--allow-empty", "-m", "mine"],
    );
    let applied = world.apply(&plan_id);
    assert!(
        applied.stdout.contains("repository_changed"),
        "{}",
        applied.stdout
    );
    assert!(package.join(".build/checkouts/dep/.git").exists());
    assert!(package.join(".build/debug/out.o").exists());
}

#[test]
fn a_repository_that_the_plan_does_not_list_skips_the_step() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    let (plan_id, _) = world.planned();
    world.write("Code/sp/.build/extra/a.txt", b"mine\n");
    world.repository("Code/sp/.build/extra");
    let applied = world.apply(&plan_id);
    assert!(
        applied.stdout.contains("repository_changed"),
        "{}",
        applied.stdout
    );
    assert!(package.join(".build/extra/.git").exists());
    assert!(package.join(".build/checkouts/dep/.git").exists());
}

impl World {
    /// `EXE-03`: gives `Upstream/dep` the submodule `vendor/sub`, a clone of
    /// `Upstream/sub`, pins the new commit in the package `Code/NAME`, and
    /// moves its checkout to that commit with the submodule initialized.
    fn add_submodule(&self, name: &str) {
        self.write("Upstream/sub/lib.c", b"int x;\n");
        self.repository("Upstream/sub");
        // A `file://` URL: a clone from a plain local path hard-links the
        // objects, which the `refuse` hard-link policy of the layout rejects.
        let sub: String = format!("file://{}", self.home.join("Upstream/sub").display());
        let upstream: PathBuf = self.home.join("Upstream/dep");
        self.git_in(
            "Upstream/dep",
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                &sub,
                "vendor/sub",
            ],
        );
        self.git_in("Upstream/dep", &["commit", "-q", "-m", "sub"]);
        let commit: String = self.git_in("Upstream/dep", &["rev-parse", "HEAD"]);
        let project: String = format!("Code/{name}");
        self.pin(&format!("{project}/Package.resolved"), &upstream, &commit);
        self.git_in(&project, &["commit", "-q", "-am", "pin"]);
        let checkout: String = format!("{project}/.build/checkouts/dep");
        self.git_in(&checkout, &["fetch", "-q", "origin"]);
        self.git_in(&checkout, &["checkout", "-q", "--detach", &commit]);
        self.git_in(
            &checkout,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "-q",
                "--init",
            ],
        );
    }
}

#[test]
fn a_clean_swift_checkout_with_a_clean_submodule_is_removed() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    world.add_submodule("sp");
    assert!(
        package
            .join(".build/checkouts/dep/vendor/sub/.git")
            .is_file()
    );
    let (plan_id, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&package.join(".build"))],
        "{result}"
    );
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!package.join(".build").exists());
    assert!(world.home.join("Upstream/sub/lib.c").exists());
}

#[test]
fn a_new_commit_in_an_admitted_submodule_skips_the_step() {
    let world = World::manual();
    let package: PathBuf = world.swift_package("sp");
    world.add_submodule("sp");
    let (plan_id, result) = world.planned();
    assert_eq!(target_paths(&result), [text(&package.join(".build"))]);
    world.git_in(
        "Code/sp/.build/checkouts/dep/vendor/sub",
        &["commit", "-q", "--allow-empty", "-m", "mine"],
    );
    let applied = world.apply(&plan_id);
    assert!(
        applied.stdout.contains("repository_changed"),
        "{}",
        applied.stdout
    );
    assert!(
        package
            .join(".build/checkouts/dep/.git/modules/vendor/sub/HEAD")
            .exists()
    );
    assert!(
        package
            .join(".build/checkouts/dep/vendor/sub/lib.c")
            .exists()
    );
}

#[test]
fn a_transient_coordinator_asks_paseo_again_before_the_step() {
    use std::os::unix::fs::PermissionsExt as _;
    let world = World::manual();
    let app: PathBuf = world.node_project("app");
    // A Paseo program that lists no agent while the plan is made.
    let paseo: PathBuf = world.home.join("paseo");
    std::fs::write(&paseo, "#!/bin/sh\necho '[]'\n").unwrap();
    std::fs::set_permissions(&paseo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let document: String = format!(
        "schema_version = 1\n[cleanup.projects]\npaseo_agents = true\npaseo_executable = \"{}\"\n",
        paseo.display()
    );
    let revision: String = world.revision.borrow().clone();
    world.activate_over(&document, &revision);
    let (plan_id, _) = world.planned();
    // The program is gone at the apply. The apply runs in the process of
    // the client with no agent, and its check before the step asks again.
    std::fs::remove_file(&paseo).unwrap();
    let applied = world.apply(&plan_id);
    assert!(
        applied.stdout.contains("paseo_not_installed"),
        "{}",
        applied.stdout
    );
    assert!(app.join("node_modules/left-pad/index.js").exists());
}

impl World {
    /// A Cargo project at `Code/NAME` whose `target` directory has a file
    /// with a second name in the same tree, as Cargo makes for a binary
    /// (`target/debug/app` and `target/debug/deps/app-0123`). Returns the
    /// project directory.
    fn cargo_project_with_links(&self, name: &str) -> PathBuf {
        let project: String = format!("Code/{name}");
        self.write(&format!("{project}/Cargo.toml"), b"[package]\n");
        self.write(&format!("{project}/.gitignore"), b"/target/\n");
        self.repository(&project);
        self.write(
            &format!("{project}/target/CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55",
        );
        self.write(&format!("{project}/target/debug/app"), &[7_u8; 16_384]);
        let directory: PathBuf = self.home.join(&project);
        std::fs::create_dir_all(directory.join("target/debug/deps")).unwrap();
        std::fs::hard_link(
            directory.join("target/debug/app"),
            directory.join("target/debug/deps/app-0123"),
        )
        .unwrap();
        directory
    }
}

fn link_count(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).unwrap().nlink()
}

/// `EXE-02`: a unit of the layout `cargo-target`, whose hard-link policy is
/// `confined`, with each name of its hard-linked file in the unit, is
/// planned, admitted, and removed by the coordinator.
#[test]
fn a_confined_unit_with_its_links_in_the_tree_is_removed_through_the_coordinator() {
    let world = World::manual();
    let project: PathBuf = world.cargo_project_with_links("linked");
    assert_eq!(link_count(&project.join("target/debug/app")), 2);
    let (plan_id, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&project.join("target"))],
        "{result}"
    );
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!project.join("target").exists());
    assert!(project.join("Cargo.toml").exists());
}

/// `EXE-02`: a name of the hard-linked file that appears outside the unit
/// after admission refuses the step with `target_hard_linked`, and nothing
/// of the unit is removed. The fixture adds the name at the use check
/// before the step, which runs after admission.
#[test]
fn a_name_outside_a_confined_unit_after_admission_refuses_the_step_and_removes_nothing() {
    let world = World::manual();
    let project: PathBuf = world.cargo_project_with_links("linked");
    let (plan_id, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&project.join("target"))],
        "{result}"
    );
    let source: PathBuf = project.join("target/debug/app");
    let outside: PathBuf = project.join("kept-app");
    {
        let (source, outside) = (source.clone(), outside.clone());
        world
            .evidence
            .before_next_use_check(move || std::fs::hard_link(&source, &outside).unwrap());
    }
    let applied = world.apply(&plan_id);
    assert!(
        outside.exists(),
        "the fixture added no name after admission"
    );
    assert_eq!(link_count(&source), 3);
    // The step is skipped before the first removal call: the operation
    // has no effect, and no entry is removed.
    let operation: Value = applied.result()["operation"].clone();
    assert_eq!(operation["state"], "NoAction", "{operation}");
    let target: &Value = &operation["target_results"][0];
    assert_eq!(target["effect"], "Skipped", "{operation}");
    assert_eq!(
        target["failure"]["code"], "target_hard_linked",
        "{operation}"
    );
    assert_eq!(target["dispatch"], "not_submitted", "{operation}");
    assert_eq!(operation["work"]["removed_entries"], "0", "{operation}");
    // Nothing of the unit is removed.
    for name in [
        "target/CACHEDIR.TAG",
        "target/debug/app",
        "target/debug/deps/app-0123",
    ] {
        assert!(project.join(name).exists(), "{name} was removed");
    }
}

/// The preset plans of more than one rule (`CLN-04`, `CLN-05`).
mod presets {
    use super::*;

    impl World {
        /// A deno cache with a remote module (a download) and an emitted
        /// file (a rebuild).
        fn deno_cache(&self) {
            self.write("Library/Caches/deno/remote/https/deno.land/a", b"js");
            self.write("Library/Caches/deno/gen/file/a.js", b"emitted");
        }

        fn preset(&self, profile: &str, extra: &[&str]) -> Outcome {
            let root: String = self.root();
            let mut arguments: Vec<&str> = vec![
                "clean",
                "plan",
                "--mode",
                "evict",
                "--profile",
                profile,
                "--root",
                &root,
                "--no-mise",
            ];
            arguments.extend_from_slice(extra);
            json(&self.environment, &arguments)
        }
    }

    fn rules_of_targets(result: &Value) -> Vec<String> {
        let mut rules: Vec<String> = result["explanation"]["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|target| target["rule"]["id"].as_str().unwrap_or_default().to_owned())
            .collect();
        rules.sort();
        rules
    }

    fn plan_id(outcome: &Outcome) -> String {
        outcome.result()["explanation"]["plan"]["plan_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no plan: {}", outcome.stdout))
            .to_owned()
    }

    #[test]
    fn a_preset_of_a_build_refuses_each_proposed_rule_before_a_directory_is_read() {
        let world = World::new(None);
        world.node_project("app");
        let outcome = world.preset("low-regret", &[]);
        assert_eq!(
            outcome.status,
            ExitStatus::Unavailable,
            "{}",
            outcome.stdout
        );
        assert_eq!(outcome.error_code(), "rule_mode_not_validated");
        assert!(world.home.join("Code/app/node_modules").exists());
        // No rule and no preset.
        let none = json(&world.environment, &["clean", "plan", "--mode", "evict"]);
        assert_eq!(none.status, ExitStatus::Usage, "{}", none.stdout);
        assert_eq!(none.error_code(), "rule_required");
        // The target needs a preset with no rule.
        let root: String = world.root();
        let with_rule = world.plan(&["--root", &root, "--until-available", "1GiB"]);
        assert_eq!(with_rule.error_code(), "option_not_accepted");
        let unknown = world.preset("everything", &[]);
        assert_eq!(unknown.error_code(), "unknown_profile");
    }

    #[test]
    fn one_plan_has_the_targets_of_two_rules_and_each_class_of_the_preset() {
        let world = World::manual();
        let app: PathBuf = world.node_project("app");
        world.deno_cache();
        let outcome = world.preset("rebuildable", &["--include-clear"]);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        // The project unit (quiet) and the emitted code (rebuild); the
        // remote modules are a download, which the preset does not select.
        assert_eq!(
            rules_of_targets(&result),
            ["deno.gen", "project.dependency-directory"]
        );
        let profile = &result["discovery"]["profile"];
        assert_eq!(profile["name"], "rebuildable");
        assert_eq!(profile["candidates"][0]["class"], "quiet", "{profile}");
        assert_eq!(profile["candidates"][1]["class"], "rebuild", "{profile}");
        assert_eq!(profile["not_in_profile"][0]["rule"], "deno.remote");
        assert_eq!(profile["not_in_profile"][0]["class"], "download");
        assert!(result["discovery"]["rule"].is_null());
        assert!(
            result["discovery"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["id"] == "deno.gen")
        );
        let applied = world.apply(&plan_id(&outcome));
        assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
        assert!(!app.join("node_modules").exists());
        assert!(!world.home.join("Library/Caches/deno/gen/file").exists());
        assert!(world.home.join("Library/Caches/deno/remote/https").exists());
        assert!(app.join("package.json").exists());
    }

    #[test]
    fn a_clear_rule_of_a_preset_needs_the_consent() {
        let world = World::manual();
        world.node_project("app");
        world.deno_cache();
        let outcome = world.preset("rebuildable", &[]);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let result: Value = outcome.result();
        assert_eq!(rules_of_targets(&result), ["project.dependency-directory"]);
        let rules = result["discovery"]["profile"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|rule| rule["rule"] == "deno.gen" && rule["result"] == "clear_not_included"),
            "{rules:?}"
        );
        assert!(world.home.join("Library/Caches/deno/gen/file").exists());
    }

    #[test]
    fn a_changed_target_skips_only_its_step_and_a_new_revision_refuses_the_plan() {
        let world = World::manual();
        let app: PathBuf = world.node_project("app");
        world.deno_cache();
        // A new revision after the plan: the plan is stale and nothing is
        // removed.
        let stale = world.preset("rebuildable", &["--include-clear"]);
        let revision: String = world.revision.borrow().clone();
        world.activate_over("schema_version = 1\n# a new revision\n", &revision);
        let refused = world.apply(&plan_id(&stale));
        assert_eq!(
            refused.error_code(),
            "policy_revision_changed",
            "{}",
            refused.stdout
        );
        assert!(app.join("node_modules").exists());
        assert!(world.home.join("Library/Caches/deno/gen/file").exists());
        // A target of one rule that is replaced after the plan is skipped;
        // the target of the other rule is removed.
        let fresh = world.preset("rebuildable", &["--include-clear"]);
        let gen_unit: PathBuf = world.home.join("Library/Caches/deno/gen/file");
        std::fs::remove_dir_all(&gen_unit).unwrap();
        world.write("Library/Caches/deno/gen/file/b.js", b"new");
        let applied = world.apply(&plan_id(&fresh));
        assert!(!app.join("node_modules").exists(), "{}", applied.stdout);
        assert!(gen_unit.join("b.js").exists(), "{}", applied.stdout);
    }

    #[test]
    fn a_target_of_available_capacity_stops_the_selection_in_the_order_of_regret() {
        use svalnir_core::quantity::Bytes;

        let world = World::manual();
        world.node_project("app");
        world.deno_cache();
        let volume = svalnir_agent::platform::volume::volume_at(&world.home)
            .unwrap()
            .identity
            .volume_id;
        let mut environment = world.environment.clone();
        environment.seams.test.available_capacity = Some((Bytes::new(1_000_000), volume));
        let world = World {
            environment,
            ..world
        };
        // One byte more than now: the first candidate in the order of
        // regret (the quiet project) reaches it.
        let near = world.preset(
            "rebuildable",
            &["--include-clear", "--until-available", "1000001B"],
        );
        assert_eq!(near.status, ExitStatus::Success, "{}", near.stdout);
        let result: Value = near.result();
        assert_eq!(rules_of_targets(&result), ["project.dependency-directory"]);
        let target = &result["discovery"]["profile"]["target"];
        assert_eq!(target["reached"], true, "{target}");
        assert_eq!(target["needed"], "1");
        assert_eq!(
            result["discovery"]["profile"]["beyond_target"][0]["rule"],
            "deno.gen"
        );
        // A target that the candidates cannot reach: each candidate, and
        // the note says so.
        let far = world.preset(
            "rebuildable",
            &["--include-clear", "--until-available", "1TiB"],
        );
        let result: Value = far.result();
        assert_eq!(
            rules_of_targets(&result),
            ["deno.gen", "project.dependency-directory"]
        );
        assert_eq!(result["discovery"]["profile"]["target"]["reached"], false);
        assert!(
            result["note"].as_str().unwrap().contains("do not reach"),
            "{result}"
        );
        // A target that the available capacity reaches now: no plan.
        let done = world.preset(
            "rebuildable",
            &["--include-clear", "--until-available", "1000B"],
        );
        assert_eq!(done.status, ExitStatus::Success, "{}", done.stdout);
        let result: Value = done.result();
        assert!(result["explanation"]["plan"].is_null(), "{result}");
        // No reading of the capacity: no plan.
        let mut unreadable = world.environment.clone();
        unreadable.seams.test.available_capacity = None;
        let root: String = world.root();
        let outcome = json(
            &unreadable,
            &[
                "clean",
                "plan",
                "--mode",
                "evict",
                "--profile",
                "rebuildable",
                "--root",
                &root,
                "--no-mise",
                "--until-available",
                "1TiB",
            ],
        );
        assert_eq!(outcome.error_code(), "capacity_unavailable");
    }

    #[test]
    fn a_project_option_with_a_preset_that_has_no_project_rule_is_refused() {
        let world = World::manual();
        world.node_project("app");
        let outcome = world.preset("developer", &[]);
        assert_eq!(
            outcome.error_code(),
            "option_not_accepted",
            "{}",
            outcome.stdout
        );
        assert!(world.home.join("Code/app/node_modules").exists());
    }

    #[test]
    fn the_unexplained_report_lists_an_ignored_directory_that_no_layout_claims() {
        let world = World::new(None);
        let app: PathBuf = world.node_project("app");
        world.write("Code/app/.gitignore", b"node_modules/\n.tool-output/\n");
        world.write("Code/app/.tool-output/blob.bin", &vec![1_u8; 64 * 1024]);
        let root: String = world.root();
        let outcome = json(
            &world.environment,
            &[
                "clean",
                "inspect",
                "--rule",
                RULE,
                "--root",
                &root,
                "--no-mise",
                "--unexplained",
                "--min-size",
                "16KiB",
            ],
        );
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let report = &outcome.result()["unexplained"];
        assert_eq!(report["repositories"], 1, "{report}");
        let directories = report["directories"].as_array().unwrap();
        assert_eq!(directories.len(), 1, "{report}");
        assert_eq!(
            directories[0]["path"],
            text(&app.join(".tool-output")),
            "{report}"
        );
        assert!(
            directories[0]["markers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|marker| marker == "package.json")
        );
        // The option needs the project rule.
        let other = json(
            &world.environment,
            &[
                "clean",
                "inspect",
                "--rule",
                "cargo.registry-cache",
                "--unexplained",
            ],
        );
        assert_eq!(other.error_code(), "option_not_accepted");
    }

    #[test]
    fn suggest_roots_lists_the_marked_usual_folders_only() {
        let world = World::new(None);
        world.write("Projects/web/package.json", b"{}");
        world.write("Developer/tool/Cargo.toml", b"");
        world.write("Sites/notes/readme.txt", b"x");
        let outcome = json(&world.environment, &["clean", "inspect", "--suggest-roots"]);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let names: Vec<String> = outcome.result()["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|root| root["relative"].as_str().unwrap().to_owned())
            .collect();
        assert!(names.contains(&"Projects".to_owned()), "{names:?}");
        assert!(names.contains(&"Developer".to_owned()), "{names:?}");
        assert!(!names.contains(&"Sites".to_owned()), "{names:?}");
        let refused = json(
            &world.environment,
            &["clean", "inspect", "--suggest-roots", "--no-mise"],
        );
        assert_eq!(refused.error_code(), "option_not_accepted");
    }
}

/// `EXE-05`: a `node_modules` unit whose file is a hard link of a file in a
/// store outside the unit (the layout `node-modules` has the `shared`
/// policy) is planned and removed by a manual eviction through the
/// coordinator. The store keeps the content with one link less, and the
/// removed bytes have nothing of that file.
#[test]
fn a_shared_unit_linked_from_a_store_is_removed_and_the_store_keeps_the_file() {
    let world = World::manual();
    let project: PathBuf = world.node_project("app");
    world.write("Library/pnpm/store/pkg.bin", &[9_u8; 16_384]);
    let stored: PathBuf = world.home.join("Library/pnpm/store/pkg.bin");
    let linked: PathBuf = project.join("node_modules/left-pad/pkg.bin");
    std::fs::hard_link(&stored, &linked).unwrap();
    assert_eq!(link_count(&stored), 2);
    let (plan_id, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&project.join("node_modules"))],
        "{result}"
    );
    // The plan gives the bytes of the store file apart from the estimate.
    let allocated: u64 = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&stored).unwrap().blocks() * 512
    };
    assert_eq!(
        result["discovery"]["linked_outside_bytes"],
        allocated.to_string(),
        "{result}"
    );
    let applied = world.apply(&plan_id);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    assert!(!project.join("node_modules").exists());
    assert_eq!(std::fs::read(&stored).unwrap(), vec![9_u8; 16_384]);
    assert_eq!(link_count(&stored), 1);
    let operation: Value = applied.result()["operation"].clone();
    let removed: u64 = operation["work"]["removed_allocated_bytes"]
        .as_str()
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| panic!("{operation}"));
    assert!(removed < allocated, "{operation}");
}

#[test]
fn projects_view_gives_one_row_for_each_repository() {
    let world = World::manual();
    world.node_project("one");
    world.node_project("two");
    let root: String = world.root();
    let outcome = json(
        &world.environment,
        &[
            "clean",
            "inspect",
            "--projects",
            "--root",
            &root,
            "--no-mise",
        ],
    );
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    let rows = result["projects"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{result}");
    for (row, name) in rows.iter().zip(["one", "two"]) {
        assert!(
            row["project"]
                .as_str()
                .unwrap()
                .ends_with(&format!("Code/{name}")),
            "{row}"
        );
        assert_eq!(row["repository"], row["project"], "{row}");
        assert_eq!(row["units"], 1, "{row}");
        assert!(row["unit_bytes"].as_u64().unwrap() > 0, "{row}");
        assert_eq!(row["checkouts"], serde_json::json!([]), "{row}");
    }
    assert_eq!(result["truncated"], false);
}

#[test]
fn python_outputs_are_removed_measured_and_rebuilt_from_the_same_sources() {
    let world = World::manual();
    let project = world.home.join("Code/python");
    let source = b"def answer():\n    return 42\n";
    world.write("Code/python/example.py", source);
    world.write("Code/python/pyproject.toml", b"[project]\nname = 'trial'\n");
    world.write("Code/python/.gitignore", b"/__pycache__/\n/.venv/\n");
    world.repository("Code/python");
    let bytecode = project.join("__pycache__");
    let venv = project.join(".venv");
    let regenerate = || {
        for args in [
            &["-I", "-S", "-m", "py_compile", "example.py"][..],
            &["-I", "-S", "-m", "venv", "--without-pip", ".venv"][..],
        ] {
            let output = Command::new("/usr/bin/python3")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &world.home)
                .env("TMPDIR", &world.home)
                .current_dir(&project)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        assert!(venv.join("pyvenv.cfg").is_file());
        assert!(venv.join("bin/python3").is_file());
        assert!(bytecode.read_dir().unwrap().any(|entry| {
            let path = entry.unwrap().path();
            path.extension().is_some_and(|ext| ext == "pyc") && path.metadata().unwrap().len() > 0
        }));
    };
    regenerate();
    let (plan, result) = world.planned();
    assert_eq!(
        target_paths(&result),
        [text(&venv), text(&bytecode)],
        "{result}"
    );
    let applied = world.apply(&plan);
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    let operation = &applied.result()["operation"];
    assert_eq!(operation["state"], "Completed", "{operation}");
    assert_eq!(operation["effects"]["permanently_removed"], 2);
    assert_eq!(operation["effects"]["moved_to_trash"], 0);
    let effects = operation["resource_effects"].as_array().unwrap();
    let [capacity, work] = effects.as_slice() else {
        panic!("{effects:?}")
    };
    assert_eq!(work["resource"], "file_work");
    assert_eq!(
        work["removed_allocated_bytes"],
        operation["work"]["removed_allocated_bytes"]
    );
    assert_eq!(
        work["removed_entries"],
        operation["work"]["removed_entries"]
    );
    let check_delta = |observation: &Value| {
        assert_eq!(observation["resource"], "capacity");
        let before = &observation["before"];
        let after = &observation["after"];
        assert_eq!(before["scope"], after["scope"]);
        let bytes = |sample: &Value| sample["value"].as_str().unwrap().parse::<i128>().unwrap();
        assert_eq!(
            observation["delta"],
            (bytes(after) - bytes(before)).to_string()
        );
    };
    check_delta(capacity);
    assert_eq!(capacity["after_sample"]["state"], "pending");
    let id = operation["operation_id"].as_str().unwrap();
    let shown = json(
        &world.environment,
        &["operations", "show", "--operation", id],
    );
    let measured = &shown.result()["operation"]["resource_effects"];
    let history = json(&world.environment, &["history"]);
    let record = &history.result()["records"][0];
    assert_eq!(record["operation_id"], id);
    assert_eq!(record["resource_effects"], *measured);
    assert_eq!(measured[1], *work);
    let final_capacity = &measured[0];
    check_delta(final_capacity);
    assert_eq!(final_capacity["before"], capacity["before"]);
    assert!(matches!(
        final_capacity["after_sample"]["state"].as_str(),
        Some("settled" | "not_settled")
    ));
    assert!(final_capacity["after_sample"]["samples"].as_u64().unwrap() >= 2);
    assert!(!bytecode.exists() && !venv.exists());
    assert_eq!(std::fs::read(project.join("example.py")).unwrap(), source);
    regenerate();
}

#[test]
fn the_project_tree_rejects_a_same_length_rewrite_after_approval() {
    let world = World::manual();
    let app = world.node_project("changed");
    let file = app.join("node_modules/left-pad/index.js");
    let (plan, _) = world.planned();
    let replacement = b"module.exports = 2;\n";
    assert_eq!(std::fs::read(&file).unwrap().len(), replacement.len());
    std::fs::write(&file, replacement).unwrap();
    let applied = world.apply(&plan);
    let operation = &applied.result()["operation"];
    assert_eq!(operation["state"], "NoAction", "{operation}");
    assert_eq!(operation["target_results"][0]["dispatch"], "not_submitted");
    assert_eq!(
        operation["target_results"][0]["failure"]["code"],
        "tree_changed"
    );
    assert_eq!(std::fs::read(file).unwrap(), replacement);
}
