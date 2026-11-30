//! Tests of `cli link`, `cli unlink`, and `setup` in a fixture
//! home directory. No test changes a file of the developer, starts the
//! service manager, or reads a terminal.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::{TempDirectory, environment, request_id};

pub(crate) struct Outcome {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: String,
    /// The standard error stream: the questions of a confirmation.
    pub(crate) stderr: String,
}

impl Outcome {
    pub(crate) fn envelope(&self) -> Value {
        assert_eq!(self.stdout.lines().count(), 1, "{}", self.stdout);
        serde_json::from_str(&self.stdout).unwrap()
    }

    pub(crate) fn result(&self) -> Value {
        self.envelope()["result"].clone()
    }

    pub(crate) fn error_code(&self) -> String {
        self.envelope()["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

pub(crate) fn run(environment: &Environment, arguments: &[&str]) -> Outcome {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let status = run_in(
        std::iter::once("svalnir").chain(arguments.iter().copied()),
        request_id(),
        environment,
        &mut stdout,
        &mut stderr,
    );
    Outcome {
        status,
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    }
}

/// A fixture application bundle with the `svalnir` executable in the
/// temporary directory. The environment names it as the executable of the
/// process.
fn with_bundle(environment: &mut Environment, directory: &TempDirectory) -> PathBuf {
    let macos: PathBuf = directory.path().join("Svalnir.app/Contents/MacOS");
    std::fs::create_dir_all(&macos).unwrap();
    std::fs::set_permissions(&macos, std::fs::Permissions::from_mode(0o755)).unwrap();
    let program: PathBuf = macos.join("svalnir");
    std::fs::write(&program, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    environment.seams.test.own_executable = Some(program.clone());
    program
}

fn link_of(home: &Path) -> PathBuf {
    home.join(".local/bin/svalnir")
}

#[test]
fn cli_link_makes_the_link_and_reports_the_search_path() {
    let (mut environment, directory) = environment();
    let program: PathBuf = with_bundle(&mut environment, &directory);
    let home: PathBuf = environment.home.clone().unwrap();

    let made = run(&environment, &["--format", "json", "cli", "link"]);
    assert_eq!(made.status, ExitStatus::Success, "{}", made.stdout);
    // The JSON result has no line on the standard error stream.
    assert!(made.stderr.is_empty(), "{}", made.stderr);
    let result = made.result();
    assert_eq!(result["state"], "made");
    assert_eq!(result["in_application_bundle"], true);
    assert_eq!(result["directory_on_path"], false);
    assert!(
        result["note"].as_str().unwrap().contains("not in `PATH`"),
        "{result}"
    );
    assert_eq!(std::fs::read_link(link_of(&home)).unwrap(), program);
    // The command makes no state directory.
    assert!(!directory.path().join("state").exists());

    // With the directory in `PATH`, a second make keeps the link.
    environment.search_path = Some(home.join(".local/bin").into_os_string());
    let again = run(&environment, &["--format", "json", "cli", "link"]);
    assert_eq!(again.result()["state"], "already_linked");
    assert_eq!(again.result()["directory_on_path"], true);
    assert_eq!(std::fs::read_link(link_of(&home)).unwrap(), program);
}

#[test]
fn cli_link_refuses_a_foreign_file_with_a_stable_reason() {
    let (mut environment, directory) = environment();
    with_bundle(&mut environment, &directory);
    let home: PathBuf = environment.home.clone().unwrap();
    let link: PathBuf = link_of(&home);
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::fs::write(&link, b"a different program").unwrap();

    let refused = run(&environment, &["--format", "json", "cli", "link"]);
    assert_eq!(
        refused.status,
        ExitStatus::Unavailable,
        "{}",
        refused.stdout
    );
    assert_eq!(refused.error_code(), "link_path_occupied");
    assert_eq!(std::fs::read(&link).unwrap(), b"a different program");

    // The removal keeps the file too.
    let kept = run(&environment, &["--format", "json", "cli", "unlink"]);
    assert_eq!(kept.error_code(), "link_not_made_by_svalnir");
    assert_eq!(std::fs::read(&link).unwrap(), b"a different program");
}

#[test]
fn cli_unlink_removes_only_the_link_to_the_executable() {
    let (mut environment, directory) = environment();
    let program: PathBuf = with_bundle(&mut environment, &directory);
    let home: PathBuf = environment.home.clone().unwrap();
    let link: PathBuf = link_of(&home);

    let absent = run(&environment, &["--format", "json", "cli", "unlink"]);
    assert_eq!(absent.status, ExitStatus::Success, "{}", absent.stdout);
    assert_eq!(absent.result()["state"], "absent");

    // A link to a different executable stays.
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/usr/bin/true", &link).unwrap();
    let foreign = run(&environment, &["--format", "json", "cli", "unlink"]);
    assert_eq!(foreign.error_code(), "link_not_made_by_svalnir");
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("/usr/bin/true")
    );
    std::fs::remove_file(&link).unwrap();

    run(&environment, &["cli", "link"]);
    let removed = run(&environment, &["--format", "json", "cli", "unlink"]);
    assert_eq!(removed.result()["state"], "removed");
    assert!(link.symlink_metadata().is_err());
    assert!(program.is_file());
}

#[test]
fn cli_link_with_no_executable_or_a_different_home_changes_nothing() {
    let (mut environment, _directory) = environment();
    let home: PathBuf = environment.home.clone().unwrap();
    let missing = run(&environment, &["--format", "json", "cli", "link"]);
    assert_eq!(missing.error_code(), "cli_executable_not_found");
    assert!(!home.join(".local").exists());

    // A `HOME` that is not the home directory of the account record.
    environment.seams.test.account_home = Some(PathBuf::from("/nonexistent-home"));
    let mismatch = run(&environment, &["--format", "json", "cli", "link"]);
    assert_eq!(
        mismatch.status,
        ExitStatus::Unavailable,
        "{}",
        mismatch.stdout
    );
    assert!(
        mismatch.error_code().starts_with("home_"),
        "{}",
        mismatch.stdout
    );
    assert!(!home.join(".local").exists());
}

/// The answers of an interactive user, in order.
fn answers(environment: &mut Environment, answers: &[&str]) {
    environment.seams.test.answers = Some(std::sync::Arc::new(std::sync::Mutex::new(
        answers.iter().map(|answer| (*answer).to_owned()).collect(),
    )));
}

/// A fixture home with two folders of the list and one other folder.
fn project_home(environment: &Environment) -> PathBuf {
    let home: PathBuf = environment.home.clone().unwrap();
    for name in ["Developer", "Projects", "Music"] {
        std::fs::create_dir(home.join(name)).unwrap();
    }
    home
}

#[test]
fn setup_with_no_terminal_prints_the_proposal_and_writes_nothing() {
    let (environment, directory) = environment();
    project_home(&environment);
    let outcome = run(&environment, &["--format", "json", "setup"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(
        result["project_folders"],
        serde_json::json!(["Developer", "Projects"])
    );
    assert_eq!(
        result["search_roots"]["proposed"],
        serde_json::json!(["Developer", "Projects"])
    );
    assert_eq!(result["outcome"], "not_interactive");
    assert_eq!(result["enabled"], serde_json::json!([]));
    assert_eq!(result["agent_install_command"], "svalnir agent install");
    let proposal: &str = result["proposal"].as_str().unwrap();
    assert!(proposal.contains("search_roots"), "{proposal}");
    let ids: Vec<&str> = result["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "privacy.full_disk_access",
            "agent.notifications",
            "service.background_agent"
        ]
    );
    // Nothing was written: no state directory and no journal.
    assert!(!directory.path().join("state").exists());
}

#[test]
fn setup_writes_nothing_on_a_refusal() {
    let (mut environment, directory) = environment();
    project_home(&environment);
    answers(&mut environment, &["n"]);
    let outcome = run(&environment, &["--format", "json", "setup"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    assert_eq!(outcome.result()["outcome"], "declined");
    // The steps and the question went to the terminal.
    assert!(
        outcome.stderr.contains("2. Project folders"),
        "{}",
        outcome.stderr
    );
    assert!(outcome.stderr.contains("[y/N]"), "{}", outcome.stderr);
    assert!(!directory.path().join("state").exists());
}

#[test]
fn setup_writes_one_validated_revision_on_an_approval() {
    let (mut environment, _directory) = environment();
    project_home(&environment);
    answers(&mut environment, &["y"]);
    let outcome = run(&environment, &["--format", "json", "setup"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(result["outcome"], "activated", "{}", outcome.stdout);
    let revision: String = result["activated_revision"].as_str().unwrap().to_owned();

    let effective = run(
        &environment,
        &["--format", "json", "config", "show", "--effective"],
    );
    assert_eq!(
        effective.status,
        ExitStatus::Success,
        "{}",
        effective.stdout
    );
    let shown: String = effective.stdout.clone();
    assert!(shown.contains(&revision), "{shown}");
    assert!(
        shown.contains("Developer") && shown.contains("Projects"),
        "{shown}"
    );

    // No guard is enabled.
    let status = run(&environment, &["--format", "json", "agent", "status"]);
    let guards = &status.result()["authority"]["guards"];
    for guard in guards.as_array().unwrap() {
        assert!(guard["grant"].is_null(), "{guard}");
    }

    // A second run has nothing to propose and asks nothing.
    answers(&mut environment, &[]);
    let again = run(&environment, &["--format", "json", "setup"]);
    assert_eq!(again.result()["outcome"], "not_needed");
    assert_eq!(
        again.result()["search_roots"]["in_effect"],
        serde_json::json!(["Developer", "Projects"])
    );
    assert_eq!(again.result()["revision_in_effect"], revision.as_str());
}

#[test]
fn setup_with_no_project_folder_proposes_nothing() {
    let (mut environment, directory) = environment();
    answers(&mut environment, &["y"]);
    let outcome = run(&environment, &["--format", "json", "setup"]);
    assert_eq!(outcome.result()["outcome"], "not_needed");
    assert!(outcome.result()["proposal"].is_null());
    assert!(!directory.path().join("state").exists());
}

#[test]
fn setup_compares_search_roots_with_no_regard_to_case() {
    let (mut environment, _directory) = environment();
    project_home(&environment);
    // The revision in effect has `developer` in lower case.
    let config = environment.home.clone().unwrap().join("in-effect.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[cleanup.projects]\nsearch_roots = [\"developer\"]\n",
    )
    .unwrap();
    let applied = run(
        &environment,
        &[
            "--format",
            "json",
            "config",
            "apply",
            "--config",
            config.to_str().unwrap(),
            "--expected-revision",
            "none",
        ],
    );
    assert_eq!(applied.status, ExitStatus::Success, "{}", applied.stdout);
    answers(&mut environment, &["n"]);
    let outcome = run(&environment, &["--format", "json", "setup"]);
    let result = outcome.result();
    assert!(result["problem"].is_null(), "{result}");
    assert_eq!(
        result["search_roots"]["proposed"],
        serde_json::json!(["Projects"])
    );
}
