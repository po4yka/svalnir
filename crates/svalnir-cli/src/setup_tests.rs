//! Tests of `cli link`, `cli unlink`, `setup`, and `uninstall` in a fixture
//! home directory. No test changes a file of the developer, starts the
//! service manager, or reads a terminal.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use svalnir_agent::capability::host::LOG_DIRECTORY;
use svalnir_agent::runtime::launch_agent::{LAUNCH_AGENT_FILE_NAME, LAUNCH_AGENT_LABEL};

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

/// A service host that records its calls and keeps the service state in
/// memory. It signals nothing and changes only the temporary directory.
#[derive(Debug, Default)]
struct FakeHost {
    calls: std::sync::Mutex<Vec<String>>,
    loaded: std::sync::Mutex<bool>,
    clients: Vec<u32>,
    fail_unload: bool,
}

impl crate::seams::ServiceHost for FakeHost {
    fn agent_program(&self) -> Result<PathBuf, crate::seams::ProgramProblem> {
        Err(crate::seams::ProgramProblem::NotFound)
    }

    fn definition_exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn prepare_log_directory(&self, _path: &Path) -> Result<(), crate::seams::ServiceFailure> {
        unreachable!("uninstall prepares no log directory")
    }

    fn write_definition(
        &self,
        _path: &Path,
        _text: &str,
    ) -> Result<(), crate::seams::ServiceFailure> {
        unreachable!("uninstall writes no definition")
    }

    fn remove_definition(&self, path: &Path) -> Result<(), crate::seams::ServiceFailure> {
        self.calls
            .lock()
            .unwrap()
            .push("remove_definition".to_owned());
        drop(std::fs::remove_file(path));
        Ok(())
    }

    fn load(&self, _uid: u32, _path: &Path) -> Result<(), crate::seams::ServiceFailure> {
        unreachable!("uninstall loads nothing")
    }

    fn unload(&self, _uid: u32, label: &str) -> Result<(), crate::seams::ServiceFailure> {
        self.calls.lock().unwrap().push(format!("unload {label}"));
        if self.fail_unload {
            return Err(crate::seams::ServiceFailure {
                step: "unload",
                detail: "the service manager did not unload the service (status 5)".to_owned(),
            });
        }
        *self.loaded.lock().unwrap() = false;
        Ok(())
    }

    fn is_loaded(&self, _uid: u32, _label: &str) -> Result<bool, crate::seams::ServiceFailure> {
        Ok(*self.loaded.lock().unwrap())
    }

    fn pause(&self, _interval: std::time::Duration) {}

    fn client_processes(&self, _uid: u32) -> Result<Vec<u32>, crate::seams::ServiceFailure> {
        Ok(self.clients.clone())
    }

    fn remove_directory(&self, path: &Path) -> Result<(), crate::seams::ServiceFailure> {
        self.calls.lock().unwrap().push(format!(
            "remove_directory {}",
            path.file_name().unwrap().to_string_lossy()
        ));
        crate::seams::removed_directory(
            path,
            std::os::unix::fs::MetadataExt::uid(&path.parent().unwrap().metadata().unwrap()),
        )
        .map_err(|detail| crate::seams::ServiceFailure {
            step: "remove_directory",
            detail,
        })
    }
}

/// An installed fixture: a definition file, a loaded service, the link of
/// `cli link`, a state directory with a journal file, and a log directory.
fn installed(host: FakeHost) -> (Environment, TempDirectory, std::sync::Arc<FakeHost>) {
    let (mut environment, directory) = environment();
    with_bundle(&mut environment, &directory);
    let home: PathBuf = environment.home.clone().unwrap();
    let definition = home
        .join("Library/LaunchAgents")
        .join(LAUNCH_AGENT_FILE_NAME);
    std::fs::create_dir_all(definition.parent().unwrap()).unwrap();
    std::fs::write(&definition, b"<plist/>").unwrap();
    *host.loaded.lock().unwrap() = true;
    let host = std::sync::Arc::new(host);
    environment.seams.test.service_host =
        Some(std::sync::Arc::clone(&host) as std::sync::Arc<dyn crate::seams::ServiceHost>);
    assert_eq!(
        run(&environment, &["cli", "link"]).status,
        ExitStatus::Success
    );
    let state = directory.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(state.join("config.toml"), b"schema_version = 1\n").unwrap();
    std::fs::create_dir_all(home.join(LOG_DIRECTORY)).unwrap();
    std::fs::write(home.join(LOG_DIRECTORY).join("agent.log"), b"log").unwrap();
    (environment, directory, host)
}

fn part<'a>(result: &'a Value, name: &str) -> &'a Value {
    result["parts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|part| part["part"] == name)
        .unwrap()
}

#[test]
fn uninstall_removes_each_part_and_keeps_the_state_by_default() {
    let (environment, directory, host) = installed(FakeHost::default());
    let home: PathBuf = environment.home.clone().unwrap();
    // No terminal and no `--yes`: nothing changes.
    let refused = run(&environment, &["--format", "json", "uninstall"]);
    assert_eq!(refused.error_code(), "approval_required");
    assert!(host.calls.lock().unwrap().is_empty());

    let outcome = run(&environment, &["--format", "json", "uninstall", "--yes"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(part(&result, "launch_agent")["before"], "present");
    assert_eq!(part(&result, "launch_agent")["action"], "removed");
    assert_eq!(part(&result, "launch_agent")["after"], "absent");
    assert_eq!(part(&result, "cli_link")["action"], "removed");
    assert_eq!(part(&result, "cli_link")["after"], "absent");
    assert_eq!(part(&result, "status_item")["after"], "absent");
    assert_eq!(
        part(&result, "privileged_helper")["after"],
        "not_in_this_build"
    );
    assert_eq!(part(&result, "state_directory")["action"], "kept");
    assert_eq!(part(&result, "state_directory")["after"], "present");
    assert_eq!(part(&result, "log_directory")["after"], "present");
    assert_eq!(
        result["remaining"],
        serde_json::json!(["state_directory", "log_directory"])
    );
    assert_eq!(
        *host.calls.lock().unwrap(),
        [
            format!("unload {LAUNCH_AGENT_LABEL}").as_str(),
            "remove_definition"
        ]
    );
    assert!(link_of(&home).symlink_metadata().is_err());
    assert!(directory.path().join("state/config.toml").exists());
    assert!(home.join(LOG_DIRECTORY).join("agent.log").exists());

    // A second run is idempotent: nothing to remove, no question, no call.
    host.calls.lock().unwrap().clear();
    let again = run(&environment, &["--format", "json", "uninstall"]);
    assert_eq!(again.status, ExitStatus::Success, "{}", again.stdout);
    assert_eq!(part(&again.result(), "launch_agent")["action"], "none");
    assert!(host.calls.lock().unwrap().is_empty());
}

#[test]
fn uninstall_reports_a_part_that_stays() {
    let (environment, _directory, _host) = installed(FakeHost {
        clients: vec![4242],
        fail_unload: true,
        ..FakeHost::default()
    });
    let home: PathBuf = environment.home.clone().unwrap();
    // A file at the path of the link that the command did not make.
    std::fs::remove_file(link_of(&home)).unwrap();
    std::fs::write(link_of(&home), b"a different program").unwrap();

    let outcome = run(&environment, &["--format", "json", "uninstall", "--yes"]);
    assert_eq!(outcome.status, ExitStatus::Partial, "{}", outcome.stdout);
    let result = outcome.result();
    assert_eq!(part(&result, "launch_agent")["action"], "failed");
    assert_eq!(part(&result, "launch_agent")["after"], "present");
    assert_eq!(part(&result, "status_item")["action"], "stays");
    assert!(
        part(&result, "status_item")["detail"]
            .as_str()
            .unwrap()
            .contains("4242")
    );
    assert_eq!(part(&result, "cli_link")["action"], "stays");
    assert_eq!(
        std::fs::read(link_of(&home)).unwrap(),
        b"a different program"
    );
    let remaining = result["remaining"].as_array().unwrap();
    for name in ["launch_agent", "status_item", "cli_link"] {
        assert!(remaining.iter().any(|part| part == name), "{result}");
    }
}

#[test]
fn the_state_directory_needs_the_option_and_an_answer_on_a_terminal() {
    // `--remove-state --yes` with no terminal keeps the state.
    let (environment, directory, host) = installed(FakeHost::default());
    let kept = run(
        &environment,
        &["--format", "json", "uninstall", "--yes", "--remove-state"],
    );
    assert_eq!(kept.status, ExitStatus::Success, "{}", kept.stdout);
    assert_eq!(part(&kept.result(), "state_directory")["action"], "kept");
    assert!(directory.path().join("state/config.toml").exists());
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.starts_with("remove_directory"))
    );

    // A refusal of the second question keeps it.
    let (mut environment, directory, _host) = installed(FakeHost::default());
    answers(&mut environment, &["y", "n"]);
    let declined = run(
        &environment,
        &["--format", "json", "uninstall", "--remove-state"],
    );
    assert_eq!(
        part(&declined.result(), "state_directory")["action"],
        "kept"
    );
    assert!(
        declined.stderr.contains("journal is lost"),
        "{}",
        declined.stderr
    );
    assert!(directory.path().join("state").exists());

    // Two approvals remove the state directory and the log directory.
    let (mut environment, directory, host) = installed(FakeHost::default());
    let home: PathBuf = environment.home.clone().unwrap();
    answers(&mut environment, &["y", "y"]);
    let removed = run(
        &environment,
        &["--format", "json", "uninstall", "--remove-state"],
    );
    assert_eq!(removed.status, ExitStatus::Success, "{}", removed.stdout);
    let result = removed.result();
    assert_eq!(part(&result, "state_directory")["action"], "removed");
    assert_eq!(part(&result, "state_directory")["after"], "absent");
    assert_eq!(part(&result, "log_directory")["after"], "absent");
    assert_eq!(result["remaining"], serde_json::json!([]));
    assert!(!directory.path().join("state").exists());
    assert!(!home.join(LOG_DIRECTORY).exists());
    assert!(
        host.calls
            .lock()
            .unwrap()
            .contains(&"remove_directory state".to_owned())
    );
}

#[test]
fn the_state_stays_while_a_client_runs_or_when_it_is_not_private() {
    // A running GPUI client can write the state directory again.
    let (mut environment, directory, host) = installed(FakeHost {
        clients: vec![4242],
        ..FakeHost::default()
    });
    answers(&mut environment, &["y", "y"]);
    let outcome = run(
        &environment,
        &["--format", "json", "uninstall", "--remove-state"],
    );
    let state = part(&outcome.result(), "state_directory").clone();
    assert_eq!(state["action"], "kept", "{state}");
    assert!(state["detail"].as_str().unwrap().contains("GPUI client"));
    assert!(directory.path().join("state").exists());
    assert!(
        !host
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.starts_with("remove_directory"))
    );

    // A state directory that the group can read is not a state directory
    // that the command removes, for example a wrong `SVALNIR_STATE_DIR`.
    let (mut environment, directory, _host) = installed(FakeHost::default());
    std::fs::set_permissions(
        directory.path().join("state"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    answers(&mut environment, &["y", "y"]);
    let outcome = run(
        &environment,
        &["--format", "json", "uninstall", "--remove-state"],
    );
    let state = part(&outcome.result(), "state_directory").clone();
    assert_eq!(state["action"], "kept", "{state}");
    assert!(state["detail"].as_str().unwrap().contains("private"));
    assert!(directory.path().join("state/config.toml").exists());
}
