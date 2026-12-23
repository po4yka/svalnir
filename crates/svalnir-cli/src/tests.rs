use clap::CommandFactory;
use serde_json::Value;

use crate::cli::Cli;
use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::{TempDirectory, environment, request_id};

struct Outcome {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Outcome {
    fn envelope(&self) -> Value {
        assert_eq!(self.stdout.lines().count(), 1, "{}", self.stdout);
        serde_json::from_str(&self.stdout).unwrap()
    }
}

fn run_with(environment: &Environment, arguments: &[&str]) -> Outcome {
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

/// Runs one invocation in a new temporary environment.
fn svalnir(arguments: &[&str]) -> Outcome {
    let (environment, _directory) = environment();
    run_with(&environment, arguments)
}

fn fixture(name: &str) -> String {
    format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Whether the state directory of the environment exists.
fn state_directory_exists(directory: &TempDirectory) -> bool {
    directory.path().join("state").exists()
}

#[test]
fn command_definition_is_valid() {
    Cli::command().debug_assert();
}

/// Queries and refused requests on a state directory that does not exist:
/// the arguments, the exit status, and the error code. `None` is a result.
const EMPTY_STATE_COMMANDS: &[(&[&str], u8, Option<&str>)] = &[
    (
        &[
            "clean",
            "plan",
            "--scan",
            "SCAN_ID",
            "--profile",
            "everything",
            "--mode",
            "trash",
        ],
        2,
        Some("unknown_profile"),
    ),
    (
        &["clean", "plan", "--mode", "trash"],
        2,
        Some("scan_required"),
    ),
    (
        &[
            "clean",
            "plan",
            "--mode",
            "evict",
            "--rule",
            "xcode.inactive-derived-data",
            "--profile",
            "developer",
        ],
        3,
        Some("rule_mode_not_validated"),
    ),
    (
        &["clean", "plan", "--scan", "SCAN_ID", "--mode", "trash"],
        5,
        Some("scan_not_found"),
    ),
    (
        &[
            "clean", "plan", "--scan", "SCAN_ID", "--mode", "evict", "--rule", "no.rule",
        ],
        2,
        Some("unknown_rule"),
    ),
    (
        &[
            "clean",
            "plan",
            "--scan",
            "SCAN_ID",
            "--mode",
            "evict",
            "--rule",
            "svalnir.expired-temporary",
        ],
        3,
        Some("rule_mode_not_validated"),
    ),
    (
        &["clean", "show", "--plan", "PLAN_ID"],
        5,
        Some("plan_not_found"),
    ),
    (
        &["clean", "apply", "--plan", "PLAN_ID"],
        5,
        Some("plan_not_found"),
    ),
    (
        &["clean", "apply", "--plan", "PLAN_ID", "--yes", "--no-wait"],
        5,
        Some("plan_not_found"),
    ),
    (
        &["clean", "apply", "--plan", "not a plan"],
        2,
        Some("invalid_plan_id"),
    ),
    (
        &["operations", "show", "--operation", "OPERATION_ID"],
        5,
        Some("operation_not_found"),
    ),
    (
        &[
            "operations",
            "wait",
            "--operation",
            "OPERATION_ID",
            "--timeout",
            "30s",
        ],
        5,
        Some("operation_not_found"),
    ),
    (
        &["operations", "cancel", "--operation", "OPERATION_ID"],
        5,
        Some("operation_not_found"),
    ),
    (
        &["operations", "acknowledge", "--operation", "OPERATION_ID"],
        5,
        Some("operation_not_found"),
    ),
    (
        &[
            "processes",
            "stop",
            "--target",
            "TARGET_ID",
            "--grace",
            "10s",
            "--force-after-timeout",
        ],
        2,
        Some("invalid_target"),
    ),
    (
        &[
            "processes",
            "stop",
            "--target",
            "pg-1-1",
            "--grace",
            "10m",
            "--yes",
        ],
        2,
        Some("invalid_grace"),
    ),
    (
        &["processes", "stop", "--group", "app/1", "--yes"],
        2,
        Some("invalid_group"),
    ),
    // `--include-attributed` is an option of `--group` only.
    (
        &[
            "processes",
            "stop",
            "--target",
            "pg-1-1",
            "--include-attributed",
            "--yes",
        ],
        2,
        Some("invalid_arguments"),
    ),
    (&["agent", "status"], 0, None),
    (&["agent", "uninstall"], 3, Some("approval_required")),
    (
        &[
            "policy",
            "enable",
            "disk-guard",
            "--accept-permanent-eviction",
        ],
        3,
        Some("no_active_policy_revision"),
    ),
    (
        &[
            "policy",
            "rearm",
            "memory-guard",
            "--incident",
            "INCIDENT_ID",
            "--generation",
            "2",
        ],
        5,
        Some("agent_not_running"),
    ),
    (
        &[
            "policy",
            "rearm",
            "memory-guard",
            "--incident",
            "INCIDENT_ID",
            "--generation",
            "GENERATION",
        ],
        2,
        Some("invalid_generation"),
    ),
    (
        &[
            "config",
            "apply",
            "--config",
            "./config.toml",
            "--expected-revision",
            "POLICY_REVISION",
        ],
        2,
        Some("config_not_found"),
    ),
    (
        &["config", "show", "--effective"],
        3,
        Some("no_active_policy_revision"),
    ),
    (&["history", "--limit", "20"], 0, None),
];

#[test]
fn queries_and_refused_requests_make_no_state_directory() {
    for (arguments, status, code) in EMPTY_STATE_COMMANDS {
        let (environment, directory) = environment();
        let mut machine: Vec<&str> = arguments.to_vec();
        machine.extend(["--format", "json"]);
        let outcome = run_with(&environment, &machine);
        assert_eq!(
            outcome.status.code(),
            *status,
            "{arguments:?}: {} {}",
            outcome.stdout,
            outcome.stderr
        );
        let envelope = outcome.envelope();
        match code {
            Some(code) => {
                assert_eq!(envelope["error"]["code"], *code, "{arguments:?}");
                assert_eq!(envelope["kind"], "error");
                assert!(envelope["result"].is_null());
            }
            None => assert!(envelope["error"].is_null(), "{arguments:?}"),
        }
        assert!(!state_directory_exists(&directory), "{arguments:?}");
    }
}

#[test]
fn text_mode_error_goes_to_stderr_only() {
    let outcome = svalnir(&["clean", "apply", "--plan", "PLAN_ID", "--yes"]);
    assert_eq!(outcome.status.code(), 5);
    assert_eq!(outcome.stdout, "");
    assert_eq!(
        outcome.stderr,
        "error: the journal has no plan with this ID; the command made no change\n"
    );
}

#[test]
fn json_mode_error_is_one_envelope_on_stdout() {
    let outcome = svalnir(&[
        "operations",
        "show",
        "--operation",
        "operation_1",
        "--format",
        "json",
    ]);
    assert_eq!(outcome.status, ExitStatus::Conflict);
    assert_eq!(outcome.stderr, "");
    assert!(outcome.stdout.ends_with('\n'));
    assert_eq!(outcome.stdout.lines().count(), 1);
    let envelope: Value = serde_json::from_str(&outcome.stdout).unwrap();
    assert_eq!(
        envelope,
        serde_json::json!({
            "schema_version": 1,
            "request_id": "request_test",
            "kind": "error",
            "result": null,
            "error": {
                "code": "operation_not_found",
                "family": "evidence",
                "stage": "storage",
                "message": "the journal has no operation with this ID: the ID is of a different state directory, or the retention removed the record; the command made no change",
                "fields": ["operation"],
                "operation_id": "operation_1",
                "plan_id": null,
                "next_action": "refresh_observation"
            },
            "warnings": []
        })
    );
}

#[test]
fn warnings_survive_a_command_error() {
    let args = [
        "config",
        "validate",
        "--config",
        "missing.toml",
        "--timeout",
        "5s",
    ];
    let machine = svalnir(&[&args[..], &["--format", "json"]].concat());
    assert_eq!(machine.status, ExitStatus::Usage);
    let envelope = machine.envelope();
    assert_eq!(envelope["kind"], "error");
    assert_eq!(envelope["warnings"][0]["code"], "timeout_not_applied");
    let text = svalnir(&args);
    assert!(text.stderr.contains("warning: "), "{}", text.stderr);
    assert!(text.stderr.contains("error: "), "{}", text.stderr);
    assert_eq!(text.stdout, "");
}

#[test]
fn completions_print_warnings_on_stderr() {
    let outcome = svalnir(&["completions", "bash", "--timeout", "5s"]);
    assert_eq!(outcome.status, ExitStatus::Success);
    assert!(outcome.stderr.contains("timeout"), "{}", outcome.stderr);
}

#[test]
fn json_line_serializes_before_writing() {
    struct Bad;
    impl serde::Serialize for Bad {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("fails"))
        }
    }
    // The value is serialized to memory before a write, so a failure
    // leaves no partial line in the output.
    assert!(crate::commands::json_line(&Bad).is_err());
}

#[test]
fn ndjson_is_rejected_for_a_command_that_does_not_stream() {
    let outcome = svalnir(&["memory", "status", "--format", "ndjson"]);
    assert_eq!(outcome.status, ExitStatus::Usage);
    let envelope: Value = serde_json::from_str(&outcome.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "unsupported_format");
    assert_eq!(envelope["error"]["fields"], serde_json::json!(["format"]));
}

#[test]
fn incompatible_arguments_fail_before_dispatch() {
    let rejected: &[&[&str]] = &[
        &[],
        &["status", "--unknown"],
        &["scan"],
        &["clean", "apply"],
        &["clean", "plan", "--scan", "SCAN_ID", "--mode", "evict"],
        &[
            "processes",
            "stop",
            "--target",
            "TARGET_ID",
            "--force",
            "--force-after-timeout",
        ],
        &[
            "processes",
            "stop",
            "--target",
            "TARGET_ID",
            "--grace",
            "10",
        ],
        &["processes", "stop"],
        &[
            "processes",
            "stop",
            "--target",
            "pg-1-1",
            "--group",
            "app-1-1",
        ],
        &["status", "--timeout", "soon"],
        &["status", "--timeout", "0s"],
        &["agent", "pause", "--for", "0m"],
        &[
            "processes",
            "stop",
            "--target",
            "TARGET_ID",
            "--grace",
            "0s",
            "--force-after-timeout",
        ],
        &["history", "--limit", "0"],
        &["processes", "top", "--limit", "0"],
        &[
            "clean", "plan", "--scan", "SCAN_ID", "--mode", "trash", "--rule", "RULE_ID",
        ],
        &["policy", "show", "cpu-guard"],
        &["config", "apply", "--config", "./config.toml"],
        &["status", "--yes"],
        &["completions", "zsh", "--format", "json"],
        &["monitor", "--interval", "100ms"],
        &["monitor", "--interval", "2h"],
        &["monitor", "--format", "json"],
        &["processes", "top", "--sort", "name"],
        &["processes", "show", "--target", "not a target"],
        &["report", "--scan", "not a scan id"],
    ];
    for arguments in rejected {
        let outcome = svalnir(arguments);
        assert_eq!(outcome.status, ExitStatus::Usage, "{arguments:?}");
        assert!(!outcome.stderr.is_empty() || !outcome.stdout.is_empty());
    }
}

#[test]
fn rejected_arguments_in_a_machine_format_give_an_envelope() {
    for arguments in [
        &[
            "clean", "plan", "--scan", "S", "--mode", "owner", "--format", "json",
        ][..],
        &["status", "--unknown", "--format=json"],
        &["--format", "ndjson", "scan"],
    ] {
        let outcome = svalnir(arguments);
        assert_eq!(outcome.status, ExitStatus::Usage, "{arguments:?}");
        assert!(outcome.stderr.starts_with("error:"), "{arguments:?}");
        assert_eq!(outcome.stdout.lines().count(), 1, "{arguments:?}");
        let envelope: Value = serde_json::from_str(&outcome.stdout).unwrap();
        assert_eq!(envelope["kind"], "error");
        assert_eq!(envelope["error"]["code"], "invalid_arguments");
        assert_eq!(envelope["error"]["family"], "request");
    }
    let text_mode = svalnir(&["status", "--unknown"]);
    assert_eq!(text_mode.stdout, "");
    let help = svalnir(&["--help", "--format", "json"]);
    assert_eq!(help.status, ExitStatus::Success);
}

struct ClosedPipe;

impl std::io::Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn closed_pipe_is_quiet_and_keeps_the_success_status() {
    let mut stderr: Vec<u8> = Vec::new();
    let (environment, _directory) = environment();
    let status = run_in(
        ["svalnir", "license"],
        request_id(),
        &environment,
        &mut ClosedPipe,
        &mut stderr,
    );
    assert_eq!(status, ExitStatus::Success);
    assert_eq!(stderr, b"");
}

#[test]
fn evict_mode_accepts_a_rule() {
    let outcome = svalnir(&[
        "clean",
        "plan",
        "--scan",
        "SCAN_ID",
        "--mode",
        "evict",
        "--rule",
        "xcode.inactive-derived-data",
    ]);
    assert_eq!(outcome.status, ExitStatus::Unavailable);
}

#[test]
fn help_and_version_succeed_on_stdout() {
    for arguments in [&["--help"][..], &["--version"], &["clean", "--help"]] {
        let outcome = svalnir(arguments);
        assert_eq!(outcome.status, ExitStatus::Success, "{arguments:?}");
        assert!(outcome.stdout.contains("svalnir"), "{arguments:?}");
        assert_eq!(outcome.stderr, "");
    }
}

#[test]
fn completions_cover_the_command_surface() {
    for shell in ["bash", "zsh", "fish"] {
        let outcome = svalnir(&["completions", shell]);
        assert_eq!(outcome.status, ExitStatus::Success);
        assert!(outcome.stdout.contains("svalnir"));
        assert!(outcome.stdout.contains("force-after-timeout"));
        // Fish names a long option with `-l`.
        assert!(
            outcome.stdout.contains("--group") || outcome.stdout.contains("-l group"),
            "{shell}"
        );
        assert_eq!(outcome.stderr, "");
    }
}

#[test]
fn license_prints_the_notice_and_the_text() {
    let outcome = svalnir(&["license"]);
    assert_eq!(outcome.status, ExitStatus::Success);
    assert!(outcome.stdout.starts_with("Svalnir is licensed under"));
    assert!(outcome.stdout.contains("GNU GENERAL PUBLIC LICENSE"));
}

#[test]
fn license_in_json_is_a_report() {
    let outcome = svalnir(&["license", "--format", "json"]);
    assert_eq!(outcome.status, ExitStatus::Success);
    let envelope: Value = serde_json::from_str(&outcome.stdout).unwrap();
    assert_eq!(envelope["kind"], "report");
    assert_eq!(envelope["result"]["spdx_id"], "GPL-3.0-only");
    assert_eq!(envelope["error"], Value::Null);
}

/// The fields of one rule of `policy rules` (`docs/INTERFACES.md`
/// section 4).
const RULE_FIELDS: [&str; 11] = [
    "deletion_method",
    "executor",
    "family",
    "id",
    "layouts",
    "markers",
    "modes",
    "owner_operation",
    "producer",
    "revision",
    "roots",
];

#[cfg(unix)]
#[test]
fn policy_rules_prints_each_rule_declaration_in_the_contract_form() {
    let (environment, directory) = environment();
    let outcome = run_with(&environment, &["policy", "rules", "--format", "json"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stderr);
    let envelope: Value = outcome.envelope();
    assert_eq!(envelope["kind"], "report");
    assert_eq!(envelope["error"], Value::Null);
    let result: &Value = &envelope["result"];
    assert_eq!(result["schema_version"], 1);
    let rules: &Vec<Value> = result["rules"].as_array().unwrap();
    let registry = svalnir_agent::rules::ReviewedRules::new().unwrap();
    assert_eq!(
        rules.len(),
        svalnir_core::rule::RuleRegistry::rules(&registry).len()
    );
    for rule in rules {
        let mut fields: Vec<&str> = rule
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, RULE_FIELDS, "{}", rule["id"]);
        for layout in rule["layouts"].as_array().unwrap() {
            assert_eq!(layout["lifecycle"]["state"], "proposed", "{}", rule["id"]);
            assert_eq!(layout["permitted_modes"], serde_json::json!([]));
            assert!(layout["hard_links"].is_string(), "{layout}");
        }
    }
    let uv: &Value = rules.iter().find(|rule| rule["id"] == "uv.cache").unwrap();
    assert_eq!(uv["revision"], "r2");
    assert_eq!(
        uv["owner_operation"]["commands"][0]["command_line"],
        "cache prune --no-config --cache-dir ROOT"
    );
    assert_eq!(uv["owner_operation"]["commands"][0]["kind"], "prune");
    assert_eq!(
        uv["owner_operation"]["commands"][0]["bound"],
        "within_scope"
    );
    let root: &Value = &uv["roots"][0];
    assert!(root["base"].is_string(), "{root}");
    assert_eq!(root["relative"]["encoding"], "utf8", "{root}");
    let marker: &Value = uv["markers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|marker| marker["place"] == "root")
        .unwrap();
    assert_eq!(marker["layout"], "uv-cache-root");
    assert_eq!(marker["any_of"][0]["form"], "file_with_prefix");
    let worktree: &Value = rules
        .iter()
        .find(|rule| rule["id"] == "git.linked-worktree")
        .unwrap();
    assert_eq!(worktree["owner_operation"], Value::Null);
    assert_eq!(
        worktree["modes"],
        serde_json::json!(["inspection", "manual_trash"])
    );
    // The command reads no state: it makes no state directory.
    assert!(!state_directory_exists(&directory));
}

#[cfg(unix)]
#[test]
fn policy_rules_in_text_lists_each_rule_with_its_layouts_by_state() {
    let outcome = svalnir(&["policy", "rules"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stderr);
    assert!(
        outcome
            .stdout
            .starts_with("Rule declarations of this build (")
    );
    assert!(outcome.stdout.contains("\nuv.cache r2 (cache)\n"));
    assert!(
        outcome
            .stdout
            .contains("  proposed: uv-cache, uv-cache-root\n")
    );
    assert!(outcome.stdout.contains(
        "  owner command (prune, within_scope): cache prune --no-config --cache-dir ROOT\n"
    ));
    assert!(
        outcome
            .stdout
            .contains("\ngit.linked-worktree r2 (worktree)\n  modes: inspection, manual_trash\n")
    );
    assert!(outcome.stdout.trim_end().ends_with("changes nothing."));
}

#[test]
fn exit_codes_follow_the_interface_contract() {
    let codes: Vec<u8> = [
        ExitStatus::Success,
        ExitStatus::Failure,
        ExitStatus::Usage,
        ExitStatus::Unavailable,
        ExitStatus::Partial,
        ExitStatus::Conflict,
        ExitStatus::Interrupted,
    ]
    .map(ExitStatus::code)
    .to_vec();
    assert_eq!(codes, [0, 1, 2, 3, 4, 5, 130]);
}

#[test]
fn a_read_only_command_does_not_create_the_state_directory() {
    let (environment, directory) = environment();
    for arguments in [
        &["config", "show"][..],
        &["policy", "list"],
        &["policy", "show", "disk-guard"],
        &["report", "--scan", "scan_absent"],
        &["config", "validate", "--config", &fixture("valid.toml")],
    ] {
        let outcome = run_with(&environment, arguments);
        assert!(outcome.status != ExitStatus::Failure, "{arguments:?}");
        assert!(!state_directory_exists(&directory), "{arguments:?}");
    }
}

#[test]
fn a_command_that_changes_state_refuses_a_home_that_is_not_that_of_the_account() {
    let (mut environment, directory) = environment();
    let config: String = fixture("valid.toml");
    let apply: [&str; 7] = [
        "config",
        "apply",
        "--config",
        &config,
        "--expected-revision",
        "none",
        "--format=json",
    ];
    let account = directory.path().join("account");
    std::fs::create_dir(&account).unwrap();
    let missing = directory.path().join("missing");
    let cases: [(Option<std::path::PathBuf>, Option<std::path::PathBuf>, &str); 4] = [
        (environment.home.clone(), Some(account), "home_mismatch"),
        (environment.home.clone(), None, "home_account_unknown"),
        (None, environment.home.clone(), "home_not_set"),
        (Some(missing.clone()), Some(missing), "home_not_resolvable"),
    ];
    for (home, account_home, code) in cases {
        environment.home = home;
        environment.seams.test.account_home = account_home;
        let outcome = run_with(&environment, &apply);
        assert_eq!(outcome.status, ExitStatus::Unavailable, "{code}");
        let envelope = outcome.envelope();
        assert_eq!(envelope["error"]["code"], code);
        assert_eq!(envelope["error"]["family"], "native");
        // The command made no change: no state directory and no journal.
        assert!(!state_directory_exists(&directory), "{code}");
        // A read-only command still runs.
        let listed = run_with(&environment, &["policy", "list", "--format", "json"]);
        assert_eq!(listed.status, ExitStatus::Success, "{code}");
    }
}

#[test]
fn a_saved_scan_refuses_a_home_that_is_not_that_of_the_account() {
    let (mut environment, directory) = environment();
    let root = directory.path().join("tree");
    std::fs::create_dir_all(&root).unwrap();
    let account = directory.path().join("account");
    std::fs::create_dir(&account).unwrap();
    environment.seams.test.account_home = Some(account);
    let outcome = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--save", "--format", "json"],
    );
    assert_eq!(
        outcome.status,
        ExitStatus::Unavailable,
        "{}",
        outcome.stdout
    );
    assert_eq!(outcome.envelope()["error"]["code"], "home_mismatch");
    assert!(!state_directory_exists(&directory));
    // A scan with no `--save` keeps no check.
    let unsaved = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--format", "json"],
    );
    assert_eq!(unsaved.status, ExitStatus::Success, "{}", unsaved.stdout);
}

#[test]
fn a_relative_state_directory_override_is_rejected() {
    let (mut environment, _directory) = environment();
    environment.state_directory_override = Some("relative/state".into());
    let outcome = run_with(&environment, &["policy", "list", "--format", "json"]);
    assert_eq!(outcome.status, ExitStatus::Usage);
    assert_eq!(
        outcome.envelope()["error"]["code"],
        "invalid_state_directory"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end case of scan and report"
)]
fn scan_and_report_work_end_to_end_on_a_temporary_directory() {
    let (environment, directory) = environment();
    let root = directory.path().join("tree");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("one.bin"), vec![7_u8; 100_000]).unwrap();
    std::fs::write(root.join("nested/two.txt"), b"two").unwrap();

    // A scan without `--save` writes nothing. The path is relative to the
    // invocation directory.
    let unsaved = run_with(&environment, &["scan", "tree", "--format", "json"]);
    assert_eq!(unsaved.status, ExitStatus::Success, "{}", unsaved.stdout);
    let envelope = unsaved.envelope();
    assert_eq!(envelope["kind"], "snapshot");
    assert_eq!(envelope["result"]["save"], "not_requested");
    assert_eq!(envelope["result"]["scan"]["coverage"], "complete");
    assert_eq!(envelope["result"]["scan"]["totals"]["files"], "2");
    assert_eq!(envelope["result"]["scan"]["totals"]["directories"], "1");
    assert_eq!(
        envelope["result"]["scan"]["totals"]["logical_bytes"],
        "100003"
    );
    let kinds = &envelope["result"]["scan"]["kinds"];
    assert_eq!(kinds["availability"], "available");
    assert_eq!(kinds["totals"][5]["kind"], "document");
    assert_eq!(kinds["totals"][5]["files"], "1");
    assert_eq!(kinds["totals"][5]["logical_bytes"], "3");
    assert_eq!(kinds["totals"][0]["files"], "0");
    assert_eq!(
        envelope["result"]["scan"]["root"]["value"],
        root.to_str().unwrap()
    );
    assert!(!state_directory_exists(&directory));
    // With no catalog store, `report` has no storage categories and says
    // why; it creates nothing.
    let empty = run_with(&environment, &["report", "--format", "json"]);
    assert_eq!(empty.envelope()["result"]["storage"], Value::Null);
    assert_eq!(
        empty.envelope()["result"]["storage_unavailable"],
        "no_catalog_store"
    );
    assert!(!state_directory_exists(&directory));

    // `--save` creates the state directory and records the result.
    let saved = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--save", "--format", "json"],
    );
    assert_eq!(saved.status, ExitStatus::Success, "{}", saved.stdout);
    let envelope = saved.envelope();
    assert_eq!(envelope["result"]["save"], "saved");
    let scan_id: String = envelope["result"]["scan"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(directory.path().join("state/catalog.sqlite").is_file());
    #[cfg(target_os = "macos")]
    {
        let observation = &envelope["result"]["observations"]["allocated_bytes"];
        assert_eq!(observation["metric_id"], "scan.allocated_bytes");
        assert_eq!(observation["scope"]["kind"], "scan");
        assert_eq!(observation["scope"]["identity_id"], scan_id.as_str());
        // The temporary directory is on APFS, which reports the private
        // size, so the exclusive size is the private allocated size.
        let exclusive = &envelope["result"]["observations"]["exclusive_bytes"];
        let private = &envelope["result"]["scan"]["private_allocation"]["bytes"];
        assert_eq!(exclusive["kind"], "estimate");
        assert_eq!(private["availability"], "available");
        assert_eq!(exclusive["value"], private["bytes"]);
    }

    let report = run_with(
        &environment,
        &["report", "--scan", &scan_id, "--format", "json"],
    );
    assert_eq!(report.status, ExitStatus::Success, "{}", report.stdout);
    let reported = report.envelope();
    assert_eq!(reported["kind"], "report");
    assert_eq!(reported["result"]["scan"], envelope["result"]["scan"]);

    assert_newest_storage(&environment, &scan_id, &envelope["result"]["scan"]);

    let text = run_with(&environment, &["report", "--scan", &scan_id]);
    assert_eq!(text.status, ExitStatus::Success);
    assert!(
        text.stdout.starts_with(&format!("Scan {scan_id} of ")),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("one.bin"), "{}", text.stdout);
    assert!(text.stdout.contains("This is a saved record from "));
    assert!(
        text.stdout.contains("Storage categories (list version 1)"),
        "{}",
        text.stdout
    );
    assert!(
        text.stdout.contains("Personal files by kind"),
        "{}",
        text.stdout
    );
    assert_eq!(text.stderr, "");

    assert_category_sums(&envelope["result"]["scan"]);
    assert_old_version_refused(
        &environment,
        directory.path(),
        &root,
        &envelope["result"]["scan"],
    );

    let missing = run_with(
        &environment,
        &["report", "--scan", "scan_absent", "--format", "json"],
    );
    assert_eq!(missing.status, ExitStatus::Conflict);
    assert_eq!(missing.envelope()["error"]["code"], "scan_not_found");
    assert_eq!(missing.envelope()["error"]["family"], "evidence");
}

/// `report` with no `--scan` gives the storage categories of the newest
/// saved scan, `scan_id`, with its age, in JSON and in text.
fn assert_newest_storage(environment: &Environment, scan_id: &str, scanned: &Value) {
    let report = run_with(environment, &["report", "--format", "json"]);
    assert_eq!(report.status, ExitStatus::Success, "{}", report.stdout);
    let result = &report.envelope()["result"];
    assert_eq!(result["scan"], Value::Null);
    assert_eq!(result["storage_unavailable"], Value::Null);
    let storage = &result["storage"];
    assert_eq!(storage["scan_id"], scan_id);
    assert_eq!(storage["root"], scanned["root"]);
    assert_eq!(storage["categories"], scanned["categories"]);
    // The age is a canonical decimal string of nanoseconds.
    let age: &str = storage["age_ns"].as_str().unwrap();
    assert!(age.parse::<u64>().is_ok(), "{age}");
    assert!(storage["finished_at"].as_str().is_some());
    let text = run_with(environment, &["report"]);
    assert!(
        text.stdout.contains(&format!(
            "Storage categories of the saved scan {scan_id} of "
        )),
        "{}",
        text.stdout
    );
    assert!(text.stdout.contains("The files can be different now."));
}

/// Each sum of the category totals of the JSON scan `scanned` is its total.
fn assert_category_sums(scanned: &Value) {
    // Each sum of the category totals is the scan total.
    assert_eq!(scanned["categories"]["availability"], "available");
    let rows = scanned["categories"]["totals"].as_array().unwrap();
    assert_eq!(rows.len(), 12);
    for measure in ["logical_bytes", "allocated_bytes", "entries"] {
        let sum: u64 = rows
            .iter()
            .map(|row| row[measure].as_str().unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(
            sum.to_string(),
            scanned["totals"][measure].as_str().unwrap(),
            "{measure}"
        );
    }
}

/// A saved record of another schema version is refused, with no migration.
fn assert_old_version_refused(
    environment: &Environment,
    state: &std::path::Path,
    root: &std::path::Path,
    scanned: &Value,
) {
    // A saved record of another schema version is refused, with no
    // migration.
    let mut old = scanned.clone();
    old["schema_version"] = serde_json::json!(2);
    old["scan_id"] = serde_json::json!("scan_old_version");
    {
        let mut store = svalnir_agent::store::Store::open(
            &state.join("state/catalog.sqlite"),
            &svalnir_agent::store::StoreOptions::default(),
        )
        .unwrap();
        let now = svalnir_core::time::WallTime::from_unix(1_767_225_600, 0).unwrap();
        store
            .insert_scan(&svalnir_agent::store::ScanRecord {
                scan_id: svalnir_core::id::ScanId::new("scan_old_version").unwrap(),
                root: svalnir_core::file::LosslessPath::from_path(root).unwrap(),
                started_at: now,
                finished_at: now,
                result_json: old.to_string(),
            })
            .unwrap();
    }
    let refused = run_with(
        environment,
        &["report", "--scan", "scan_old_version", "--format", "json"],
    );
    assert_ne!(refused.status, ExitStatus::Success);
    assert_eq!(
        refused.envelope()["error"]["code"],
        "scan_record_unreadable",
        "{}",
        refused.stdout
    );
}

#[cfg(unix)]
#[test]
fn a_scan_with_an_unreadable_directory_is_partial_with_status_4() {
    use std::os::unix::fs::PermissionsExt as _;

    let (environment, directory) = environment();
    let root = directory.path().join("tree");
    let locked = root.join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::write(root.join("file"), b"data").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let outcome = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--format", "json"],
    );
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    // The superuser can read each directory, so the scan is then complete.
    if outcome.status == ExitStatus::Success {
        return;
    }
    assert_eq!(outcome.status, ExitStatus::Partial, "{}", outcome.stdout);
    let envelope = outcome.envelope();
    assert_eq!(envelope["kind"], "snapshot");
    assert_eq!(envelope["result"]["scan"]["coverage"], "partial");
    assert_eq!(
        envelope["result"]["scan"]["regions"][0]["cause"],
        "permission_denied"
    );
    assert_eq!(envelope["result"]["scan"]["totals"]["files"], "1");
}

#[test]
fn a_scan_takes_the_longest_duration_into_its_limits() {
    let (environment, directory) = environment();
    let root = directory.path().join("tree");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"data").unwrap();
    let outcome = run_with(
        &environment,
        &[
            "scan",
            root.to_str().unwrap(),
            "--max-duration",
            "1h",
            "--format",
            "json",
        ],
    );
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let scan = &outcome.envelope()["result"]["scan"];
    assert_eq!(scan["completion"], "finished");
    assert_eq!(scan["limits"]["max_duration"], "3600000000000");

    let unlimited = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--format", "json"],
    );
    assert_eq!(
        unlimited.envelope()["result"]["scan"]["limits"]["max_duration"],
        Value::Null
    );

    // A duration of zero is an invalid argument.
    let zero = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--max-duration", "0s"],
    );
    assert_eq!(zero.status, ExitStatus::Usage, "{}", zero.stdout);
}

#[test]
fn a_scan_takes_the_worker_count_into_its_limits() {
    let (environment, directory) = environment();
    let root = directory.path().join("tree");
    std::fs::create_dir_all(root.join("folder")).unwrap();
    for index in 0..20 {
        std::fs::write(
            root.join(format!("folder/file{index}")),
            vec![7_u8; index * 100],
        )
        .unwrap();
    }
    let scan_with = |extra: &[&str]| {
        let mut words: Vec<&str> = vec!["scan", root.to_str().unwrap(), "--format", "json"];
        words.extend_from_slice(extra);
        run_with(&environment, &words)
    };
    let one = scan_with(&["--workers", "1"]);
    assert_eq!(one.status, ExitStatus::Success, "{}", one.stdout);
    let eight = scan_with(&["--workers", "8"]);
    assert_eq!(eight.status, ExitStatus::Success, "{}", eight.stdout);
    let one = &one.envelope()["result"]["scan"];
    let eight = &eight.envelope()["result"]["scan"];
    assert_eq!(one["limits"]["workers"], 1);
    assert_eq!(eight["limits"]["workers"], 8);
    // The count changes the time of the scan, not its result.
    for part in [
        "totals",
        "entries_examined",
        "private_allocation",
        "shared_storage",
        "largest_directories",
        "regions",
    ] {
        assert!(!one[part].is_null(), "{part}: {one}");
        assert_eq!(one[part], eight[part], "{part}");
    }
    // Another process of the host can read a file between the two scans, so
    // the access times are not compared.
    let files = |scan: &Value| -> Vec<Value> {
        let mut files: Vec<Value> = scan["largest_files"].as_array().unwrap().clone();
        for file in &mut files {
            file.as_object_mut().unwrap().remove("accessed");
        }
        files
    };
    assert_eq!(files(one).len(), 20);
    assert_eq!(files(one), files(eight));

    // Without the option, a scan that the user starts uses the default.
    let default = scan_with(&[]);
    assert_eq!(
        default.envelope()["result"]["scan"]["limits"]["workers"],
        svalnir_agent::scan::user_scan_workers()
    );

    // A count outside 1 to 8 is an invalid argument.
    for count in ["0", "9"] {
        let refused = run_with(
            &environment,
            &["scan", root.to_str().unwrap(), "--workers", count],
        );
        assert_eq!(refused.status, ExitStatus::Usage, "{}", refused.stdout);
    }
}

#[test]
fn a_scan_without_full_disk_access_does_not_open_a_gated_area() {
    let (mut environment, directory) = environment();
    let home = directory.path().join("home");
    std::fs::create_dir_all(home.join("Library/Mail/V10")).unwrap();
    std::fs::write(home.join("Library/Mail/V10/message.emlx"), b"private").unwrap();
    std::fs::write(home.join("notes.txt"), b"notes").unwrap();
    // The test seam gives "not granted" by default; no test probes the host.
    let outcome = run_with(
        &environment,
        &["scan", home.to_str().unwrap(), "--format", "json"],
    );
    assert_eq!(outcome.status, ExitStatus::Partial, "{}", outcome.stdout);
    let scan = &outcome.envelope()["result"]["scan"];
    assert_eq!(scan["regions"][0]["cause"], "consent_required");
    assert_eq!(scan["regions"][0]["area"], "mail");
    assert_eq!(scan["regions"][0]["native_errno"], Value::Null);
    assert_eq!(scan["totals"]["files"], "1");
    let text = run_with(&environment, &["scan", home.to_str().unwrap()]);
    assert!(
        text.stdout.contains("consent_required (Mail)"),
        "{}",
        text.stdout
    );

    // A root in a gated area does not start.
    let refused = run_with(
        &environment,
        &[
            "scan",
            home.join("Library/Mail/V10").to_str().unwrap(),
            "--format",
            "json",
        ],
    );
    assert_eq!(refused.envelope()["error"]["code"], "consent_required");

    // With Full Disk Access, the area is measured.
    environment.seams.test.full_disk_access = Some(svalnir_agent::scan::FullDiskAccess::Granted);
    let granted = run_with(
        &environment,
        &["scan", home.to_str().unwrap(), "--format", "json"],
    );
    assert_eq!(granted.status, ExitStatus::Success, "{}", granted.stdout);
    assert_eq!(granted.envelope()["result"]["scan"]["totals"]["files"], "2");
}

#[test]
fn the_large_file_review_filters_by_kind_size_and_age() {
    use std::fs::FileTimes;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let (environment, directory) = environment();
    let root = directory.path().join("media");
    std::fs::create_dir_all(&root).unwrap();
    let old: SystemTime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    for (name, length, time) in [
        ("old.mp4", 64 * 1024, Some(old)),
        ("new.mp4", 64 * 1024, None),
        ("old.pdf", 8 * 1024, Some(old)),
        ("small.mp4", 100, Some(old)),
    ] {
        let path = root.join(name);
        std::fs::write(&path, vec![1_u8; length]).unwrap();
        if let Some(time) = time {
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(FileTimes::new().set_modified(time).set_accessed(time))
                .unwrap();
        }
    }
    let names = |arguments: &[&str]| -> Vec<String> {
        let mut words: Vec<&str> = vec!["scan", root.to_str().unwrap(), "--format", "json"];
        words.extend_from_slice(arguments);
        let outcome = run_with(&environment, &words);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        let mut found: Vec<String> = outcome.envelope()["result"]["file_review"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| {
                let path = file["path"]["value"].as_str().unwrap();
                path.rsplit('/').next().unwrap().to_owned()
            })
            .collect();
        found.sort();
        found
    };
    assert_eq!(
        names(&["--kind", "video"]),
        ["new.mp4", "old.mp4", "small.mp4"]
    );
    assert_eq!(
        names(&["--kind", "video", "--older-than", "30d"]),
        ["old.mp4", "small.mp4"]
    );
    assert_eq!(
        names(&[
            "--kind",
            "video",
            "--older-than",
            "30d",
            "--min-size",
            "16KiB"
        ]),
        ["old.mp4"]
    );
    assert_eq!(
        names(&["--kind", "pdf", "--kind", "video", "--min-size", "8KiB"]).len(),
        3
    );

    // With no filter, the result has no review.
    let plain = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--format", "json"],
    );
    assert_eq!(plain.envelope()["result"]["file_review"], Value::Null);
    let file = &plain.envelope()["result"]["scan"]["largest_files"][0];
    assert!(
        file["kind"].is_string() && file["accessed"].is_string(),
        "{file}"
    );

    let text = run_with(
        &environment,
        &[
            "scan",
            root.to_str().unwrap(),
            "--kind",
            "video",
            "--older-than",
            "30d",
        ],
    );
    assert!(
        text.stdout
            .contains("Large files of the review (video, modified before "),
        "{}",
        text.stdout
    );
    assert!(
        text.stdout.contains("it permits nothing"),
        "{}",
        text.stdout
    );
    let refused = run_with(
        &environment,
        &["scan", root.to_str().unwrap(), "--kind", "movie"],
    );
    assert_eq!(refused.status, ExitStatus::Usage);
}

#[test]
fn a_scan_of_a_missing_root_or_of_a_file_is_a_request_error() {
    let (environment, directory) = environment();
    std::fs::write(directory.path().join("file"), b"data").unwrap();
    for (path, code) in [
        ("absent", "scan_root_not_found"),
        ("file", "invalid_scan_root"),
    ] {
        let outcome = run_with(&environment, &["scan", path, "--save", "--format", "json"]);
        assert_eq!(
            outcome.status,
            ExitStatus::Usage,
            "{path}: {}",
            outcome.stdout
        );
        assert_eq!(outcome.envelope()["error"]["code"], code);
    }
    let text = run_with(&environment, &["scan", "absent"]);
    assert_eq!(text.status, ExitStatus::Usage);
    assert_eq!(text.stdout, "");
    assert!(
        text.stderr.starts_with("error: the scan did not start"),
        "{}",
        text.stderr
    );
}

#[test]
fn config_validate_reads_a_fixture_and_never_activates_it() {
    let valid = svalnir(&[
        "config",
        "validate",
        "--config",
        &fixture("valid.toml"),
        "--format",
        "json",
    ]);
    assert_eq!(valid.status, ExitStatus::Success, "{}", valid.stdout);
    let envelope = valid.envelope();
    assert_eq!(envelope["kind"], "report");
    assert_eq!(envelope["result"]["valid"], true);
    assert_eq!(envelope["result"]["active_configuration_changed"], false);
    assert_eq!(envelope["result"]["source"]["selected_by"], "option");
    assert_eq!(
        envelope["result"]["requires_agent"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    let invalid = svalnir(&[
        "config",
        "validate",
        "--config",
        &fixture("invalid.toml"),
        "--format",
        "json",
    ]);
    assert_eq!(invalid.status, ExitStatus::Usage, "{}", invalid.stdout);
    let envelope = invalid.envelope();
    assert_eq!(envelope["kind"], "report");
    assert_eq!(envelope["error"], Value::Null);
    assert_eq!(envelope["result"]["valid"], false);
    let codes: Vec<&str> = envelope["result"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["code"].as_str().unwrap())
        .collect();
    for code in ["threshold_order", "unknown_key", "invalid_size"] {
        assert!(codes.contains(&code), "{codes:?}");
    }

    let text = svalnir(&["config", "validate", "--config", &fixture("invalid.toml")]);
    assert_eq!(text.status, ExitStatus::Usage);
    assert!(text.stdout.contains("Result: not valid"), "{}", text.stdout);
    assert!(
        text.stdout.contains("disk_guard.no_such_key"),
        "{}",
        text.stdout
    );
}

#[test]
fn config_validate_needs_a_file() {
    let outcome = svalnir(&["config", "validate", "--format", "json"]);
    assert_eq!(outcome.status, ExitStatus::Usage);
    assert_eq!(outcome.envelope()["error"]["code"], "config_not_found");
    let missing = svalnir(&[
        "config",
        "validate",
        "--config",
        "absent.toml",
        "--format",
        "json",
    ]);
    assert_eq!(missing.status, ExitStatus::Usage);
    assert_eq!(missing.envelope()["error"]["stage"], "input");
}

#[test]
fn the_default_proposal_is_the_file_in_the_state_directory() {
    let (environment, directory) = environment();
    let state = directory.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::copy(fixture("valid.toml"), state.join("config.toml")).unwrap();
    let validated = run_with(&environment, &["config", "validate", "--format", "json"]);
    assert_eq!(
        validated.status,
        ExitStatus::Success,
        "{}",
        validated.stdout
    );
    assert_eq!(
        validated.envelope()["result"]["source"]["selected_by"],
        "default"
    );

    let shown = run_with(&environment, &["config", "show", "--format", "json"]);
    assert_eq!(shown.status, ExitStatus::Success);
    let envelope = shown.envelope();
    assert_eq!(envelope["result"]["active"], false);
    assert_eq!(envelope["result"]["profile"], "balanced");
    assert_eq!(envelope["result"]["source"]["kind"], "file");

    let listed = run_with(&environment, &["policy", "list", "--format", "json"]);
    assert_eq!(listed.envelope()["result"]["policies"][0]["enabled"], true);

    // A proposal that is not valid stops a command that needs its values.
    std::fs::copy(fixture("invalid.toml"), state.join("config.toml")).unwrap();
    let rejected = run_with(
        &environment,
        &["policy", "show", "disk-guard", "--format", "json"],
    );
    assert_eq!(rejected.status, ExitStatus::Usage);
    assert_eq!(
        rejected.envelope()["error"]["code"],
        "invalid_configuration"
    );
}

#[test]
fn config_show_has_the_project_cleanup_table() {
    let (environment, directory) = environment();
    let state = directory.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let template = svalnir(&["config", "show", "--format", "json"]);
    assert_eq!(
        template.envelope()["result"]["cleanup"],
        serde_json::json!({
            "projects": {
                "quiet_period": "86400000000000",
                "paseo_agents": false,
                "paseo_executable": null,
                "search_roots": [],
                "claude_config_dirs": [],
                "worktree_tool_folders": true,
                "worktree_default_branches": ["main", "master"],
                "busy_markers": [],
                "layouts": []
            },
            "cache_locations": []
        })
    );
    std::fs::write(
        state.join("config.toml"),
        "schema_version = 1\n[cleanup.projects]\nquiet_period = \"2d\"\npaseo_agents = true\npaseo_executable = \"~/.local/bin/paseo\"\nsearch_roots = [\"Developer\", \"GitHub/work\"]\nclaude_config_dirs = [\"/Volumes/Work/claude\"]\nworktree_default_branches = [\"trunk\"]\n\n[[cleanup.projects.layouts]]\ndirectory = \"builddir\"\nmarkers = [\"meson.build\", \"*.meson\"]\nprotected = [\"keep\"]\nquiet_period = \"2h\"\n",
    )
    .unwrap();
    let shown = run_with(&environment, &["config", "show", "--format", "json"]);
    assert_eq!(shown.status, ExitStatus::Success, "{}", shown.stdout);
    assert_eq!(
        shown.envelope()["result"]["cleanup"]["projects"],
        serde_json::json!({
            "quiet_period": "172800000000000",
            "paseo_agents": true,
            "paseo_executable": "~/.local/bin/paseo",
            "search_roots": ["Developer", "GitHub/work"],
            "claude_config_dirs": ["/Volumes/Work/claude"],
            "worktree_tool_folders": true,
            "busy_markers": [],
            "worktree_default_branches": ["trunk"],
            "layouts": [{
                "directory": "builddir",
                "markers": ["meson.build", "*.meson"],
                "inner_marker": null,
                "protected": ["keep"],
                "quiet_period": "7200000000000"
            }]
        })
    );
    let text = run_with(&environment, &["config", "show"]);
    assert_eq!(text.status, ExitStatus::Success);
    for line in [
        "cleanup",
        "projects",
        "quiet_period",
        "paseo_agents",
        "paseo_executable",
        "layouts",
        "meson.build",
    ] {
        assert!(text.stdout.contains(line), "{line}: {}", text.stdout);
    }
}

#[test]
fn without_a_file_the_proposal_is_the_built_in_template() {
    let shown = svalnir(&["config", "show", "--format", "json"]);
    assert_eq!(shown.status, ExitStatus::Success, "{}", shown.stdout);
    let envelope = shown.envelope();
    assert_eq!(envelope["kind"], "report");
    assert_eq!(envelope["result"]["source"]["kind"], "built_in_template");
    assert_eq!(envelope["result"]["active"], false);
    assert_eq!(
        envelope["result"]["explicit_keys"],
        serde_json::json!(["schema_version"])
    );
    // The default `[protections]` table has the personal folders.
    for policy in envelope["result"]["policies"].as_array().unwrap() {
        assert_eq!(
            policy["protections"]["excluded_paths"],
            serde_json::json!([
                "~/Desktop",
                "~/Documents",
                "~/Downloads",
                "~/Movies",
                "~/Music",
                "~/Pictures",
                "~/Public",
                "~/Library/Mobile Documents",
                "~/Library/CloudStorage"
            ]),
            "{policy}"
        );
    }
    assert_eq!(envelope["result"]["template_revision"], 6);

    let text = svalnir(&["policy", "show", "memory-guard"]);
    assert_eq!(text.status, ExitStatus::Success);
    assert!(
        text.stdout.starts_with("Policy (proposal, not active)\n"),
        "{}",
        text.stdout
    );
    assert!(
        text.stdout.contains("Source: built-in template"),
        "{}",
        text.stdout
    );
}

#[test]
fn the_effective_configuration_needs_a_revision_in_effect() {
    let outcome = svalnir(&["config", "show", "--effective", "--format", "json"]);
    assert_eq!(outcome.status, ExitStatus::Unavailable);
    let envelope = outcome.envelope();
    assert_eq!(envelope["error"]["code"], "no_active_policy_revision");
    assert_eq!(envelope["error"]["family"], "authority");
    assert_eq!(envelope["error"]["next_action"], "resolve_authority");
}

#[test]
fn a_timeout_on_an_in_process_command_is_a_warning() {
    let json = svalnir(&["policy", "list", "--timeout", "5s", "--format", "json"]);
    assert_eq!(json.status, ExitStatus::Success);
    assert_eq!(
        json.envelope()["warnings"][0]["code"],
        "timeout_not_applied"
    );
    let text = svalnir(&["policy", "list", "--timeout", "5s"]);
    assert!(text.stderr.starts_with("warning: "), "{}", text.stderr);
    assert!(!text.stdout.contains("warning"));
}

#[test]
fn a_target_that_is_not_valid_is_rejected_before_collection() {
    let outcome = svalnir(&[
        "processes",
        "show",
        "--target",
        "TARGET_ID",
        "--format",
        "json",
    ]);
    assert_eq!(outcome.status, ExitStatus::Usage);
    assert_eq!(outcome.envelope()["error"]["code"], "invalid_target");
    assert_eq!(
        outcome.envelope()["error"]["fields"],
        serde_json::json!(["target"])
    );
}

/// The commands that read the real host. They read only: memory statistics,
/// the capacity of the startup volume, and the processes of the current
/// user. The assertions do not depend on what the host runs.
#[cfg(target_os = "macos")]
mod host {
    use serde_json::Value;

    use super::{fixture, run_with, svalnir};
    use crate::output::ExitStatus;
    use crate::test_support::environment;

    fn assert_complete_or_partial(status: ExitStatus) {
        assert!(
            matches!(status, ExitStatus::Success | ExitStatus::Partial),
            "{status:?}"
        );
    }

    #[test]
    fn status_memory_and_swap_give_snapshots_with_canonical_observations() {
        let status = svalnir(&["status", "--format", "json"]);
        assert_complete_or_partial(status.status);
        assert_eq!(status.stderr, "");
        let envelope = status.envelope();
        assert_eq!(envelope["kind"], "snapshot");
        assert_eq!(envelope["schema_version"], 1);
        assert_eq!(envelope["request_id"], "request_test");
        assert_eq!(envelope["error"], Value::Null);
        let result = &envelope["result"];
        assert_eq!(result["memory"]["pressure"]["metric_id"], "memory.pressure");
        assert_eq!(result["memory"]["pressure"]["scope"]["kind"], "host");
        assert_eq!(result["memory"]["physical"]["unit"], "byte");
        assert!(result["memory"]["physical"]["value"].is_string());
        assert_eq!(
            result["swap"]["used"]["metric_id"],
            "memory.swap.used_bytes"
        );
        assert_eq!(result["agent"]["state"], "not_running");
        assert_eq!(result["policies"]["state"], "none_active");
        assert_eq!(
            status.status == ExitStatus::Partial,
            result["coverage"]["required_scope"] == "partial"
        );

        let memory = svalnir(&["memory", "status"]);
        assert_complete_or_partial(memory.status);
        assert!(memory.stdout.starts_with("Memory\n"), "{}", memory.stdout);
        assert!(!memory.stdout.contains('\x1b'));

        let swap = svalnir(&["swap", "status", "--format", "json"]);
        assert_complete_or_partial(swap.status);
        assert_eq!(swap.envelope()["kind"], "snapshot");
        assert_eq!(
            swap.envelope()["result"]["swap"]["activity"]["swapins"]["reason"],
            "not_initialized"
        );
    }

    #[test]
    fn doctor_is_a_successful_diagnostic_for_each_verdict() {
        let (environment, directory) = environment();
        let outcome = run_with(&environment, &["doctor", "--format", "json"]);
        assert_eq!(outcome.status, ExitStatus::Success);
        let envelope = outcome.envelope();
        assert_eq!(envelope["kind"], "report");
        assert_eq!(envelope["result"]["subject"]["role"], "cli");
        assert_eq!(
            envelope["result"]["capabilities"].as_array().unwrap().len(),
            13
        );
        // A diagnostic creates nothing.
        assert!(!directory.path().join("state").exists());
        assert_eq!(envelope["result"]["agent_start_failure"]["state"], "none");
        // With no journal, the agent has no status record; the row says so.
        assert_eq!(
            envelope["result"]["agent_notifications"]["reading"],
            "no_status"
        );
        // Reading the status record made no journal.
        assert!(!directory.path().join("state").exists());
    }

    #[test]
    fn doctor_gives_the_paseo_hint_for_a_trusted_executable_with_the_source_off() {
        use std::os::unix::fs::PermissionsExt as _;
        let (environment, directory) = environment();
        let bin: std::path::PathBuf = directory.path().canonicalize().unwrap().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let paseo: std::path::PathBuf = bin.join("paseo");
        std::fs::write(&paseo, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&paseo, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state: std::path::PathBuf = environment.state_directory().unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let hint = |enabled: bool| {
            std::fs::write(
                state.join("config.toml"),
                format!(
                    "schema_version = 1\n[cleanup.projects]\npaseo_agents = {enabled}\npaseo_executable = \"{}\"\n",
                    paseo.display()
                ),
            )
            .unwrap();
            run_with(&environment, &["doctor", "--format", "json"]).envelope()["result"]
                ["paseo_agents"]
                .clone()
        };
        assert!(
            hint(false)
                .as_str()
                .unwrap()
                .contains("paseo_agents = true")
        );
        assert!(hint(true).is_null());
    }

    /// An invalid state directory is a warning of `doctor`, not a report
    /// of the default directory with no statement.
    #[test]
    fn doctor_warns_about_an_invalid_state_directory() {
        let (mut environment, _directory) = environment();
        environment.state_directory_override = Some("relative/state".into());
        let outcome = run_with(&environment, &["doctor", "--format", "json"]);
        assert_eq!(outcome.status, ExitStatus::Success);
        let envelope = outcome.envelope();
        assert_eq!(
            envelope["warnings"][0]["code"], "invalid_state_directory",
            "{envelope}"
        );
    }

    /// The state-directory entry is for the directory of the invocation,
    /// not for the default directory below the home directory.
    #[test]
    fn doctor_examines_the_state_directory_of_the_invocation() {
        let (environment, _directory) = environment();
        let state: std::path::PathBuf = environment.state_directory().unwrap();
        let outcome = run_with(&environment, &["doctor", "--format", "json"]);
        let envelope = outcome.envelope();
        let entry = envelope["result"]["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "user.state_directory")
            .unwrap();
        let path = entry["evidence"]["facts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|fact| fact["name"] == "path")
            .unwrap();
        assert_eq!(path["value"], state.to_str().unwrap(), "{entry}");
        let text = run_with(&environment, &["doctor"]);
        assert!(
            text.stdout.contains(&format!(
                "Examined directories\n  user.state_directory: {}\n",
                state.display()
            )),
            "{}",
            text.stdout
        );
    }

    #[test]
    fn the_report_of_doctor_has_no_home_account_or_host_name() {
        use svalnir_agent::client::report::HostIdentity;

        let (mut environment, directory) = environment();
        let home = environment.home.clone().unwrap();
        // The state directory is below the home directory, in a folder
        // with the account name, so the raw text has each value.
        let state = home.join("fixture-account").join("state");
        environment.state_directory_override = Some(state.clone().into_os_string());
        environment.seams.test.host_identity = Some(HostIdentity::new(
            vec![home.clone()],
            vec!["fixture-account".to_owned()],
            vec!["Fixture-Host.local".to_owned()],
        ));
        // The two log files of the agent, each with a value to redact.
        let log = environment.agent_log_path().unwrap();
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, format!("INFO the agent read {}\n", state.display())).unwrap();
        std::fs::write(
            svalnir_agent::runtime::log_file::earlier_log_path(&log),
            "INFO an earlier record of Fixture-Host\n",
        )
        .unwrap();
        let raw = run_with(&environment, &["doctor"]);
        assert!(
            raw.stdout.contains(&*home.to_string_lossy()),
            "{}",
            raw.stdout
        );
        for arguments in [
            &["doctor", "--report"][..],
            &["doctor", "--report", "--format", "json"],
        ] {
            let outcome = run_with(&environment, arguments);
            assert_eq!(outcome.status, ExitStatus::Success, "{arguments:?}");
            let text: String = if arguments.len() > 2 {
                outcome.envelope()["result"]["report"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            } else {
                outcome.stdout.clone()
            };
            let lower = text.to_lowercase();
            assert!(!text.contains(&*home.to_string_lossy()), "{text}");
            assert!(
                !text.contains(&*directory.path().to_string_lossy()),
                "{text}"
            );
            assert!(!lower.contains("fixture-account"), "{text}");
            assert!(!lower.contains("fixture-host"), "{text}");
            assert!(text.starts_with("Svalnir problem report\n"), "{text}");
            assert!(text.contains("~/<account>/state"), "{text}");
            assert!(
                text.contains(&format!("svalnir {}", env!("CARGO_PKG_VERSION"))),
                "{text}"
            );
            assert!(text.contains("no status record"), "{text}");
            // The end of both log files, the earlier one first.
            let earlier: usize = text.find("an earlier record of <host>").unwrap();
            let current: usize = text.find("the agent read ~/<account>/state").unwrap();
            assert!(earlier < current, "{text}");
            assert!(text.contains("== Agent log =="), "{text}");
        }
    }

    #[test]
    fn agent_status_and_doctor_show_the_start_failure_of_the_agent() {
        use svalnir_agent::runtime::start_failure::{
            StartFailure, StartFailureReason, write_start_failure,
        };
        use svalnir_core::time::WallTime;

        let (environment, directory) = environment();
        let state = directory.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let failed_at = WallTime::from_unix(1_800_000_000, 0).unwrap();
        let record = StartFailure::new(StartFailureReason::HomeMismatch, Some(failed_at));
        write_start_failure(&state, &record).unwrap();
        // No agent runs, and the state directory has no journal.
        for arguments in [&["agent", "status"][..], &["doctor"]] {
            let mut json: Vec<&str> = arguments.to_vec();
            json.extend(["--format", "json"]);
            let outcome = run_with(&environment, &json);
            assert_eq!(outcome.status, ExitStatus::Success, "{arguments:?}");
            let view = &outcome.envelope()["result"]["agent_start_failure"];
            assert_eq!(view["state"], "recorded", "{arguments:?}");
            assert_eq!(view["reason"], "home_mismatch");
            assert_eq!(view["message"], StartFailureReason::HomeMismatch.message());
            assert_eq!(view["failed_at"], failed_at.to_string());
            assert_eq!(view["agent_version"], env!("CARGO_PKG_VERSION"));
            let text = run_with(&environment, arguments);
            assert_eq!(text.status, ExitStatus::Success, "{arguments:?}");
            assert!(
                text.stdout.contains(&format!(
                    "Agent start failure: home_mismatch at {failed_at}"
                )),
                "{}",
                text.stdout
            );
        }
        // A record that this build cannot read is named, not hidden.
        std::fs::write(state.join("agent-start-failure.json"), b"not a record").unwrap();
        let outcome = run_with(&environment, &["agent", "status", "--format", "json"]);
        assert_eq!(
            outcome.envelope()["result"]["agent_start_failure"]["state"],
            "not_readable"
        );
    }

    #[test]
    fn processes_top_lists_this_process_and_show_resolves_its_target() {
        let top = svalnir(&["processes", "top", "--limit", "100000", "--format", "json"]);
        assert_complete_or_partial(top.status);
        let envelope = top.envelope();
        assert_eq!(envelope["kind"], "snapshot");
        let own_pid = u64::from(std::process::id());
        let entries = envelope["result"]["entries"].as_array().unwrap();
        let own = entries
            .iter()
            .find(|entry| entry["pid"] == own_pid)
            .expect("the test process is a process of the current user");
        let target: &str = own["target_id"].as_str().unwrap();
        assert!(target.starts_with(&format!("pg-{own_pid}-")), "{target}");
        assert_eq!(own["footprint"]["metric_id"], "process.footprint_bytes");

        let limited = svalnir(&["processes", "top", "--limit", "1", "--sort", "rss"]);
        assert_complete_or_partial(limited.status);
        assert!(
            limited.stdout.contains("is not permission to act"),
            "{}",
            limited.stdout
        );

        let shown = svalnir(&["processes", "show", "--target", target, "--format", "json"]);
        assert_eq!(shown.status, ExitStatus::Success, "{}", shown.stdout);
        let result = &shown.envelope()["result"];
        assert_eq!(result["identity"]["pid"], own_pid);
        assert_eq!(result["policy_eligibility"]["evaluated"], false);
        // The context of the test process: its working directory, with the
        // tagged path encoding. `processes top` does not read the context.
        let directory = &result["context"]["working_directory"];
        assert_eq!(directory["availability"], "available", "{directory}");
        assert_eq!(directory["value"]["encoding"], "utf8");
        let reported = std::path::PathBuf::from(directory["value"]["value"].as_str().unwrap());
        assert_eq!(
            std::fs::canonicalize(reported).unwrap(),
            std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap()
        );
        assert_eq!(
            result["context"]["listening_tcp_ports"]["availability"],
            "available"
        );
        assert!(!own.to_string().contains("working_directory"));

        // A generation that does not exist: PID 1 is not of this user.
        let gone = svalnir(&[
            "processes",
            "show",
            "--target",
            "pg-1-1",
            "--format",
            "json",
        ]);
        assert_eq!(gone.status, ExitStatus::Conflict);
        assert_eq!(gone.envelope()["error"]["code"], "target_not_found");
    }

    #[test]
    fn policy_simulate_evaluates_a_fixture_against_one_snapshot() {
        for policy in ["disk-guard", "memory-guard"] {
            let outcome = svalnir(&[
                "policy",
                "simulate",
                policy,
                "--config",
                &fixture("valid.toml"),
                "--format",
                "json",
            ]);
            if host_snapshot_is_too_large(&outcome) {
                continue;
            }
            assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
            let envelope = outcome.envelope();
            assert_eq!(envelope["kind"], "report");
            let result = &envelope["result"];
            assert_eq!(result["active"], false);
            assert_eq!(result["source"]["selected_by"], "option");
            assert_eq!(result["simulation"]["policy"], policy);
            assert_eq!(result["simulation"]["enabled"], true);
            assert_eq!(result["simulation"]["revision"]["source"], "proposed");
            assert_eq!(result["simulation"]["assumed_grants"]["basis"], "recorded");
            assert_ne!(result["simulation"]["triggers"], serde_json::json!([]));
            // One snapshot cannot qualify a trigger, and no grant exists.
            for action in result["simulation"]["first_actions"].as_array().unwrap() {
                assert_eq!(action["admissible_now"], false);
            }
        }
        let text = svalnir(&["policy", "simulate", "disk-guard"]);
        if text.status == ExitStatus::Unavailable {
            // The same condition of the host, in the text form.
            assert!(
                text.stderr.contains("the snapshot is not usable"),
                "{}",
                text.stderr
            );
            return;
        }
        assert_eq!(text.status, ExitStatus::Success);
        assert!(
            text.stdout
                .starts_with("Simulation of a proposal against one snapshot (not active)\n"),
            "{}",
            text.stdout
        );
    }

    /// True when the live host has more processes of one application than
    /// a simulation takes, which the command refuses with its own code.
    /// The test reads the host of the developer, and an application with
    /// more than the limit of member processes is a possible condition of
    /// it. Each other refusal fails the test.
    fn host_snapshot_is_too_large(outcome: &super::Outcome) -> bool {
        if outcome.status != ExitStatus::Unavailable {
            return false;
        }
        let error = &outcome.envelope()["error"];
        assert_eq!(error["code"], "simulation_input_too_large", "{error}");
        assert_eq!(error["next_action"], "refresh_observation");
        eprintln!("the host has an application above the simulation limit: {error}");
        true
    }
}

/// A writer that takes `first` bytes at its first call, sets the flag, and
/// then fails the test if it gets a second call.
struct ShortWriter {
    first: usize,
    calls: usize,
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl std::io::Write for ShortWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.calls += 1;
        assert_eq!(
            self.calls, 1,
            "the write was tried again after the interrupt"
        );
        self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(self.first.min(bytes.len()))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_short_write_after_an_interrupt_ends_the_write() {
    let (interrupt, flag) = crate::interrupt::Interrupt::manual();
    let mut writer = ShortWriter {
        first: 3,
        calls: 0,
        flag,
    };
    let error =
        crate::commands::write_interruptible(&mut writer, b"0123456789", &interrupt).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
    assert_eq!(writer.calls, 1);
}

#[test]
fn a_short_write_with_no_interrupt_is_written_to_the_end() {
    let (interrupt, _flag) = crate::interrupt::Interrupt::manual();
    let mut out: Vec<u8> = Vec::new();
    crate::commands::write_interruptible(&mut out, b"0123456789", &interrupt).unwrap();
    assert_eq!(out, b"0123456789");
}

/// A writer whose each write fails with `EINTR` after it sets the flag.
struct InterruptedWriter(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl std::io::Write for InterruptedWriter {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        Err(std::io::ErrorKind::Interrupted.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_interrupted_result_write_has_status_130() {
    let (mut environment, _directory) = environment();
    let (interrupt, flag) = crate::interrupt::Interrupt::manual();
    environment.interrupt = interrupt;
    let mut stdout = InterruptedWriter(flag);
    let mut stderr: Vec<u8> = Vec::new();
    let status = run_in(
        ["svalnir", "--format", "json", "license"],
        request_id(),
        &environment,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(status, ExitStatus::Interrupted);
}

#[test]
fn an_interrupted_write_of_an_error_ends_and_keeps_the_status_of_the_error() {
    // A command refuses its request after the user interrupted it. The
    // write of the error is cut short: it is not tried again, and the
    // command does not report a success.
    let (mut environment, _directory) = environment();
    let (interrupt, flag) = crate::interrupt::Interrupt::manual();
    environment.interrupt = interrupt;
    let mut stdout = ShortWriter {
        first: 3,
        calls: 0,
        flag,
    };
    let mut stderr: Vec<u8> = Vec::new();
    let status = run_in(
        [
            "svalnir",
            "--format",
            "json",
            "operations",
            "show",
            "operation_that_no_journal_has",
        ],
        request_id(),
        &environment,
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(stdout.calls, 1);
    assert_ne!(status, ExitStatus::Success);
}

#[test]
fn interactive_scans_require_a_known_home_even_without_a_save() {
    let (mut environment, directory) = environment();
    environment.seams.test.account_home = None;
    environment.home = None;
    let root = directory.path().to_str().unwrap();
    for args in [
        vec!["scan", root, "--format", "json"],
        vec!["duplicates", "find", root, "--format", "json"],
    ] {
        let result = run_with(&environment, &args);
        assert_eq!(
            result.envelope()["error"]["code"],
            "home_not_known",
            "{}",
            result.stdout
        );
    }
    assert!(!state_directory_exists(&directory));
}
