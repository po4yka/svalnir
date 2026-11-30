//! End-to-end tests of `clean explain PATH` with a fixture home directory.
//! The command is read-only: no test removes a file.

#![cfg(debug_assertions)]

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use svalnir_agent::rules::fixture::FixtureEnvironment;

use crate::output::ExitStatus;
use crate::run_in;
use crate::seams::TestEnvironment;
use crate::test_support::environment;

fn run(environment: &crate::environment::Environment, arguments: &[&str]) -> (ExitStatus, Value) {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let status = run_in(
        std::iter::once("svalnir")
            .chain(arguments.iter().copied())
            .chain(["--format", "json"]),
        svalnir_core::id::RequestId::new("request_explain").unwrap(),
        environment,
        &mut stdout,
        &mut stderr,
    );
    let text: String = String::from_utf8(stdout).unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

#[test]
fn clean_explain_names_the_rule_of_a_unit_and_says_when_no_rule_claims_a_path() {
    let (mut environment, directory) = environment();
    environment.seams.test.discovery_environment = Some(TestEnvironment(Arc::new(
        FixtureEnvironment::days_later(30),
    )));
    // The discovery needs the state directory: its path is a hard
    // exclusion. `config apply` makes it.
    let config: PathBuf = directory.path().join("config.toml");
    std::fs::write(&config, "schema_version = 1\n").unwrap();
    let (status, envelope) = run(
        &environment,
        &[
            "config",
            "apply",
            "--config",
            config.to_str().unwrap(),
            "--expected-revision",
            "none",
        ],
    );
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    let home: PathBuf = std::fs::canonicalize(environment.home.as_ref().unwrap()).unwrap();
    for (relative, content) in [
        (".hex/packages/hexpm/jason-1.4.tar", b"tar".as_slice()),
        (".hex/hex.config", b"api_key".as_slice()),
        ("Other/notes.txt", b"text".as_slice()),
    ] {
        let path: PathBuf = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
    }
    let unit: PathBuf = home.join(".hex/packages/hexpm/jason-1.4.tar");
    let (status, envelope) = run(&environment, &["clean", "explain", unit.to_str().unwrap()]);
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    let result = &envelope["result"];
    let claim = &result["claims"][0];
    assert_eq!(claim["rule"], "hex.packages", "{result}");
    assert_eq!(claim["relation"], "inside_unit");
    let predicates = claim["predicates"].as_array().unwrap();
    assert_eq!(predicates.len(), 10);
    for predicate in predicates {
        assert!(predicate["result"].is_string() && predicate["reason"].is_string());
    }
    assert_eq!(result["protection"]["catalog"], "not_protected");

    let other: PathBuf = home.join("Other/notes.txt");
    let (status, envelope) = run(&environment, &["clean", "explain", other.to_str().unwrap()]);
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    assert_eq!(envelope["result"]["claims"], serde_json::json!([]));

    let (status, envelope) = run(
        &environment,
        &["clean", "explain", home.join("absent").to_str().unwrap()],
    );
    assert_ne!(status, ExitStatus::Success);
    assert_eq!(envelope["error"]["code"], "path_not_found");
    assert!(unit.exists());
}
