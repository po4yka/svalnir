//! End-to-end tests of `config exclusions list|add|remove`. Each test has
//! its own state directory and home directory.

#![cfg(debug_assertions)]

use serde_json::Value;

use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::environment;

fn run(environment: &crate::environment::Environment, arguments: &[&str]) -> (ExitStatus, Value) {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let status = run_in(
        std::iter::once("svalnir")
            .chain(arguments.iter().copied())
            .chain(["--format", "json"]),
        svalnir_core::id::RequestId::new("request_exclusions").unwrap(),
        environment,
        &mut stdout,
        &mut stderr,
    );
    let text: String = String::from_utf8(stdout).unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn paths(environment: &crate::environment::Environment) -> Vec<(String, bool, String)> {
    let (status, envelope) = run(environment, &["config", "exclusions", "list", "--no-size"]);
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    envelope["result"]["exclusions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["path"].as_str().unwrap().to_owned(),
                row["default_protection"].as_bool().unwrap(),
                row["scope"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn an_add_and_a_remove_give_a_revision_and_a_default_protection_stays() {
    let (environment, _directory) = environment();
    // With no revision in effect the list is the one of the template.
    let before = paths(&environment);
    assert!(before.iter().all(|(_, default, _)| *default), "{before:?}");
    assert!(before.iter().any(|(path, _, _)| path == "~/Documents"));

    let (status, envelope) = run(
        &environment,
        &["config", "exclusions", "add", "~/Projects/keep"],
    );
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    assert_eq!(envelope["result"]["command"], "config exclusions add");
    let after = paths(&environment);
    assert_eq!(after.len(), before.len() + 1);
    assert!(after.contains(&(
        "~/Projects/keep".to_owned(),
        false,
        "manual_and_automatic".to_owned()
    )));

    let (status, envelope) = run(
        &environment,
        &[
            "config",
            "exclusions",
            "add",
            "--scope",
            "automatic",
            "~/Library/Caches/keep",
        ],
    );
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    assert!(paths(&environment).contains(&(
        "~/Library/Caches/keep".to_owned(),
        false,
        "automatic".to_owned()
    )));

    for (arguments, code) in [
        (
            ["config", "exclusions", "remove", "~/Documents"],
            "default_protection",
        ),
        (
            ["config", "exclusions", "add", "relative/path"],
            "invalid_exclusion_path",
        ),
        (
            ["config", "exclusions", "add", "~/Projects/keep"],
            "exclusion_already_present",
        ),
    ] {
        let (status, envelope) = run(&environment, &arguments);
        assert_ne!(status, ExitStatus::Success, "{envelope}");
        assert_eq!(envelope["error"]["code"], code, "{envelope}");
    }

    let (status, envelope) = run(
        &environment,
        &["config", "exclusions", "remove", "~/Projects/keep"],
    );
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    let removed = paths(&environment);
    assert!(!removed.iter().any(|(path, _, _)| path == "~/Projects/keep"));
    assert!(
        removed
            .iter()
            .any(|(path, default, _)| path == "~/Documents" && *default)
    );
}

/// `ACC-04`: with no choice of `[scan].guarded_folders` in effect, `scan`
/// of the home directory leaves out Desktop, Documents, and Downloads as
/// regions with the cause `left_out`; after `config apply` of a choice with
/// `documents`, the next scan measures Documents.
#[test]
fn scan_leaves_out_the_guarded_folders_that_the_choice_in_effect_does_not_include() {
    let (environment, directory) = environment();
    let home: std::path::PathBuf = environment.home.clone().unwrap();
    for relative in [
        "Desktop/a.txt",
        "Documents/b.txt",
        "Downloads/c.txt",
        "Other/d.txt",
    ] {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"text").unwrap();
    }
    let left_out = |envelope: &Value| -> Vec<String> {
        let mut areas: Vec<String> = envelope["result"]["scan"]["regions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|region| region["cause"] == "left_out")
            .map(|region| region["area"].as_str().unwrap().to_owned())
            .collect();
        areas.sort();
        areas
    };
    let (status, envelope) = run(&environment, &["scan", home.to_str().unwrap()]);
    assert_eq!(status, ExitStatus::Partial, "{envelope}");
    assert_eq!(left_out(&envelope), ["desktop", "documents", "downloads"]);

    let config = directory.path().join("config.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[scan]\nguarded_folders = [\"documents\"]\n",
    )
    .unwrap();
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
    let (_, envelope) = run(&environment, &["scan", home.to_str().unwrap()]);
    assert_eq!(left_out(&envelope), ["desktop", "downloads"]);
    let (_, shown) = run(&environment, &["config", "show", "--effective"]);
    assert_eq!(
        shown["result"]["scan"]["guarded_folders"],
        serde_json::json!(["documents"]),
        "{shown}"
    );
}
