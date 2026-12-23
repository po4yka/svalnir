use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::environment::Environment;
use crate::output::ExitStatus;
use crate::run_in;
use crate::test_support::environment;

static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn run(environment: &Environment, arguments: &[&str]) -> (ExitStatus, String) {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let request_id = svalnir_core::id::RequestId::new(format!(
        "request_scan_history_{}",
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
    (status, String::from_utf8(stdout).unwrap())
}

fn json(environment: &Environment, arguments: &[&str]) -> (ExitStatus, Value) {
    let mut arguments: Vec<&str> = arguments.to_vec();
    arguments.extend(["--format", "json"]);
    let (status, stdout) = run(environment, &arguments);
    let envelope: Value = serde_json::from_str(&stdout).unwrap();
    (status, envelope)
}

fn write(path: PathBuf, size: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![5_u8; size]).unwrap();
}

fn saved(environment: &Environment, root: &Path) -> String {
    let (_, envelope) = json(environment, &["scan", root.to_str().unwrap(), "--save"]);
    assert_eq!(envelope["result"]["save"], "saved", "{envelope}");
    envelope["result"]["scan"]["scan_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn child<'a>(rows: &'a Value, name: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"]["value"] == name)
        .unwrap_or_else(|| panic!("no row {name}: {rows}"))
}

#[test]
fn two_saved_scans_give_the_change_of_the_totals_the_categories_and_the_children() {
    let (environment, directory) = environment();
    let root: PathBuf = directory.path().join("tree");
    write(root.join("keep/a.bin"), 1_000);
    write(root.join("gone/b.bin"), 600);
    let first: String = saved(&environment, &root);
    write(root.join("keep/a.bin"), 9_000);
    std::fs::remove_dir_all(root.join("gone")).unwrap();
    write(root.join("new/c.bin"), 3_000);
    let second: String = saved(&environment, &root);

    let (status, envelope) = json(&environment, &["scan", "list", "--limit", "5"]);
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    assert_eq!(envelope["kind"], "report");
    let scans = envelope["result"]["scans"].as_array().unwrap();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0]["scan_id"], second.as_str());
    assert_eq!(scans[1]["scan_id"], first.as_str());
    assert_eq!(scans[0]["content"]["availability"], "available");
    assert_eq!(scans[0]["content"]["coverage"], "complete");
    assert!(scans[0]["content"]["totals"]["logical_bytes"].is_string());
    assert!(scans[0]["content"]["totals"]["allocated_bytes"].is_string());
    let (_, limited) = json(&environment, &["scan", "list", "--limit", "1"]);
    assert_eq!(limited["result"]["scans"].as_array().unwrap().len(), 1);

    let (status, envelope) = json(&environment, &["scan", "diff", &first, &second]);
    assert_eq!(status, ExitStatus::Success, "{envelope}");
    let outcome = &envelope["result"]["outcome"];
    assert_eq!(outcome["comparison"], "comparable", "{envelope}");
    let number = |value: &Value| -> i128 { value.as_str().unwrap().parse().unwrap() };
    assert_eq!(
        number(&outcome["totals"]["change"]["logical_bytes"]),
        number(&outcome["totals"]["after"]["logical_bytes"])
            - number(&outcome["totals"]["before"]["logical_bytes"])
    );
    assert_eq!(outcome["categories"]["availability"], "available");
    let category_sum: i128 = outcome["categories"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| number(&row["change"]["allocated_bytes"]))
        .sum();
    assert_eq!(
        category_sum,
        number(&outcome["totals"]["change"]["allocated_bytes"])
    );
    let rows = &outcome["children"]["rows"];
    assert_eq!(child(rows, "keep")["state"], "changed");
    assert_eq!(child(rows, "keep")["change"]["logical_bytes"], "8000");
    assert_eq!(child(rows, "gone")["state"], "removed");
    assert!(child(rows, "gone")["after"].is_null());
    assert_eq!(child(rows, "new")["state"], "added");

    let (status, text) = run(&environment, &["scan", "diff", &first, &second]);
    assert_eq!(status, ExitStatus::Success);
    assert!(text.contains("keep (changed)"), "{text}");
    assert!(text.contains("gone (removed)"), "{text}");
    assert!(text.contains("Files in this folder"), "{text}");
}

#[test]
fn scans_of_different_roots_and_an_unreadable_record_are_not_comparable() {
    let (environment, directory) = environment();
    let first_root: PathBuf = directory.path().join("first");
    let second_root: PathBuf = directory.path().join("second");
    write(first_root.join("a.bin"), 10);
    write(second_root.join("a.bin"), 10);
    let first: String = saved(&environment, &first_root);
    let second: String = saved(&environment, &second_root);

    let (status, envelope) = json(&environment, &["scan", "diff", &first, &second]);
    assert_eq!(status, ExitStatus::Success);
    let outcome = &envelope["result"]["outcome"];
    assert_eq!(outcome["comparison"], "not_comparable");
    assert_eq!(outcome["reason"], "different_roots");

    let catalog: PathBuf = environment.catalog_path().unwrap();
    let (options, _) = svalnir_agent::client::storage::effective_catalog_limits(
        &environment.state_directory().unwrap(),
    )
    .unwrap();
    let mut store = svalnir_agent::store::Store::open(&catalog, &options).unwrap();
    let mut record = store
        .scan(&svalnir_core::id::ScanId::new(first.as_str()).unwrap())
        .unwrap()
        .unwrap();
    let mut value: Value = serde_json::from_str(&record.result_json).unwrap();
    value["schema_version"] = Value::from(1);
    record.scan_id = svalnir_core::id::ScanId::new("scan_old_version").unwrap();
    record.result_json = value.to_string();
    store.insert_scan(&record).unwrap();
    drop(store);

    let (status, envelope) = json(&environment, &["scan", "diff", "scan_old_version", &first]);
    assert_eq!(status, ExitStatus::Success);
    let outcome = &envelope["result"]["outcome"];
    assert_eq!(outcome["reason"], "unreadable_record", "{envelope}");
    assert_eq!(outcome["scans"], serde_json::json!(["before"]));
    assert_eq!(
        envelope["result"]["before"]["content"]["cause"],
        "unreadable_record"
    );

    let (_, envelope) = json(&environment, &["scan", "diff", &first, "scan_missing"]);
    assert_eq!(envelope["result"]["outcome"]["reason"], "scan_not_found");
    assert_eq!(
        envelope["result"]["outcome"]["scans"],
        serde_json::json!(["after"])
    );

    let (status, text) = run(&environment, &["scan", "diff", &first, &second]);
    assert_eq!(status, ExitStatus::Success);
    assert!(text.contains("Not comparable: different_roots."), "{text}");
    let (_, list) = run(&environment, &["scan", "list"]);
    assert!(list.contains("unreadable record"), "{list}");
}

#[test]
fn the_list_is_empty_and_creates_nothing_with_no_state_directory() {
    let (environment, _directory) = environment();
    let (status, envelope) = json(&environment, &["scan", "list"]);
    assert_eq!(status, ExitStatus::Success);
    assert_eq!(envelope["result"]["scans"], serde_json::json!([]));
    assert!(!environment.state_directory().unwrap().exists());
    let (status, envelope) = json(&environment, &["scan", "diff", "scan_a", "scan_b"]);
    assert_eq!(status, ExitStatus::Success);
    assert_eq!(envelope["result"]["outcome"]["reason"], "scan_not_found");
    let (status, _) = json(&environment, &["scan", "list", "--limit", "101"]);
    assert_eq!(status, ExitStatus::Usage);
    assert!(!environment.state_directory().unwrap().exists());
}

#[test]
fn report_and_list_refuse_an_empty_catalog_without_initializing_it() {
    let (environment, _directory) = environment();
    let path = environment.catalog_path().unwrap();
    write(path.clone(), 0);
    for arguments in [&["report", "--scan", "scan_absent"][..], &["scan", "list"]] {
        let (status, response) = json(&environment, arguments);
        assert_eq!(status, ExitStatus::Failure, "{response}");
        assert_eq!(response["error"]["code"], "state_store_unavailable");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }
}

#[test]
fn a_catalog_writer_uses_the_active_history_revision() {
    let world = crate::intervention_tests::World::new();
    let directory = world.environment.state_directory().unwrap();
    world.activate(
        "schema_version = 1\n[history]\nmax_database_size = \"32MiB\"\n",
        "none",
    );
    let (options, retention) =
        svalnir_agent::client::storage::effective_catalog_limits(&directory).unwrap();
    let bytes = 32 * 1024 * 1024;
    assert_eq!(options.max_database_size.unwrap().get(), bytes);
    assert_eq!(
        retention.unwrap().max_used_size.unwrap().get(),
        bytes - bytes / 10
    );
}
