use serde_json::Value;

use crate::app_tests::{World, json};
use crate::output::ExitStatus;

#[test]
fn apps_storage_lists_each_bundle_with_separate_sizes() {
    let world = World::new();
    world.bundle("Small", "com.example.Small");
    world.bundle("Large", "com.example.Large");
    world.write(
        "Library/Caches/com.example.Large/blob",
        &vec![1_u8; 200_000],
    );
    let outcome = json(&world.environment, &["apps", "storage"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    let keys = |value: &Value| -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(
        keys(&result),
        [
            "applications",
            "folders",
            "full_disk_access",
            "note",
            "truncated"
        ]
    );
    let applications = result["applications"].as_array().unwrap();
    assert_eq!(applications.len(), 2, "{result}");
    assert_eq!(
        keys(&applications[0]),
        [
            "apple",
            "bundle_size",
            "data_entries",
            "data_size",
            "folder",
            "identifier",
            "last_used",
            "name",
            "path"
        ]
    );
    assert_eq!(applications[0]["identifier"], "com.example.Large");
    assert!(applications[0]["data_entries"].as_u64().unwrap() >= 1);
    assert!(applications[0]["data_size"]["bytes"].as_u64().unwrap() >= 200_000);
    assert_eq!(applications[1]["identifier"], "com.example.Small");
    assert_eq!(applications[1]["data_size"], Value::Null);
    assert!(applications[1]["bundle_size"]["bytes"].as_u64().unwrap() >= 3_000);
    assert_eq!(applications[1]["last_used"], Value::Null);
}

#[test]
fn apps_orphans_lists_an_old_unclaimed_entry_only() {
    let world = World::new();
    world.bundle("Owned", "com.example.Owned");
    let old = std::time::SystemTime::now() - std::time::Duration::from_hours(2160);
    for relative in [
        "Library/Caches/com.example.Owned/blob",
        "Library/Caches/com.example.Gone/blob",
        "Library/Caches/com.apple.Thing/blob",
    ] {
        let path = world.write(relative, b"data");
        std::fs::File::open(path.parent().unwrap())
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
    }
    world.write("Library/Logs/com.example.Recent/log", b"x");
    let outcome = json(&world.environment, &["apps", "orphans"]);
    assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
    let result: Value = outcome.result();
    let names: Vec<&str> = result["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["com.example.Gone"], "{result}");
    assert_eq!(result["recent_left_out"], 1);
    assert_eq!(result["launch_services"], "not_read");
    assert!(
        result["entries"][0]["evidence"]
            .as_str()
            .unwrap()
            .contains("weak evidence")
    );
}
