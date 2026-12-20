use super::{ExitStatus, Outcome, World, json};
use std::fs;
use std::sync::Arc;
use svalnir_agent::rules::fixture::FixtureEnvironment;
use svalnir_agent::scan::FullDiskAccess;

fn fixture() -> World {
    let mut world = World::new();
    let root = world.path("home/.Trash");
    fs::create_dir_all(root.join("safe")).unwrap();
    fs::write(root.join("safe/child"), b"child").unwrap();
    fs::write(root.join("one"), b"hello").unwrap();
    fs::write(root.join(".DS_Store"), b"system").unwrap();
    world.environment.seams.test.trash_directory = Some(root);
    world.environment.seams.test.full_disk_access = Some(FullDiskAccess::Granted);
    world.environment.seams.test.discovery_environment = Some(crate::seams::TestEnvironment(
        Arc::new(FixtureEnvironment::days_later(0)),
    ));
    world.activate("schema_version = 1\n", "none");
    world
}

fn review(world: &World, name: Option<&str>) -> Outcome {
    let mut args = vec!["clean", "plan", "--mode", "permanent", "--trash"];
    if let Some(name) = name {
        args.extend(["--entry", name]);
    }
    json(&world.environment, &args)
}

fn apply(world: &World, plan: &Outcome) -> Outcome {
    assert_eq!(plan.status, ExitStatus::Success, "{}", plan.stdout);
    let result = plan.result();
    let id = result["explanation"]["plan"]["plan_id"].as_str().unwrap();
    json(
        &world.environment,
        &["clean", "apply", "--plan", id, "--yes"],
    )
}

fn skipped(world: &World, plan: &Outcome, expected: &str) {
    let result = apply(world, plan);
    let operation = &result.result()["operation"];
    assert_eq!(operation["state"], "NoAction", "{operation}");
    let target = &operation["target_results"][0];
    assert_eq!(target["effect"], "Skipped", "{target}");
    assert_eq!(target["failure"]["dispatch"], "not_submitted");
    assert_eq!(target["failure"]["code"], expected, "{target}");
}

#[test]
fn trash_only_removes_reviewed_names_and_measures_capacity() {
    let world = fixture();
    let listed = review(&world, None);
    assert_eq!(listed.result()["candidates"].as_array().unwrap().len(), 2);
    fs::write(world.path("home/.Trash/new"), b"new").unwrap();
    for name in ["new", "safe/child", "../one", ".DS_Store", "./one"] {
        assert_ne!(
            review(&world, Some(name)).status,
            ExitStatus::Success,
            "{name}"
        );
    }
    let result = apply(&world, &review(&world, Some("safe")));
    assert_eq!(result.status, ExitStatus::Success, "{}", result.stdout);
    assert!(!world.path("home/.Trash/safe").exists());
    assert!(world.path("home/.Trash/new").exists());
    assert!(world.path("home/.Trash/one").exists());
    let operation = &result.result()["operation"];
    assert_eq!(operation["effects"]["permanently_removed"], 1);
    assert!(
        !operation["resource_effects"].as_array().unwrap().is_empty(),
        "{operation}"
    );
}

#[test]
fn trash_review_requires_consent_and_refuses_changed_or_unlisted_entries() {
    let mut world = fixture();
    assert_eq!(
        review(&world, Some("one")).error_code(),
        "trash_review_required"
    );
    world.environment.seams.test.full_disk_access = Some(FullDiskAccess::Unknown);
    assert_eq!(review(&world, None).error_code(), "consent_required");
    world.environment.seams.test.full_disk_access = Some(FullDiskAccess::Granted);
    review(&world, None).result();
    let one = world.path("home/.Trash/one");
    fs::rename(&one, world.path("old")).unwrap();
    fs::write(&one, b"hello").unwrap();
    assert_eq!(
        review(&world, Some("one")).error_code(),
        "trash_entry_changed"
    );
    review(&world, None).result();
    let planned = review(&world, Some("one"));
    fs::rename(&one, world.path("newer")).unwrap();
    fs::write(&one, b"kept").unwrap();
    skipped(&world, &planned, "target_identity_changed");
    assert_eq!(fs::read(one).unwrap(), b"kept");
}

#[test]
fn trash_refuses_repositories_and_checks_for_open_files_before_dispatch() {
    use svalnir_agent::rules::fixture::FixtureUse;
    let mut world = fixture();
    let evidence = FixtureEnvironment::days_later(0);
    world.environment.seams.test.discovery_environment =
        Some(crate::seams::TestEnvironment(Arc::new(evidence.clone())));
    fs::create_dir_all(world.path("home/.Trash/safe/.git")).unwrap();
    review(&world, None).result();
    assert_ne!(review(&world, Some("safe")).status, ExitStatus::Success);
    let planned = review(&world, Some("one"));
    evidence.set_use(FixtureUse::InUse);
    assert_eq!(review(&world, Some("one")).error_code(), "unit_in_use");
    skipped(&world, &planned, "unit_in_use");
    assert!(world.path("home/.Trash/one").is_file());
}

fn transfer() -> (World, String, std::path::PathBuf) {
    let world = fixture();
    let original = world.path("source/sub/keep.txt");
    fs::create_dir_all(original.parent().unwrap()).unwrap();
    fs::write(&original, b"original data").unwrap();
    let scan = world.scan(&world.path("source"));
    let plan = super::plan_with(&world, &scan, "trash", &[&original]);
    let moved = apply(&world, &plan);
    assert_eq!(moved.status, ExitStatus::Success, "{}", moved.stdout);
    assert!(!original.exists());
    let op = moved.result()["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (world, op, original)
}

fn restore(world: &World, operation: &str) -> Outcome {
    json(
        &world.environment,
        &[
            "clean",
            "plan",
            "--mode",
            "restore",
            "--operation",
            operation,
        ],
    )
}

#[test]
fn restore_returns_only_the_recorded_item_and_records_its_own_effect() {
    let (world, op, original) = transfer();
    let plan = restore(&world, &op);
    assert_eq!(plan.status, ExitStatus::Success, "{}", plan.stdout);
    let explanation = &plan.result()["explanation"];
    assert_eq!(explanation["mode"]["mode"], "restore");
    assert_eq!(
        explanation["targets"][0]["restore"]["destination"]["value"],
        original.to_str().unwrap()
    );
    let id = explanation["plan"]["plan_id"].as_str().unwrap();
    let denied = json(
        &world.environment,
        &[
            "clean",
            "apply",
            "--plan",
            id,
            "--coding-agent",
            "--digest",
            explanation["plan"]["digest"].as_str().unwrap(),
            "--yes",
        ],
    );
    assert_eq!(denied.error_code(), "mode_not_permitted");
    assert!(!original.exists());
    let result = apply(&world, &plan);
    assert_eq!(result.status, ExitStatus::Success, "{}", result.stdout);
    let restored = &result.result()["operation"];
    assert_eq!(restored["effects"]["restored"], 1, "{restored}");
    assert_eq!(restored["effects"]["permanently_removed"], 0);
    assert_ne!(restored["operation_id"], op);
    assert_eq!(fs::read(original).unwrap(), b"original data");
    assert!(world.path("home/.Trash/one").exists());
    assert_eq!(apply(&world, &plan).result()["existing_operation"], true);
    assert_eq!(restore(&world, &op).error_code(), "trash_item_changed");
}

#[test]
fn restore_refuses_an_occupied_path_at_review_and_at_apply() {
    let (world, op, original) = transfer();
    let plan = restore(&world, &op);
    fs::write(&original, b"new").unwrap();
    assert_eq!(
        restore(&world, &op).error_code(),
        "restore_destination_occupied"
    );
    assert_ne!(apply(&world, &plan).status, ExitStatus::Success);
    assert_eq!(fs::read(original).unwrap(), b"new");
}

#[test]
fn restore_refuses_a_missing_or_replaced_parent() {
    let (world, op, original) = transfer();
    let plan = restore(&world, &op);
    let parent = original.parent().unwrap();
    fs::rename(parent, world.path("old-parent")).unwrap();
    assert_eq!(
        restore(&world, &op).error_code(),
        "restore_parent_unavailable"
    );
    fs::create_dir(parent).unwrap();
    assert_ne!(apply(&world, &plan).status, ExitStatus::Success);
    assert!(!original.exists());
}

#[test]
fn restore_refuses_a_replacement_in_the_trash() {
    let (world, op, original) = transfer();
    let plan = restore(&world, &op);
    let mut found = false;
    for entry in fs::read_dir(world.path("home/.Trash")).unwrap() {
        let item = entry.unwrap();
        if item
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"keep.txt.")
        {
            found = true;
            fs::rename(item.path(), world.path("saved")).unwrap();
            fs::write(item.path(), b"original data").unwrap();
        }
    }
    assert!(found);
    assert_eq!(restore(&world, &op).error_code(), "trash_item_changed");
    skipped(&world, &plan, "target_identity_changed");
    assert!(!original.exists());
}

#[test]
fn local_trash_plans_cannot_delegate_access_to_another_process() {
    let (world, op, original) = transfer();
    review(&world, None).result();
    let remove = review(&world, Some("one"));
    let put_back = restore(&world, &op);
    let _lock = super::CoordinatorLock::try_acquire(
        &world.path("state/operations.sqlite"),
        svalnir_agent::journal::CoordinatorRole::Agent,
    )
    .unwrap();
    for plan in [remove, put_back] {
        assert_eq!(
            apply(&world, &plan).error_code(),
            "local_trash_coordinator_busy"
        );
    }
    assert!(world.path("home/.Trash/one").exists());
    assert!(!original.exists());
}

#[test]
fn restore_refuses_changes_below_a_reviewed_directory() {
    let world = fixture();
    let original = world.path("source/sub");
    fs::create_dir_all(&original).unwrap();
    fs::write(original.join("item"), b"original").unwrap();
    let scan = world.scan(&world.path("source"));
    let moved = apply(
        &world,
        &super::plan_with(&world, &scan, "trash", &[&original]),
    );
    let result = moved.result();
    let operation = &result["operation"];
    let plan = restore(&world, operation["operation_id"].as_str().unwrap());
    let item = fs::read_dir(world.path("home/.Trash"))
        .unwrap()
        .map(|e| e.unwrap().path().join("item"))
        .find(|p| p.is_file())
        .unwrap();
    fs::write(&item, b"changed after approval").unwrap();
    skipped(&world, &plan, "tree_changed");
    assert!(!original.exists());
    assert_eq!(fs::read(item).unwrap(), b"changed after approval");
}

#[test]
fn restore_approval_distinguishes_the_trash_from_the_destination() {
    let (mut world, op, original) = transfer();
    let plan = restore(&world, &op).result();
    let id = plan["explanation"]["plan"]["plan_id"].as_str().unwrap();
    world.environment.seams.test.answers = Some(Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::from(["no".to_owned()]),
    )));
    let declined = json(&world.environment, &["clean", "apply", "--plan", id]);
    assert_eq!(declined.error_code(), "approval_declined");
    assert!(declined.stderr.contains("Source Trash:"));
    assert!(declined.stderr.contains("Restore to"));
    assert!(declined.stderr.contains(original.to_str().unwrap()));
    assert!(!declined.stderr.contains("no entry outside it is changed"));
    assert!(!original.exists());
}

#[test]
fn trash_commands_refuse_unrelated_clear_authorization() {
    let world = fixture();
    for args in [
        &[
            "clean",
            "plan",
            "--mode",
            "restore",
            "--operation",
            "op",
            "--include-clear",
        ][..],
        &[
            "clean",
            "plan",
            "--mode",
            "permanent",
            "--trash",
            "--include-clear",
        ],
    ] {
        assert_eq!(json(&world.environment, args).status, ExitStatus::Usage);
    }
    assert!(world.path("home/.Trash/one").exists());
}
