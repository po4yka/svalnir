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
    assert_ne!(apply(&world, &planned).status, ExitStatus::Success);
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
    assert_ne!(apply(&world, &planned).status, ExitStatus::Success);
    assert!(world.path("home/.Trash/one").is_file());
}
