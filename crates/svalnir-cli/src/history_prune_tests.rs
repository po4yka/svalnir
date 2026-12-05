//! `history prune --before TIME` (`HIST-01`): the count first, the
//! question, and a deletion of the settled history only.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::intervention_tests::{World, json, run};
use crate::output::ExitStatus;

/// A world with one settled permanent removal in the journal, and a clock
/// of `history prune` two days later, so that the removal is older than
/// the youngest time of a deletion.
fn world_with_one_operation() -> (World, String) {
    let (mut world, _tree, plan) = World::with_plan("permanent");
    world.environment.seams.test.wall_offset = Some(std::time::Duration::from_hours(48));
    let apply = json(
        &world.environment,
        &["clean", "apply", "--plan", &plan, "--yes"],
    );
    assert_eq!(apply.status, ExitStatus::Success, "{}", apply.stdout);
    let operation: String = apply.result()["operation"]["operation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (world, operation)
}

fn answers(world: &mut World, answers: &[&str]) {
    world.environment.seams.test.answers = Some(Arc::new(Mutex::new(
        answers
            .iter()
            .map(|answer| (*answer).to_owned())
            .collect::<VecDeque<String>>(),
    )));
}

fn history_count(world: &World) -> usize {
    let history = json(&world.environment, &["history"]);
    assert_eq!(history.status, ExitStatus::Success, "{}", history.stdout);
    history.result()["records"].as_array().unwrap().len()
}

fn error_code(outcome: &crate::intervention_tests::Outcome) -> Value {
    outcome.envelope()["error"]["code"].clone()
}

#[test]
fn a_deletion_needs_an_approval_and_deletes_nothing_without_one() {
    let (mut world, _operation) = world_with_one_operation();
    // No terminal and no `--yes`: refused, nothing deleted.
    let refused = json(&world.environment, &["history", "prune", "--before", "1d"]);
    assert_eq!(
        refused.status,
        ExitStatus::Unavailable,
        "{}",
        refused.stdout
    );
    assert_eq!(error_code(&refused), "approval_required");
    assert_eq!(history_count(&world), 1);
    // A "no" deletes nothing; the question has the count first.
    answers(&mut world, &["no"]);
    let declined = run(&world.environment, &["history", "prune", "--before", "1d"]);
    assert_eq!(
        declined.status,
        ExitStatus::Unavailable,
        "{}",
        declined.stderr
    );
    assert!(
        declined.stderr.contains("Settled operations          1"),
        "{}",
        declined.stderr
    );
    assert!(
        declined
            .stderr
            .contains(super::commands::history::PRUNE_QUESTION),
        "{}",
        declined.stderr
    );
    assert_eq!(history_count(&world), 1);
}

#[test]
fn an_approved_deletion_removes_the_settled_operation_and_a_second_one_nothing() {
    let (mut world, operation) = world_with_one_operation();
    answers(&mut world, &["yes"]);
    let deleted = json(&world.environment, &["history", "prune", "--before", "1d"]);
    assert_eq!(deleted.status, ExitStatus::Success, "{}", deleted.stdout);
    let result = deleted.result();
    assert_eq!(result["approval"], "answered");
    assert_eq!(result["count"]["operations"], 1);
    assert_eq!(result["deleted"]["operations"], 1);
    assert_eq!(history_count(&world), 0);
    let show = json(
        &world.environment,
        &["operations", "show", "--operation", &operation],
    );
    assert_ne!(show.status, ExitStatus::Success, "{}", show.stdout);
    // A second deletion deletes nothing and asks nothing.
    world.environment.seams.test.answers = None;
    let again = run(&world.environment, &["history", "prune", "--before", "1d"]);
    assert_eq!(again.status, ExitStatus::Success, "{}", again.stderr);
    assert!(
        again.stdout.starts_with("Nothing to delete before "),
        "{}",
        again.stdout
    );
}

#[test]
fn the_flag_approves_and_a_later_time_or_a_bad_value_is_refused() {
    let (world, _operation) = world_with_one_operation();
    // A time before the operation deletes nothing.
    let earlier = json(
        &world.environment,
        &[
            "history",
            "prune",
            "--before",
            "2000-01-01T00:00:00Z",
            "--yes",
        ],
    );
    assert_eq!(earlier.status, ExitStatus::Success, "{}", earlier.stdout);
    assert_eq!(earlier.result()["deleted"], Value::Null);
    assert_eq!(earlier.result()["approval"], "not_needed");
    // A time after the present time, a time of less than one day before it,
    // and text that is not a time.
    for before in ["9999-01-01T00:00:00Z", "23h", "yesterday"] {
        let refused = json(
            &world.environment,
            &["history", "prune", "--before", before, "--yes"],
        );
        assert_eq!(refused.status, ExitStatus::Usage, "{}", refused.stdout);
        assert_eq!(error_code(&refused), "invalid_arguments");
    }
    assert_eq!(history_count(&world), 1);
    let flagged = json(
        &world.environment,
        &["history", "prune", "--before", "1d", "--yes"],
    );
    assert_eq!(flagged.status, ExitStatus::Success, "{}", flagged.stdout);
    assert_eq!(flagged.result()["approval"], "flag");
    assert_eq!(history_count(&world), 0);
}

#[test]
fn the_totals_keep_the_removal_after_a_deletion_of_the_history() {
    let (world, _operation) = world_with_one_operation();
    let read = |world: &World| {
        let outcome = json(&world.environment, &["history", "--totals"]);
        assert_eq!(outcome.status, ExitStatus::Success, "{}", outcome.stdout);
        assert_eq!(outcome.result()["journal"], "present");
        outcome.result()["totals"].clone()
    };
    let before: Value = read(&world);
    let rows = before.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{before}");
    let row = &rows[0];
    assert_eq!(row["action_class"], "DeleteSelectedFiles", "{row}");
    assert_eq!(row["operations"], 1);
    assert!(row["removed_bytes"].as_u64().unwrap() > 0, "{row}");
    assert_eq!(row["trashed_bytes"], 0);
    for key in [
        "unmeasured_results",
        "capacity_change_bytes",
        "capacity_observations",
        "not_established",
        "year",
    ] {
        assert!(row.get(key).is_some(), "{key}: {row}");
    }
    let pruned = json(
        &world.environment,
        &["history", "prune", "--before", "1d", "--yes"],
    );
    assert_eq!(pruned.status, ExitStatus::Success, "{}", pruned.stdout);
    assert_eq!(history_count(&world), 0);
    assert_eq!(read(&world), before);
    let refused = json(&world.environment, &["history", "--totals", "--limit", "3"]);
    assert_ne!(refused.status, ExitStatus::Success);
}
