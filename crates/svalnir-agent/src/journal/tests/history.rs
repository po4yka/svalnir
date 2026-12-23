//! The deletion of the local history (`HIST-01`): the count with no
//! removal, and the shared function of the CLI and the window on a journal
//! file of a fixture state directory.

use svalnir_core::action::Journal as _;
use svalnir_core::authority::Generation;
use svalnir_core::grant::{BudgetGenerationRecord, GenerationBasis, IncidentBudget};
use svalnir_core::id::{ExecutorEpochId, OperationId};
use svalnir_core::policy::PolicyId;

use super::super::{AgentRecord, IncidentUsage, OperationJournal, PruneReport};
use super::acknowledgment::unknown_operation;
use super::incident::{disk_plan, run_disk_plan};
use super::{Fixture, admit, incident, wall};
use crate::client::history::{self, HistoryPrune, HistoryPruneError};
use crate::controller::{ControllerState, MemoryIncidentRecord};
use crate::store::tests::insert_series;
use crate::store::{Store, StoreOptions};

/// Whether the journal has the operation `id`.
fn present(journal: &OperationJournal, id: &str) -> bool {
    journal
        .operation(&OperationId::new(id).unwrap())
        .unwrap()
        .is_some()
}

/// A controller record whose open incident is `incident_1`.
fn controller_with_open_incident() -> ControllerState {
    ControllerState {
        memory_incident: Some(MemoryIncidentRecord {
            incident_id: incident(),
            budget: IncidentBudget {
                incident_id: incident(),
                policy: PolicyId::MemoryGuard,
                generation: Generation::new(1),
                history: vec![BudgetGenerationRecord {
                    generation: Generation::new(1),
                    basis: GenerationBasis::IncidentOpened,
                    authorized_by: None,
                    request_id: None,
                    started_at: wall(0),
                    final_usage: None,
                }],
                volatile_exception_at_open: false,
            },
            opened_in: ExecutorEpochId::new("epoch_1").unwrap(),
            established: true,
            unknown_outcome: false,
            unknown_effects: crate::controller::UnknownEffects::default(),
            observe_until: None,
            backoff: None,
            last_refusal: None,
            refusals: 0,
        }),
        ..ControllerState::default()
    }
}

/// A journal with one settled operation of `incident_1` and one operation
/// that is not settled.
fn journal_with_history(fixture: &Fixture) -> OperationJournal {
    let mut journal: OperationJournal = fixture.open();
    run_disk_plan(&mut journal, &disk_plan("plan_1", 1), "operation_1");
    admit(
        &mut journal,
        &disk_plan("plan_2", 1),
        "operation_2",
        "epoch_1",
    );
    // An `UnknownOutcome` operation, which keeps its leases until an
    // acknowledgment.
    unknown_operation(&mut journal, "plan_3", "operation_3");
    journal
}

/// The present time of a deletion: two days after the fixture times, so
/// that `wall(100)` is older than the youngest time of a deletion.
fn now() -> svalnir_core::time::WallTime {
    wall(2 * 86_400)
}

#[test]
fn a_preview_counts_what_a_prune_removes_and_removes_nothing() {
    let fixture = Fixture::new();
    let mut journal = journal_with_history(&fixture);
    let preview: PruneReport = journal.prune_preview(wall(100), 16, &[]).unwrap();
    assert_eq!(preview.operations, 1);
    // Nothing was removed.
    assert!(present(&journal, "operation_1"));
    assert_eq!(journal.prune_preview(wall(100), 16, &[]).unwrap(), preview);
    let report: PruneReport = journal.prune(wall(100), 16, &[]).unwrap();
    assert_eq!(report, preview);
    assert!(!present(&journal, "operation_1"));
    // The operation that is not settled stays.
    assert!(present(&journal, "operation_2"));
    // A second prune removes nothing.
    assert_eq!(
        journal.prune(wall(100), 16, &[]).unwrap(),
        PruneReport {
            operations: 0,
            rejections: 0,
            unused_plans: 0,
            requests: 0,
            incident_usage: 0,
        }
    );
}

#[test]
fn the_shared_deletion_counts_first_keeps_the_open_incident_and_deletes_once() {
    let fixture = Fixture::new();
    let mut journal = journal_with_history(&fixture);
    journal
        .put_agent_record(
            AgentRecord::Controller,
            &controller_with_open_incident(),
            None,
            wall(0),
        )
        .unwrap();
    drop(journal);
    let directory = fixture.directory.path();
    let now = now();

    let count: HistoryPrune = history::count(directory, wall(100), now).unwrap();
    assert_eq!(count.operations, 1);
    assert_eq!(count.incident_usage, 0);
    assert_eq!(count.open_incidents, 1);
    // No catalog store: no sample, and no store is made.
    assert_eq!(count.metric_samples, 0);
    assert!(!directory.join("catalog.sqlite").exists());
    // The count removed nothing.
    assert_eq!(history::count(directory, wall(100), now).unwrap(), count);

    let deleted: HistoryPrune = history::prune(directory, wall(100), now).unwrap();
    assert_eq!(deleted, count);
    let journal: OperationJournal = fixture.open();
    assert!(!present(&journal, "operation_1"));
    assert!(present(&journal, "operation_2"));
    // The `UnknownOutcome` operation stays.
    assert!(present(&journal, "operation_3"));
    // The usage row of the open incident stays.
    assert_eq!(
        journal
            .incident_usage(&incident(), Generation::new(1))
            .unwrap(),
        Some(IncidentUsage {
            slots: 0,
            work: super::charge(10, 1),
        })
    );
    drop(journal);
    // A second deletion deletes nothing.
    assert!(
        history::prune(directory, wall(100), now)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_unreadable_controller_record_or_a_later_time_deletes_nothing() {
    let fixture = Fixture::new();
    let mut journal = journal_with_history(&fixture);
    // A controller record of a different schema version.
    let mut state = controller_with_open_incident();
    state.schema_version += 1;
    journal
        .put_agent_record(AgentRecord::Controller, &state, None, wall(0))
        .unwrap();
    drop(journal);
    let directory = fixture.directory.path();
    assert!(matches!(
        history::prune(directory, wall(100), now()),
        Err(HistoryPruneError::ControllerUnreadable(_))
    ));
    // A time of less than one day before the present time, or after it.
    for before in [wall(86_401), wall(3 * 86_400)] {
        assert!(matches!(
            history::count(directory, before, now()),
            Err(HistoryPruneError::TooRecent)
        ));
    }
    let journal: OperationJournal = fixture.open();
    assert!(present(&journal, "operation_1"));
}

#[test]
fn a_state_directory_with_no_files_counts_zero_and_makes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let count = history::count(directory.path(), wall(100), now()).unwrap();
    assert!(count.is_empty());
    assert!(
        history::prune(directory.path(), wall(100), now())
            .unwrap()
            .is_empty()
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn with_no_controller_record_the_closed_incident_and_the_samples_go() {
    let fixture = Fixture::new();
    drop(journal_with_history(&fixture));
    let directory = fixture.directory.path();
    // A catalog store with samples at the Unix times 0 to 1199.
    let mut store =
        Store::open(&directory.join("catalog.sqlite"), &StoreOptions::default()).unwrap();
    insert_series(&mut store, 0..1_200);
    drop(store);
    let before = svalnir_core::time::WallTime::from_unix(700, 0).unwrap();
    let count: HistoryPrune = history::count(directory, before, now()).unwrap();
    // No operation of the journal is older than the Unix time 700.
    assert_eq!(count.operations, 0);
    assert_eq!(count.metric_samples, 700);
    let deleted: HistoryPrune = history::prune(directory, before, now()).unwrap();
    assert_eq!(deleted, count);
    // With the fixture time, the settled operation and the usage row of the
    // incident, which no controller record names as open, go.
    let deleted: HistoryPrune = history::prune(directory, wall(100), now()).unwrap();
    assert_eq!(deleted.operations, 1);
    assert_eq!(deleted.incident_usage, 1);
    assert_eq!(deleted.open_incidents, 0);
    assert_eq!(deleted.metric_samples, 500);
    let journal: OperationJournal = fixture.open();
    assert!(present(&journal, "operation_2"));
    assert!(present(&journal, "operation_3"));
    assert_eq!(
        journal
            .incident_usage(&incident(), Generation::new(1))
            .unwrap(),
        None
    );
    drop(journal);
    assert!(
        history::prune(directory, wall(100), now())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_totals_count_each_class_and_year_and_a_prune_keeps_them() {
    use svalnir_core::action::{ActionClass, Durability, Plan, PlanContent, TargetEffect};

    let fixture = Fixture::new();
    let mut journal = journal_with_history(&fixture);
    let base: PlanContent = super::file_content("plan_4", 1);
    let trash: Plan = Plan::seal(PlanContent {
        steps: base
            .steps
            .iter()
            .map(|step| svalnir_core::action::PlannedStep {
                action_class: ActionClass::MoveToTrash,
                ..step.clone()
            })
            .collect(),
        ..base
    })
    .unwrap();
    let mut moved = admit(&mut journal, &trash, "operation_4", "epoch_1");
    super::dispatch(&mut journal, &trash, &mut moved, "s0");
    let step = super::step_id("s0");
    moved
        .advance_step(
            &step,
            svalnir_core::action::StepState::Verifying,
            svalnir_core::action::DispatchState::Submitted,
            Durability::Durable,
        )
        .unwrap();
    moved
        .settle_step(
            &step,
            vec![super::result(
                "t0",
                TargetEffect::Trashed,
                Durability::Durable,
            )],
            Durability::Durable,
        )
        .unwrap();
    moved.settle().unwrap();
    journal.record_operation(&moved).unwrap();

    let before = journal.operation_totals().unwrap();
    let classes: Vec<(&str, i64)> = before
        .iter()
        .map(|row| (row.action_class.as_str(), row.year))
        .collect();
    let year: i64 = before[0].year;
    assert_eq!(
        classes,
        [("EvictRegenerableData", year), ("MoveToTrash", year)]
    );
    let evict = &before[0].totals;
    assert_eq!(evict.operations, 3);
    assert_eq!(evict.removed_bytes, 10);
    assert_eq!(evict.trashed_bytes, 0);
    assert_eq!(evict.not_established, 1);
    let moved_totals = &before[1].totals;
    assert_eq!(moved_totals.operations, 1);
    assert_eq!(moved_totals.trashed_bytes, 10);
    assert_eq!(moved_totals.removed_bytes, 0);

    assert_eq!(
        journal
            .prune_preview(wall(100), 16, &[])
            .unwrap()
            .operations,
        2
    );
    assert_eq!(journal.operation_totals().unwrap(), before);
    assert_eq!(journal.prune(wall(100), 16, &[]).unwrap().operations, 2);
    assert!(!present(&journal, "operation_1"));
    assert_eq!(journal.operation_totals().unwrap(), before);
    assert_eq!(journal.prune(wall(100), 16, &[]).unwrap().operations, 0);
    assert_eq!(fixture.open().operation_totals().unwrap(), before);
}

#[test]
fn a_failed_catalog_preview_reports_no_deletion() {
    let fixture = Fixture::new();
    drop(journal_with_history(&fixture));
    let directory = fixture.directory.path();
    std::fs::write(directory.join("catalog.sqlite"), b"invalid").unwrap();
    let error = history::count(directory, wall(100), now()).unwrap_err();
    assert!(matches!(error, HistoryPruneError::Preview(_)));
    assert!(error.to_string().contains("Nothing was deleted"));
    assert!(present(&fixture.open(), "operation_1"));
    let error = history::prune(directory, wall(100), now()).unwrap_err();
    assert!(matches!(error, HistoryPruneError::Store {journal, ..} if journal.operations == 1));
    assert!(!present(&fixture.open(), "operation_1"));
}

#[test]
fn a_failed_second_batch_preserves_the_committed_counts() {
    let fixture = Fixture::new();
    drop(fixture.open());
    let db = rusqlite::Connection::open(fixture.path()).unwrap();
    db.execute_batch("WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n < 501)
        INSERT INTO incident_usage SELECT printf('incident_%03d',n),1,0,0,0,1 FROM ids;
        CREATE TRIGGER stop_last BEFORE DELETE ON incident_usage WHEN OLD.incident_id = 'incident_501'
        BEGIN SELECT RAISE(ABORT, 'failed second batch'); END;").unwrap();
    let error = history::prune(fixture.directory.path(), wall(100), now()).unwrap_err();
    assert!(
        matches!(error, HistoryPruneError::JournalBatch {committed, ..} if committed.incident_usage == 500)
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM incident_usage", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn the_store_error_includes_the_committed_sample_batches() {
    let fixture = Fixture::new();
    let directory = fixture.directory.path();
    let path = directory.join("catalog.sqlite");
    let mut store = Store::open(&path, &StoreOptions::default()).unwrap();
    insert_series(&mut store, 0..501);
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop_last BEFORE DELETE ON metric_sample WHEN OLD.captured_unix_s = 500
        BEGIN SELECT RAISE(ABORT, 'failed second batch'); END;",
    )
    .unwrap();
    let error = history::prune(directory, wall(100), now()).unwrap_err();
    assert!(
        matches!(error, HistoryPruneError::Store {journal, ..} if journal.metric_samples == 500)
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM metric_sample", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}
