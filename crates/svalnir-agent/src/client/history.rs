//! The deletion of the local history before a time
//! (`docs/ACTION_CONTRACTS.md` section 12, "Deletion of the local
//! history"), for the CLI (`history prune`) and the window (History).
//!
//! The deletion removes only settled records and metric samples before the
//! time: [`OperationJournal::prune`] keeps each operation that is not
//! settled, which includes each `UnknownOutcome` operation, and the usage
//! row of each open incident of the controller record of the agent. The
//! count comes first: [`count`] runs the same deletion in a transaction
//! that it rolls back, so the count and the deletion use one rule. A second
//! deletion with the same time removes nothing. The time is at least
//! [`MIN_AGE`] before the present time.

use std::path::{Path, PathBuf};

use svalnir_core::id::IncidentId;
use svalnir_core::time::WallTime;

use crate::controller::{CONTROLLER_STATE_VERSION, ControllerState};
use crate::journal::{
    AgentRecord, JournalOptions, OperationJournal, OperationJournalError, PruneReport,
};
use crate::store::{Store, StoreError, StoreOptions};

/// The name of the journal in the state directory.
const JOURNAL_FILE: &str = "operations.sqlite";
/// The name of the catalog store in the state directory.
const CATALOG_FILE: &str = "catalog.sqlite";

/// The largest number of records of each kind that the count examines.
const COUNT_LIMIT: u32 = 1_000_000;

/// The number of records of each kind in one transaction of the deletion,
/// so that the deletion does not hold the write lock of the journal for a
/// long time while the agent runs.
const BATCH_LIMIT: u32 = 500;

/// The largest number of transactions of one deletion.
const MAX_BATCHES: u32 = 10_000;

/// The youngest time of a deletion: one day before the present time. A
/// client that waits for a request or an operation reads its record
/// within this time, so a deletion never removes a record that a client
/// still waits for (`OperationJournal::prune` needs a time that is older
/// than the validity of each request that can arrive).
pub const MIN_AGE: std::time::Duration = std::time::Duration::from_hours(24);

/// What a deletion removes, or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct HistoryPrune {
    /// The settled operations, with their steps, their observations, and
    /// their plans.
    pub operations: u64,
    /// The plans of recorded rejections.
    pub rejected_plans: u64,
    /// The plans that no apply consumed.
    pub unused_plans: u64,
    /// The completed requests of the queue.
    pub requests: u64,
    /// The usage rows of closed incidents.
    pub incident_usage: u64,
    /// The metric samples of the catalog store.
    pub metric_samples: u64,
    /// The open incidents whose usage rows the deletion keeps.
    pub open_incidents: u64,
}

impl HistoryPrune {
    /// Whether the deletion removes nothing.
    pub const fn is_empty(&self) -> bool {
        self.operations == 0
            && self.rejected_plans == 0
            && self.unused_plans == 0
            && self.requests == 0
            && self.incident_usage == 0
            && self.metric_samples == 0
    }
}

/// Why the count or deletion failed and which batches were committed.
#[derive(Debug, thiserror::Error)]
pub enum HistoryPruneError {
    /// The time is later than [`MIN_AGE`] before the present time.
    #[error("the time is less than one day before the present time")]
    TooRecent,
    /// The controller record of the agent cannot be read, so the open
    /// incidents are not known.
    #[error("the controller record cannot be read: {0}")]
    ControllerUnreadable(String),
    /// The journal gave an error.
    #[error("the journal gave an error")]
    Journal(#[source] OperationJournalError),
    #[error("the journal failed during deletion: {error}. {committed}")]
    JournalBatch {
        #[source]
        error: OperationJournalError,
        committed: Box<HistoryPrune>,
    },
    #[error("the catalog count failed: {0}. Nothing was deleted.")]
    Preview(#[source] StoreError),
    #[error("the catalog store failed: {error}. {journal}")]
    Store {
        #[source]
        error: StoreError,
        journal: Box<HistoryPrune>,
    },
    #[error("the catalog limits are unavailable: {0}. Nothing was deleted.")]
    Limits(String),
}

impl std::fmt::Display for HistoryPrune {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The journal deleted {} settled operations, {} plans, {} requests, and {} usage rows. The catalog deleted {} metric samples.",
            self.operations,
            self.rejected_plans.saturating_add(self.unused_plans),
            self.requests,
            self.incident_usage,
            self.metric_samples
        )
    }
}

fn add(total: u64, count: usize) -> u64 {
    total.saturating_add(u64::try_from(count).unwrap_or(u64::MAX))
}

/// The open incidents of the controller record. No record: none.
fn open_incidents(journal: &OperationJournal) -> Result<Vec<IncidentId>, HistoryPruneError> {
    match journal.agent_record::<ControllerState>(AgentRecord::Controller) {
        Ok(None) => Ok(Vec::new()),
        Ok(Some(stored)) if stored.record.schema_version == CONTROLLER_STATE_VERSION => {
            Ok(stored.record.open_incident_ids())
        }
        Ok(Some(stored)) => Err(HistoryPruneError::ControllerUnreadable(format!(
            "the record has the schema version {}",
            stored.record.schema_version
        ))),
        Err(error) => Err(HistoryPruneError::ControllerUnreadable(error.to_string())),
    }
}

/// Runs the journal part. `commit` false counts in one transaction that is
/// rolled back; `commit` true deletes in batches of one transaction each.
fn journal_part(
    state_directory: &Path,
    before: WallTime,
    commit: bool,
    prune: &mut HistoryPrune,
) -> Result<(), HistoryPruneError> {
    let path: PathBuf = state_directory.join(JOURNAL_FILE);
    if !path.exists() {
        return Ok(());
    }
    let mut journal: OperationJournal = OperationJournal::open(&path, &JournalOptions::default())
        .map_err(HistoryPruneError::Journal)?;
    let open: Vec<IncidentId> = open_incidents(&journal)?;
    prune.open_incidents = add(0, open.len());
    if !commit {
        let report: PruneReport = journal
            .prune_preview(before, COUNT_LIMIT, &open)
            .map_err(HistoryPruneError::Journal)?;
        add_report(prune, &report);
        return Ok(());
    }
    for _ in 0..MAX_BATCHES {
        let report: PruneReport = journal.prune(before, BATCH_LIMIT, &open).map_err(|error| {
            HistoryPruneError::JournalBatch {
                error,
                committed: Box::new(*prune),
            }
        })?;
        add_report(prune, &report);
        let limit: usize = usize::try_from(BATCH_LIMIT).unwrap_or(usize::MAX);
        let full: bool = [
            report.operations,
            report.rejections,
            report.unused_plans,
            report.requests,
            report.incident_usage,
        ]
        .iter()
        .any(|count| *count >= limit);
        if !full {
            break;
        }
    }
    Ok(())
}

/// Adds the counts of one prune call.
fn add_report(prune: &mut HistoryPrune, report: &PruneReport) {
    prune.operations = add(prune.operations, report.operations);
    prune.rejected_plans = add(prune.rejected_plans, report.rejections);
    prune.unused_plans = add(prune.unused_plans, report.unused_plans);
    prune.requests = add(prune.requests, report.requests);
    prune.incident_usage = add(prune.incident_usage, report.incident_usage);
}

/// Runs the store part.
fn store_part(
    state_directory: &Path,
    before: WallTime,
    commit: Option<&StoreOptions>,
    prune: &mut HistoryPrune,
) -> Result<(), HistoryPruneError> {
    let path: PathBuf = state_directory.join(CATALOG_FILE);
    if !path.exists() {
        return Ok(());
    }
    let Some(options) = commit else {
        prune.metric_samples = Store::open_read_only(&path)
            .and_then(|store| store.count_samples_before(before))
            .map_err(HistoryPruneError::Preview)?;
        return Ok(());
    };
    let mut store = Store::open(&path, options).map_err(|error| HistoryPruneError::Store {
        error,
        journal: Box::new(*prune),
    })?;
    prune.metric_samples =
        store
            .delete_samples_before(before)
            .map_err(|failure| HistoryPruneError::Store {
                error: failure.error,
                journal: Box::new(HistoryPrune {
                    metric_samples: failure.deleted,
                    ..*prune
                }),
            })?;
    Ok(())
}

/// Refuses a time later than [`MIN_AGE`] before `now`.
fn checked(before: WallTime, now: WallTime) -> Result<(), HistoryPruneError> {
    let seconds: i64 = i64::try_from(MIN_AGE.as_secs()).unwrap_or(i64::MAX);
    let youngest: Option<WallTime> = now
        .unix_seconds()
        .checked_sub(seconds)
        .and_then(|youngest| WallTime::from_unix(youngest, now.subsecond_nanoseconds()).ok());
    match youngest {
        Some(youngest) if before <= youngest => Ok(()),
        _ => Err(HistoryPruneError::TooRecent),
    }
}

/// Counts what [`prune`] removes for `before`, and removes nothing. With no
/// journal and no catalog store, each count is zero and nothing is made.
///
/// # Errors
///
/// Returns a [`HistoryPruneError`]; nothing was removed.
pub fn count(
    state_directory: &Path,
    before: WallTime,
    now: WallTime,
) -> Result<HistoryPrune, HistoryPruneError> {
    checked(before, now)?;
    let mut prune: HistoryPrune = HistoryPrune::default();
    journal_part(state_directory, before, false, &mut prune)?;
    store_part(state_directory, before, None, &mut prune)?;
    Ok(prune)
}

/// Removes the settled operation records and the metric samples before
/// `before`, and returns what it removed. It makes no file. The journal
/// part runs in batches of one transaction each.
///
/// # Errors
///
/// Returns a [`HistoryPruneError`]. The batches of the journal that were
/// committed before an error stay removed; a store error carries what the
/// journal part removed.
pub fn prune(
    state_directory: &Path,
    before: WallTime,
    now: WallTime,
) -> Result<HistoryPrune, HistoryPruneError> {
    checked(before, now)?;
    let (options, _) = super::storage::effective_catalog_limits(state_directory)
        .map_err(HistoryPruneError::Limits)?;
    let mut prune: HistoryPrune = HistoryPrune::default();
    journal_part(state_directory, before, true, &mut prune)?;
    store_part(state_directory, before, Some(&options), &mut prune)?;
    Ok(prune)
}
