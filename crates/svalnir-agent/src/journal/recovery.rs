//! The queries of restart reconciliation.
//!
//! A restart reads each operation that is not settled with what the
//! journal recorded before the stop. The records are evidence. They do not
//! show that an external call did or did not occur after a consumed
//! dispatch, and no function of this module changes a record.

use rusqlite::params;
use svalnir_core::action::{Operation, RequestEnvelope, Step, StepState, TargetBinding};
use svalnir_core::id::{ExecutorEpochId, IncidentId, OperationId, StepId};

use super::error::OperationJournalError;
use super::{OperationJournal, decode, row};

/// The last trustworthy record of a step that is not settled, as the
/// recovery matrix of `docs/ACTION_CONTRACTS.md` section 12 names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPosition {
    /// The step is admitted and has no intent. No call was issued.
    Admitted,
    /// The step has a durable intent, and its dispatch was not consumed.
    /// No call was issued. The intent is not evidence that the execution
    /// is necessary now.
    IntentCommitted,
    /// The dispatch was consumed, and the journal has no submission and no
    /// outcome. A call was possibly issued.
    DispatchConsumed,
    /// The call was submitted, and the journal has no conclusive outcome.
    Submitted,
    /// The step has the state `UnknownOutcome`. It keeps that state until
    /// evidence settles it.
    UnknownOutcome,
    /// The record has a value that this build does not recognize. It
    /// supports no conclusion.
    Unrecognized,
}

/// One step that is not settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRecovery {
    /// The step record.
    pub step: Step,
    /// The intent: the request envelope with the target evidence, the
    /// budget reservation, and the leases.
    pub intent: Option<RequestEnvelope>,
    /// Whether the dispatch of the step was consumed. A consumed step is
    /// not submitted again.
    pub dispatch_consumed: bool,
    /// The last trustworthy record.
    pub position: RecoveryPosition,
}

/// One operation that is not settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// The operation with each step.
    pub operation: Operation,
    /// Whether the operation has a durable stop fence.
    pub stop_fence: bool,
    /// The steps that are not settled, in execution sequence.
    pub unsettled_steps: Vec<StepRecovery>,
}

/// An operation that is not settled and whose record this build cannot
/// read: a record of a form that the build does not recognize, or one that
/// does not pass the check of its type. Reconciliation writes no result for
/// it, and its leases stay held (`docs/ACTION_CONTRACTS.md` section 12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableOperation {
    /// The identity of the operation, when its column can be read.
    pub operation_id: Option<OperationId>,
    /// The targets of the step intents that can be read: the targets that
    /// a call of the operation can have changed. Empty when no intent can
    /// be read.
    pub targets: Vec<TargetBinding>,
}

/// Whether an error is about the content of one record, and not about the
/// storage: the other records can still be read.
fn is_record_error(error: &OperationJournalError) -> bool {
    matches!(
        error,
        OperationJournalError::Decode { .. }
            | OperationJournalError::PlanVersion { .. }
            | OperationJournalError::InvalidRow { .. }
    )
}

/// One consumed dispatch of an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedDispatch {
    /// The operation.
    pub operation_id: OperationId,
    /// The step.
    pub step_id: StepId,
    /// The executor lifetime that admitted the operation.
    pub executor_epoch: ExecutorEpochId,
    /// The intent, which has the budget reservation that the consumption
    /// charged.
    pub intent: RequestEnvelope,
}

fn position_of(step: &Step, dispatch_consumed: bool) -> RecoveryPosition {
    match step.progress().state() {
        StepState::Admitted if dispatch_consumed => RecoveryPosition::Unrecognized,
        StepState::Admitted => RecoveryPosition::Admitted,
        StepState::IntentCommitted if dispatch_consumed => RecoveryPosition::DispatchConsumed,
        StepState::IntentCommitted => RecoveryPosition::IntentCommitted,
        StepState::DispatchConsumed => RecoveryPosition::DispatchConsumed,
        StepState::Verifying => RecoveryPosition::Submitted,
        StepState::UnknownOutcome => RecoveryPosition::UnknownOutcome,
        _ => RecoveryPosition::Unrecognized,
    }
}

/// The row identities of the operations that a reconciliation reads, the
/// oldest first, to a maximum of `limit`: each operation that is not
/// settled and that no user acknowledged.
///
/// An acknowledged operation stays `UnknownOutcome` and holds nothing, so
/// a reconciliation has no work for it. It is not in the list, so that the
/// acknowledged operations do not use the bound of a reconciliation.
fn reconcilable_rows(
    connection: &rusqlite::Connection,
    after: i64,
    limit: usize,
) -> Result<Vec<i64>, OperationJournalError> {
    let limit: i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut statement = connection.prepare(
        "SELECT seq FROM operation WHERE settled = 0 AND seq > ?2 \
         AND seq NOT IN (SELECT operation_seq FROM operation_acknowledgment) \
         ORDER BY seq LIMIT ?1",
    )?;
    let rows = statement.query_map([limit, after], |row| row.get(0))?;
    let mut sequence: Vec<i64> = Vec::new();
    for seq in rows {
        sequence.push(seq?);
    }
    Ok(sequence)
}

/// Reads the recovery record of the operation `seq`.
fn recovery_record(
    transaction: &rusqlite::Connection,
    seq: i64,
) -> Result<RecoveryRecord, OperationJournalError> {
    let operation: Operation = row::load_operation(transaction, seq)?;
    let stop_fence: bool = row::find_operation(transaction, operation.operation_id())?
        .ok_or(OperationJournalError::row("operation", "operation_id"))?
        .stop_fence;
    let intents = row::load_intents(transaction, seq)?;
    if intents.len() != operation.steps().len() {
        return Err(OperationJournalError::row("step", "position"));
    }
    let mut unsettled_steps: Vec<StepRecovery> = Vec::new();
    for (step, (step_id, intent, dispatch_consumed)) in operation.steps().iter().zip(intents) {
        if step.step_id() != &step_id {
            return Err(OperationJournalError::row("step", "step_id"));
        }
        if step.progress().state().is_settled() {
            continue;
        }
        unsettled_steps.push(StepRecovery {
            step: step.clone(),
            intent,
            dispatch_consumed,
            position: position_of(step, dispatch_consumed),
        });
    }
    Ok(RecoveryRecord {
        operation,
        stop_fence,
        unsettled_steps,
    })
}

/// The targets of the step intents of the operation `seq` that can be
/// read. An intent that cannot be read is left out.
fn step_targets(
    transaction: &rusqlite::Connection,
    seq: i64,
) -> Result<Vec<TargetBinding>, OperationJournalError> {
    let mut statement =
        transaction.prepare_cached("SELECT intent FROM step WHERE operation_seq = ?1")?;
    let mut rows = statement.query([seq])?;
    let mut targets: Vec<TargetBinding> = Vec::new();
    while let Some(row) = rows.next()? {
        let Ok(Some(text)) = row.get::<_, Option<String>>(0) else {
            continue;
        };
        if let Ok(intent) = decode::<RequestEnvelope>("step", &text) {
            targets.push(intent.target.binding.clone());
        }
    }
    Ok(targets)
}

#[derive(Debug, Default)]
pub struct RecoveryPage {
    pub records: Vec<RecoveryRecord>,
    pub unreadable: Vec<UnreadableOperation>,
    pub next: Option<i64>,
}

impl OperationJournal {
    /// Reads the operations that are not settled and not acknowledged,
    /// the oldest first, to a maximum of `limit`, each with its stop fence
    /// and with the intent and the dispatch consumption of each step that
    /// is not settled.
    ///
    /// # Errors
    ///
    /// Returns a storage error. A record that cannot be read is not in the
    /// list: [`OperationJournal::unreadable_operations`] gives it, so that
    /// one such record does not stop the reconciliation of the others. The
    /// function returns no part of the list on an error.
    /// The list always starts at the oldest operation: give a limit that
    /// is not smaller than [`OperationJournal::unsettled_operation_count`].
    pub fn recovery_records(
        &self,
        limit: usize,
    ) -> Result<Vec<RecoveryRecord>, OperationJournalError> {
        Ok(self.recovery_page(0, limit)?.records)
    }

    /// Reads the operations of the same list as
    /// [`OperationJournal::recovery_records`] whose record cannot be read,
    /// each with the targets of its step intents that can be read. The two
    /// lists together have each operation of the list once.
    ///
    /// # Errors
    ///
    /// Returns a storage error. The function returns no part of the list
    /// on an error.
    pub fn unreadable_operations(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadableOperation>, OperationJournalError> {
        Ok(self.recovery_page(0, limit)?.unreadable)
    }

    pub(crate) fn recovery_page(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<RecoveryPage, OperationJournalError> {
        let transaction = self.read_transaction()?;
        let mut page = RecoveryPage::default();
        let rows = reconcilable_rows(&transaction, after, limit.saturating_add(1))?;
        if rows.len() > limit {
            page.next = limit
                .checked_sub(1)
                .and_then(|last| rows.get(last).copied());
        }
        for seq in rows.into_iter().take(limit) {
            match recovery_record(&transaction, seq) {
                Ok(record) => page.records.push(record),
                Err(error) if is_record_error(&error) => {
                    let operation_id: Option<OperationId> = transaction
                        .query_row(
                            "SELECT operation_id FROM operation WHERE seq = ?1",
                            [seq],
                            |row| row.get::<_, String>(0),
                        )
                        .ok()
                        .and_then(|text| OperationId::new(text).ok());
                    let targets: Vec<TargetBinding> = step_targets(&transaction, seq)?;
                    page.unreadable.push(UnreadableOperation {
                        operation_id,
                        targets,
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Ok(page)
    }

    /// The number of operations that are not settled and not
    /// acknowledged: the operations of [`OperationJournal::recovery_records`].
    /// A caller compares it with the length of a list that it read with a
    /// limit, so that a list that is not complete is not taken as complete.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn unsettled_operation_count(&self) -> Result<u64, OperationJournalError> {
        let count: i64 = self.connection.query_row(
            "SELECT count(*) FROM operation WHERE settled = 0 \
             AND seq NOT IN (SELECT operation_seq FROM operation_acknowledgment)",
            [],
            |row| row.get(0),
        )?;
        u64::try_from(count).map_err(|_| OperationJournalError::row("operation", "settled"))
    }

    /// Reads the consumed dispatches of the operations of one incident,
    /// the oldest first, to a maximum of `limit`. A restart uses them to
    /// establish the consumed budget of the incident. A list that has
    /// `limit` entries is possibly not complete.
    ///
    /// A consumed dispatch stays in the list when its step issued no call:
    /// a consumed step is not reactivated.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn consumed_dispatches(
        &self,
        incident_id: &IncidentId,
        limit: usize,
    ) -> Result<Vec<ConsumedDispatch>, OperationJournalError> {
        let limit: i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.connection.prepare(
            "SELECT operation.operation_id, step.step_id, operation.executor_epoch, step.intent \
             FROM operation JOIN step ON step.operation_seq = operation.seq \
             WHERE operation.incident_id = ?1 AND step.dispatch_consumed = 1 \
             ORDER BY operation.seq, step.position LIMIT ?2",
        )?;
        let mut rows = statement.query(params![incident_id.as_str(), limit])?;
        let mut dispatches: Vec<ConsumedDispatch> = Vec::new();
        while let Some(row) = rows.next()? {
            let operation_id: String = row.get(0)?;
            let step_id: String = row.get(1)?;
            let executor_epoch: String = row.get(2)?;
            let intent: String = row.get(3)?;
            dispatches.push(ConsumedDispatch {
                operation_id: OperationId::new(operation_id)
                    .map_err(|_| OperationJournalError::row("operation", "operation_id"))?,
                step_id: StepId::new(step_id)
                    .map_err(|_| OperationJournalError::row("step", "step_id"))?,
                executor_epoch: ExecutorEpochId::new(executor_epoch)
                    .map_err(|_| OperationJournalError::row("operation", "executor_epoch"))?,
                intent: decode("step", &intent)?,
            });
        }
        Ok(dispatches)
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct UpgradeWork {
    pub open_requests: u64,
    pub unsettled_operations: u64,
    pub pending_plans: u64,
    pub incompatible_plans: u64,
}

impl OperationJournal {
    pub fn upgrade_work(&self) -> Result<UpgradeWork, OperationJournalError> {
        let snapshot = self.read_transaction()?;
        let open_requests: i64 = snapshot.query_row(
            "SELECT count(*) FROM request WHERE state != 'completed'",
            [],
            |row| row.get(0),
        )?;
        let (pending_plans, incompatible_plans): (i64, i64) = snapshot.query_row(
            "SELECT count(*), count(*) FILTER (WHERE json_extract(p.content, '$.content.schema_version') IS NOT ?1)
             FROM plan p WHERE NOT EXISTS (SELECT 1 FROM plan_consumption c WHERE c.plan_id = p.plan_id)",
            [svalnir_core::action::PLAN_SCHEMA_VERSION],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let count = |value: i64| {
            u64::try_from(value).map_err(|_| OperationJournalError::row("upgrade", "count"))
        };
        Ok(UpgradeWork {
            open_requests: count(open_requests)?,
            unsettled_operations: self.unsettled_operation_count()?,
            pending_plans: count(pending_plans)?,
            incompatible_plans: count(incompatible_plans)?,
        })
    }
}
