//! `history`: the operations of the journal and their observed outcomes.
//!
//! The view keeps apart, for each operation: the size estimates of its
//! plan, the entries that were moved to Trash, the entries that were
//! permanently removed, and the observed capacity change. The journal
//! records the target results and the resource observations of each
//! operation, for each executor. The estimates are in the plan document of
//! the client that prepared the plan, so a record of a plan with no
//! document in this state directory has none.

use serde::Serialize;
use std::path::PathBuf;

use svalnir_agent::client::history::{self as history_prune, HistoryPrune, HistoryPruneError};
use svalnir_agent::journal::{OperationJournal, OperationTotals};
use svalnir_core::action::{ClientRole, Operation, OperationState, ResourceEffect, TriggerClass};
use svalnir_core::duration::parse_duration;
use svalnir_core::id::{OperationId, PlanId};
use svalnir_core::plan::{PlanMode, mode_of};
use svalnir_core::quantity::Bytes;
use svalnir_core::time::WallTime;

use super::operation_view::{EffectCounts, OriginView, WorkView};
use super::plan_store::PlanDocument;
use super::plan_view;
use super::session::{self, journal_error};
use super::{CommandFailure, Invocation};
use crate::cli::{HistoryArgs, HistoryCommand, HistoryPruneArgs, OriginArg};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::seams::Confirmation;
use crate::text::{escape, human_byte_delta, human_bytes, put_line};

/// The number of records when `--limit` is not given.
pub(crate) const DEFAULT_LIMIT: usize = 20;

/// The largest number of records of one query.
pub(crate) const MAX_LIMIT: usize = 200;

const HISTORY_NOTE: &str = "A size estimate is from the time of the plan and is not a result. A move to Trash is not reclaimed capacity. An observed capacity change includes other activity on the volume. The coordinator that executed an operation records its resource observations in the journal, so a record has them for an operation of the agent and for an operation of a client; an operation with no observation in the journal shows the value as not in this view. The journal is evidence for recovery; it is not an undo record.";

/// The size estimates of the plan of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct EstimateView {
    pub(crate) targets: usize,
    /// `None` when a target has no estimate.
    pub(crate) estimated_logical_bytes: Option<Bytes>,
    /// `None` when a target has no estimate, and for a move to Trash.
    pub(crate) estimated_reclaimable_bytes: Option<Bytes>,
}

impl EstimateView {
    fn of(document: &PlanDocument) -> Self {
        let targets = &document.outcome.preview.targets;
        let sum = |value: fn(&svalnir_core::plan::SizeEstimate) -> Option<Bytes>| {
            targets.iter().try_fold(Bytes::ZERO, |total, target| {
                total.checked_add(value(&target.estimate)?)
            })
        };
        Self {
            targets: targets.len(),
            estimated_logical_bytes: sum(|estimate| estimate.logical_bytes),
            estimated_reclaimable_bytes: sum(|estimate| estimate.estimated_reclaimable_bytes),
        }
    }
}

/// One operation of the history.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct HistoryRecord {
    pub(crate) operation_id: OperationId,
    pub(crate) plan_id: PlanId,
    pub(crate) admitted_at: WallTime,
    pub(crate) trigger_class: TriggerClass,
    /// The mode of the plan, when the journal has the plan.
    pub(crate) mode: Option<PlanMode>,
    pub(crate) state: OperationState,
    /// False for `Admitted` and for `UnknownOutcome`.
    pub(crate) settled: bool,
    /// The observed result of each target, by effect.
    pub(crate) effects: EffectCounts,
    /// The estimates of the plan. Not a result.
    pub(crate) estimate: Option<EstimateView>,
    /// What the executor acted on, as it measured it.
    pub(crate) work: Option<WorkView>,
    /// The before and after observations, from the journal or from the
    /// plan document of this client. `None` when neither has a record.
    pub(crate) resource_effects: Option<Vec<ResourceEffect>>,
    /// The time at which a user acknowledged the `UnknownOutcome` result.
    /// The state stays `UnknownOutcome`.
    pub(crate) acknowledged_at: Option<WallTime>,
    /// The client role and the declared name of the apply request.
    pub(crate) origin: Option<OriginView>,
}

impl HistoryRecord {
    pub(crate) fn new(
        operation: &Operation,
        mode: Option<PlanMode>,
        document: Option<&PlanDocument>,
        recorded: Option<Vec<ResourceEffect>>,
    ) -> Self {
        let measurements = document
            .and_then(|document| document.measurements.as_ref())
            .filter(|measurements| &measurements.operation_id == operation.operation_id());
        Self {
            operation_id: operation.operation_id().clone(),
            plan_id: operation.plan_id().clone(),
            admitted_at: operation.admitted_at(),
            trigger_class: operation.trigger_class().clone(),
            mode,
            state: operation.state().clone(),
            settled: operation.state().is_settled(),
            effects: EffectCounts::of(&operation.target_results()),
            estimate: document.map(EstimateView::of),
            work: measurements.map(|measurements| measurements.work),
            resource_effects: recorded
                .or_else(|| measurements.map(|measurements| measurements.resource_effects.clone())),
            acknowledged_at: None,
            origin: None,
        }
    }

    /// Reads the plan and the plan document of an operation.
    pub(crate) fn read(
        journal: &OperationJournal,
        environment: &Environment,
        operation: &Operation,
        origin: Option<OriginView>,
    ) -> Self {
        // A document is used only when it agrees with the stored plan.
        let stored = super::clean::load_for_report(journal, environment, operation.plan_id());
        Self {
            origin,
            acknowledged_at: super::operation_view::acknowledged_at(
                journal,
                operation.operation_id(),
            ),
            ..Self::new(
                operation,
                stored.as_ref().and_then(|stored| mode_of(&stored.plan)),
                stored.as_ref().and_then(|stored| stored.document.as_ref()),
                super::operation_view::recorded_effects(journal, operation.operation_id()),
            )
        }
    }

    fn is_trash(&self) -> bool {
        self.mode == Some(PlanMode::Cleanup(svalnir_core::plan::CleanupMode::Trash))
    }

    pub(crate) fn render(&self, out: &mut String) {
        put_line!(
            out,
            "{}  {}  {}  {}",
            self.admitted_at,
            escape(self.state.as_str()),
            self.mode.as_ref().map_or_else(
                || "mode not known".to_owned(),
                |mode| plan_view::mode_text(*mode)
            ),
            self.operation_id
        );
        if let Some(origin) = &self.origin {
            put_line!(out, "    Origin: {}", origin.text());
        }
        if let Some(at) = self.acknowledged_at {
            put_line!(out, "    Acknowledged: {at}; the outcome stays unknown");
        }
        put_line!(out, "    Observed results: {}", self.effects.summary());
        if let Some(estimate) = &self.estimate {
            put_line!(
                out,
                "    Estimate of the plan: {} targets, {} logical, {} reclaimable",
                estimate.targets,
                estimate
                    .estimated_logical_bytes
                    .map_or_else(|| "not known".to_owned(), |bytes| human_bytes(bytes.get())),
                estimate.estimated_reclaimable_bytes.map_or_else(
                    || {
                        if self.effects.moved_to_trash > 0 || self.is_trash() {
                            "none (a move to Trash)".to_owned()
                        } else {
                            "not known".to_owned()
                        }
                    },
                    |bytes| human_bytes(bytes.get())
                ),
            );
        }
        if let Some(work) = &self.work {
            put_line!(
                out,
                "    Permanently removed (estimate): {}{} entries, {} allocated   Moved to Trash: {} entries",
                if work.exact { "" } else { "at least " },
                work.removed_entries.get(),
                human_bytes(work.removed_allocated_bytes.get()),
                work.trashed_entries.get()
            );
        }
        match &self.resource_effects {
            None => out.push_str("    Observed capacity change: not in this view (no record, or a record that could not be read)\n"),
            Some(effects) => {
                for effect in effects {
                    if let ResourceEffect::Capacity(capacity) = effect {
                        put_line!(
                            out,
                            "    Observed capacity change: {}",
                            capacity.delta().map_or_else(
                                || "no value".to_owned(),
                                |delta| human_byte_delta(delta.get())
                            )
                        );
                    }
                }
            }
        }
    }
}

/// The result of `history`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct HistoryView {
    /// `present` or `absent`.
    journal: &'static str,
    limit: usize,
    /// The newest operations, the newest first.
    records: Vec<HistoryRecord>,
    /// True when the journal can have more records than `limit`.
    possibly_more: bool,
    note: &'static str,
}

impl HistoryView {
    pub(crate) fn new(journal_present: bool, limit: usize, records: Vec<HistoryRecord>) -> Self {
        Self {
            journal: if journal_present { "present" } else { "absent" },
            possibly_more: records.len() >= limit,
            limit,
            records,
            note: HISTORY_NOTE,
        }
    }

    /// The records of the view.
    pub(crate) fn into_records(self) -> Vec<HistoryRecord> {
        self.records
    }

    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        if self.records.is_empty() {
            out.push_str("No operation is recorded.\n");
        }
        for record in &self.records {
            record.render(&mut out);
        }
        if self.possibly_more {
            put_line!(
                out,
                "The view has the newest {} operations; the journal can have more.",
                self.limit
            );
        }
        put_line!(out, "\n{}", self.note);
        out
    }
}

/// Reads the newest operations, with `origin` only those whose apply
/// request came from a client of that role. The filter applies before the
/// limit.
pub(crate) fn collect(
    environment: &Environment,
    limit: usize,
    origin: Option<&ClientRole>,
) -> Result<HistoryView, ErrorBody> {
    let Some(journal) = session::open_existing_journal(environment)? else {
        return Ok(HistoryView::new(false, limit, Vec::new()));
    };
    let records: Vec<HistoryRecord> = journal
        .recent_operations_with_origin(limit, origin)
        .map_err(|error| journal_error(&error))?
        .iter()
        .map(|(operation, origin)| {
            HistoryRecord::read(
                &journal,
                environment,
                operation,
                Some(OriginView::of(origin)),
            )
        })
        .collect();
    Ok(HistoryView::new(true, limit, records))
}

/// The client role of `--origin`.
const fn origin_role(origin: OriginArg) -> ClientRole {
    match origin {
        OriginArg::Cli => ClientRole::Cli,
        OriginArg::Gui => ClientRole::Gui,
        OriginArg::Agent => ClientRole::Agent,
        OriginArg::CodingAgent => ClientRole::CodingAgent,
    }
}

/// `history` and its subcommand.
pub(crate) fn run(
    arguments: &HistoryArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    match &arguments.command {
        Some(HistoryCommand::Prune(prune_arguments)) => prune(prune_arguments, invocation),
        None if arguments.totals => totals(invocation),
        None => history(arguments, invocation),
    }
}

const TOTALS_NOTE: &str = "The counters stay when `history prune` deletes records. Removed and moved to Trash are the sizes that the plan bound for the targets with a verified result; a move to Trash is not reclaimed capacity. The observed capacity change includes other activity on the volume. The figures are separate and are not added together.";

#[derive(Debug, Serialize)]
struct TotalsView {
    journal: &'static str,
    totals: Vec<OperationTotals>,
    note: &'static str,
}

impl TotalsView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        if self.totals.is_empty() {
            out.push_str("No operation is recorded.\n");
        }
        for row in &self.totals {
            let totals = &row.totals;
            put_line!(
                out,
                "{}  {}  {} operations",
                row.year,
                row.action_class,
                totals.operations
            );
            put_line!(
                out,
                "    Removed (verified): {}",
                human_bytes(totals.removed_bytes)
            );
            put_line!(
                out,
                "    Moved to Trash: {}",
                human_bytes(totals.trashed_bytes)
            );
            if totals.unmeasured_results > 0 {
                put_line!(
                    out,
                    "    Results with no size in the journal: {}",
                    totals.unmeasured_results
                );
            }
            if totals.capacity_observations == 0 {
                put_line!(out, "    Observed capacity change: no observation");
            } else {
                put_line!(
                    out,
                    "    Observed capacity change: {} ({} observations)",
                    human_byte_delta(i128::from(totals.capacity_change_bytes)),
                    totals.capacity_observations
                );
            }
            put_line!(
                out,
                "    Results not established: {}",
                totals.not_established
            );
        }
        put_line!(out, "{TOTALS_NOTE}");
        out
    }
}

fn totals(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let view: TotalsView = match session::open_existing_journal(invocation.environment)? {
        None => TotalsView {
            journal: "absent",
            totals: Vec::new(),
            note: TOTALS_NOTE,
        },
        Some(journal) => TotalsView {
            journal: "present",
            totals: journal
                .operation_totals()
                .map_err(|error| journal_error(&error))?,
            note: TOTALS_NOTE,
        },
    };
    invocation.emit(Kind::Report, &view, TotalsView::render)?;
    Ok(ExitStatus::Success)
}

pub(crate) fn history(
    arguments: &HistoryArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let requested: usize = arguments.limit.map_or(DEFAULT_LIMIT, |limit| {
        usize::try_from(limit).unwrap_or(usize::MAX)
    });
    let limit: usize = requested.min(MAX_LIMIT);
    if requested > MAX_LIMIT {
        invocation.warnings.push(crate::output::Warning {
            code: "limit_reduced".into(),
            message: format!(
                "`--limit` is larger than {MAX_LIMIT}; the view has {MAX_LIMIT} records"
            ),
        });
    }
    let origin: Option<ClientRole> = arguments.origin.map(origin_role);
    let view: HistoryView = collect(invocation.environment, limit, origin.as_ref())?;
    invocation.emit(Kind::Report, &view, HistoryView::render)?;
    Ok(ExitStatus::Success)
}
/// The question of `history prune`.
pub(crate) const PRUNE_QUESTION: &str = "Delete these records? They cannot be restored.";

/// How the deletion was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PruneApproval {
    /// Nothing to delete, so nothing was asked.
    NotNeeded,
    /// `--yes`.
    Flag,
    /// The user answered the question.
    Answered,
}

/// The result of `history prune`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PruneView {
    /// The time before which the records go.
    before: WallTime,
    /// What the deletion removes, counted first.
    count: HistoryPrune,
    /// What the deletion removed. `null` when nothing was deleted.
    deleted: Option<HistoryPrune>,
    approval: PruneApproval,
}

/// The lines of a count, for the text output and the question.
pub(crate) fn prune_lines(count: &HistoryPrune) -> Vec<String> {
    vec![
        format!("  Settled operations          {}", count.operations),
        format!("  Plans of rejections         {}", count.rejected_plans),
        format!("  Plans that were not applied {}", count.unused_plans),
        format!("  Completed requests          {}", count.requests),
        format!("  Usage rows of closed incidents {}", count.incident_usage),
        format!("  Metric samples              {}", count.metric_samples),
        format!(
            "  Kept: operations that are not settled, and the usage rows of {} open {}",
            count.open_incidents,
            if count.open_incidents == 1 {
                "incident"
            } else {
                "incidents"
            }
        ),
    ]
}

impl PruneView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        let Some(deleted) = &self.deleted else {
            put_line!(out, "Nothing to delete before {}.", self.before);
            return out;
        };
        put_line!(out, "Deleted the settled history before {}:", self.before);
        for line in prune_lines(deleted) {
            put_line!(out, "{line}");
        }
        out
    }
}

/// The time of `--before`: an RFC 3339 UTC time, or a duration of the
/// configuration grammar before `now`.
fn before_time(text: &str, now: WallTime) -> Result<WallTime, ErrorBody> {
    let invalid = |reason: String| {
        ErrorBody::new(
            "invalid_arguments",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            format!(
                "the value `{}` of `--before` is not a time: {reason}",
                escape(text)
            ),
        )
        .with_fields(&["before"])
    };
    let time: WallTime = match text.parse::<WallTime>() {
        Ok(time) => time,
        Err(time_error) => {
            let duration: std::time::Duration = parse_duration(text)
                .map_err(|_| invalid(format!("{time_error}, and not a duration such as `30d`")))?;
            let seconds: i64 = i64::try_from(duration.as_secs())
                .map_err(|_| invalid("the duration is too long".to_owned()))?;
            now.unix_seconds()
                .checked_sub(seconds)
                .and_then(|seconds| WallTime::from_unix(seconds, now.subsecond_nanoseconds()).ok())
                .ok_or_else(|| invalid("the time is before the range of a timestamp".to_owned()))?
        }
    };
    if time > now {
        return Err(invalid("the time is after the present time".to_owned()));
    }
    Ok(time)
}

/// The error body of a failed count or deletion. Nothing was deleted,
/// except the journal part of a deletion whose store part failed.
fn prune_error(error: &HistoryPruneError) -> ErrorBody {
    match error {
        HistoryPruneError::TooRecent => ErrorBody::new(
            "invalid_arguments",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the time of `--before` must be at least one day before the present time, so that no client still waits for a record that the deletion removes; nothing was deleted",
        )
        .with_fields(&["before"]),
        HistoryPruneError::ControllerUnreadable(detail) => ErrorBody::new(
            "controller_record_unreadable",
            ErrorFamily::Evidence,
            ErrorStage::Admission,
            format!(
                "the controller record of the agent cannot be read, so the open incidents are not known; nothing was deleted ({})",
                escape(detail)
            ),
        ),
        HistoryPruneError::Journal(error) => journal_error(error),
        HistoryPruneError::Store { error, journal } => ErrorBody::new(
            "catalog_store_error",
            ErrorFamily::Recording,
            ErrorStage::Execution,
            format!(
                "the catalog store gave an error: {}; the journal part deleted {} settled operations, {} plans, {} requests, and {} usage rows before it, and no metric sample was deleted",
                escape(&error.to_string()),
                journal.operations,
                journal.rejected_plans.saturating_add(journal.unused_plans),
                journal.requests,
                journal.incident_usage,
            ),
        ),
    }
}

/// `history prune --before TIME`.
pub(crate) fn prune(
    arguments: &HistoryPruneArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let now: WallTime = invocation.environment.seams.wall_now();
    let before: WallTime = before_time(&arguments.before, now)?;
    let directory: PathBuf = invocation.environment.state_directory()?;
    let count: HistoryPrune =
        history_prune::count(&directory, before, now).map_err(|error| prune_error(&error))?;
    if count.is_empty() {
        let view = PruneView {
            before,
            count,
            deleted: None,
            approval: PruneApproval::NotNeeded,
        };
        invocation.emit(Kind::Report, &view, PruneView::render)?;
        return Ok(ExitStatus::Success);
    }
    let approval: PruneApproval = if arguments.yes {
        PruneApproval::Flag
    } else {
        // The count goes to stderr with the question, so that stdout
        // keeps only the result.
        let mut question: String = format!("The settled history before {before}:\n");
        for line in prune_lines(&count) {
            question.push_str(&line);
            question.push('\n');
        }
        question.push_str(PRUNE_QUESTION);
        match invocation
            .environment
            .seams
            .confirm(invocation.stderr, &question)
        {
            Confirmation::Approved => PruneApproval::Answered,
            Confirmation::Declined => {
                return Err(ErrorBody::new(
                    "approval_declined",
                    ErrorFamily::Authority,
                    ErrorStage::Admission,
                    "the deletion of the history was not approved; nothing was deleted",
                )
                .with_next_action(NextAction::None)
                .into());
            }
            Confirmation::NotInteractive => {
                return Err(ErrorBody::new(
                    "approval_required",
                    ErrorFamily::Authority,
                    ErrorStage::Admission,
                    "the command deletes history records, and the session has no terminal for the approval question; give `--yes`; nothing was deleted",
                )
                .with_fields(&["yes"])
                .into());
            }
        }
    };
    let deleted: HistoryPrune =
        history_prune::prune(&directory, before, now).map_err(|error| prune_error(&error))?;
    let view = PruneView {
        before,
        count,
        deleted: Some(deleted),
        approval,
    };
    invocation.emit(Kind::Report, &view, PruneView::render)?;
    Ok(ExitStatus::Success)
}
