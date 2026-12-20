//! The view of one operation, for `clean apply`, `processes stop`,
//! `operations show`, `operations wait`, and `history`.
//!
//! The view keeps four quantities apart (`docs/ACTION_CONTRACTS.md`
//! section 9): the entries that were moved to Trash, the entries that were
//! permanently removed, the size estimates of the plan, and the observed
//! capacity change of a volume. A move to Trash is never reported as
//! reclaimed capacity, and an observed capacity change is never reported
//! as the reclaimed size.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use svalnir_agent::coordinator::{OperationView, Phase, WorkTotals};
use svalnir_agent::journal::{OperationJournal, OperationOrigin};
use svalnir_core::action::{
    AfterSample, AfterSampleState, CapacityEffect, CapacityShortfall, ClientName, ClientRole,
    DispatchState, Durability, FootprintBefore, Operation, OperationState, ResourceEffect,
    ShortfallCause, SnapshotEvidence, TargetEffect, TargetResult, TriggerClass, capacity_shortfall,
    counted_results,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{ExecutorEpochId, OperationId, PlanId, TargetId};
use svalnir_core::quantity::{ByteDelta, Bytes, EntryCount};
use svalnir_core::time::WallTime;

use crate::output::ExitStatus;
use crate::text::{escape, human_byte_delta, human_bytes, put_line};

/// The largest number of target lines in the text form.
const TEXT_TARGET_LIMIT: usize = 40;

/// The statement about a move to Trash.
pub(crate) const TRASH_NOTE: &str = "An entry that was moved to Trash still uses its storage. A move to Trash is not reclaimed capacity.";

/// The statement about an observed capacity change.
pub(crate) const CAPACITY_NOTE: &str = "The observed capacity change is the available capacity of the volume after the operation minus the value before it. Other activity on the volume contributes to it, so it is not the reclaimed size.";

/// The statement about a view that has no measurement.
const NO_MEASUREMENT_NOTE: &str = "This view has no resource observation for the operation: the journal has no record of one, or the record could not be read. A value that is not in the view is not a measurement of no change.";

/// The statement about a record that the durable journal does not have.
pub(crate) const FOOTPRINT_NOTE: &str = "The footprint before the stop is the physical footprint of the stopped processes before the first signal. It is not the memory that the stop returned: the system reuses the pages of an exited process at its own time, and other processes change the free memory in the same interval.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct SessionStopView {
    pub(crate) verified_exits: u64,
    pub(crate) skipped: u64,
    pub(crate) unknown_outcomes: u64,
    pub(crate) planned_processes: u64,
    pub(crate) measured_processes: u64,
    pub(crate) footprint_before_stop_bytes: Bytes,
}

impl SessionStopView {
    pub(crate) fn of(counts: &EffectCounts, effects: &[ResourceEffect]) -> Option<Self> {
        let footprint: FootprintBefore = effects.iter().find_map(|effect| match effect {
            ResourceEffect::FootprintBeforeStop { planned, processes } => {
                Some(FootprintBefore::of(*planned, processes))
            }
            _ => None,
        })?;
        Some(Self {
            verified_exits: counts.exit_verified,
            skipped: counts.skipped.saturating_add(counts.refused),
            unknown_outcomes: counts.unknown_outcome,
            planned_processes: footprint.planned,
            measured_processes: footprint.measured,
            footprint_before_stop_bytes: footprint.total,
        })
    }

    pub(crate) fn render(&self, out: &mut String) {
        put_line!(
            out,
            "  Session stop: {} verified exits, {} skipped, {} unknown outcomes",
            self.verified_exits,
            self.skipped,
            self.unknown_outcomes
        );
        let measured: String = if self.measured_processes == self.planned_processes {
            String::new()
        } else {
            format!(
                " ({} of {} processes measured)",
                self.measured_processes, self.planned_processes
            )
        };
        put_line!(
            out,
            "  Footprint before the stop: {}{measured} (not reclaimed memory)",
            human_bytes(self.footprint_before_stop_bytes.get())
        );
    }
}

const DEGRADED_NOTE: &str = "A record of this operation is not in the durable journal. The state is that of the executing process; a restart reconciles the operation from fresh evidence.";

/// The number of targets, and of members of an application target, with
/// each final effect.
///
/// A target with records of more than one step, for example a graceful
/// step that gave `StillRunning` and a force step that gave
/// `ExitVerified`, counts once, with the effect of its last record. A
/// `Skipped` record of a step with no call does not replace an earlier
/// record (`counted_results`, `docs/ACTION_CONTRACTS.md` section 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub(crate) struct EffectCounts {
    /// Entries that were moved to Trash. Not reclaimed capacity.
    pub(crate) moved_to_trash: u64,
    pub(crate) restored: u64,
    /// Entries whose name is absent after a removal call. Each one has the
    /// attribution `possible`: macOS has no conditional unlink, so the
    /// call can have removed a replacement of the planned object.
    pub(crate) permanently_removed: u64,
    /// Processes whose exit was observed after the request.
    pub(crate) exit_verified: u64,
    /// Commands of an owner operation that exited with status 0. This is
    /// not a statement about the data that a command removed.
    pub(crate) operations_completed: u64,
    pub(crate) already_absent: u64,
    pub(crate) already_exited: u64,
    pub(crate) skipped: u64,
    pub(crate) refused: u64,
    pub(crate) still_running: u64,
    /// Records whose effect is not known, or not recognized by this build.
    pub(crate) unknown_outcome: u64,
}

impl EffectCounts {
    pub(crate) fn of(results: &[TargetResult]) -> Self {
        let mut counts = Self::default();
        for result in counted_results(results) {
            let slot: &mut u64 = match &result.effect {
                TargetEffect::Trashed => &mut counts.moved_to_trash,
                TargetEffect::Restored => &mut counts.restored,
                TargetEffect::Removed => &mut counts.permanently_removed,
                TargetEffect::ExitVerified => &mut counts.exit_verified,
                TargetEffect::OperationCompleted => &mut counts.operations_completed,
                TargetEffect::AlreadyAbsent => &mut counts.already_absent,
                TargetEffect::AlreadyExited => &mut counts.already_exited,
                TargetEffect::Skipped => &mut counts.skipped,
                TargetEffect::Refused => &mut counts.refused,
                TargetEffect::StillRunning => &mut counts.still_running,
                // A value that this build does not recognize is never read
                // as a known result.
                _ => &mut counts.unknown_outcome,
            };
            *slot = slot.saturating_add(1);
        }
        counts
    }

    /// One line for the text form, with only the effects that occurred.
    pub(crate) fn summary(&self) -> String {
        let parts: Vec<String> = [
            (self.permanently_removed, "permanently removed"),
            (self.moved_to_trash, "moved to Trash"),
            (self.restored, "restored from Trash"),
            (self.exit_verified, "exit observed"),
            (self.operations_completed, "owner operation completed"),
            (self.already_absent, "already absent"),
            (self.already_exited, "already exited"),
            (self.skipped, "skipped"),
            (self.refused, "refused"),
            (self.still_running, "still running"),
            (self.unknown_outcome, "unknown outcome"),
        ]
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, name)| format!("{count} {name}"))
        .collect();
        if parts.is_empty() {
            "no target record".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// What the executor acted on, as it measured it. These values are not
/// reclaimed capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WorkView {
    pub(crate) removed_entries: EntryCount,
    pub(crate) removed_logical_bytes: Bytes,
    pub(crate) removed_allocated_bytes: Bytes,
    pub(crate) trashed_entries: EntryCount,
    /// False when a count is a lower bound. Each count is an estimate:
    /// macOS has no conditional unlink, so each removal has the
    /// attribution `possible`.
    pub(crate) exact: bool,
}

impl From<WorkTotals> for WorkView {
    fn from(work: WorkTotals) -> Self {
        Self {
            removed_entries: work.removed_entries,
            removed_logical_bytes: work.removed_logical_bytes,
            removed_allocated_bytes: work.removed_allocated_bytes,
            trashed_entries: work.trashed_entries,
            exact: work.exact,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Measurements {
    pub(crate) operation_id: OperationId,
    pub(crate) work: WorkView,
    /// The before and after observations.
    pub(crate) resource_effects: Vec<ResourceEffect>,
}

/// The stop request of an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct StopFenceView {
    /// True when the journal has a stop fence for the operation: the
    /// executor dispatches no further step.
    pub(crate) durable_stop_fence: bool,
}

/// The origin of an operation: the client role of the apply request that
/// admitted it and, for a coding agent, the name that the agent declared
/// (`docs/ACTION_CONTRACTS.md` section 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct OriginView {
    pub(crate) role: ClientRole,
    /// A label that the client gives, not an identity.
    pub(crate) client_name: Option<ClientName>,
}

impl OriginView {
    pub(crate) fn of(origin: &OperationOrigin) -> Self {
        Self {
            role: origin.role.clone(),
            client_name: origin.client_name.clone(),
        }
    }

    /// The text form, for example `coding agent (declared name "x")`.
    pub(crate) fn text(&self) -> String {
        let role: &str = match self.role {
            ClientRole::Cli => "command line",
            ClientRole::Gui => "window",
            ClientRole::Agent => "agent",
            ClientRole::CodingAgent => "coding agent",
            ClientRole::Unrecognized(_) => self.role.as_str(),
        };
        match &self.client_name {
            Some(name) => format!(
                "{} (declared name \"{}\", a label that the client gives)",
                escape(role),
                escape(&name.as_str().replace('\\', "\\\\").replace('"', "\\\""))
            ),
            None => escape(role),
        }
    }
}

/// The origin that the journal has for an operation. `None` when the
/// journal has no row, or when the row cannot be read.
pub(crate) fn recorded_origin(
    journal: &OperationJournal,
    operation_id: &OperationId,
) -> Option<OriginView> {
    journal
        .operation_origin(operation_id)
        .ok()
        .flatten()
        .map(|origin| OriginView::of(&origin))
}

/// One operation.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct OperationReport {
    pub(crate) operation_id: OperationId,
    pub(crate) plan_id: PlanId,
    /// The state. `Admitted` is not a final result.
    pub(crate) state: OperationState,
    /// True for `Completed`, `Partial`, `Incomplete`, `NoAction`, and
    /// `Failed`. `UnknownOutcome` is not settled: it needs reconciliation.
    pub(crate) settled: bool,
    pub(crate) dispatch: DispatchState,
    pub(crate) durability: Durability,
    pub(crate) trigger_class: TriggerClass,
    pub(crate) admitted_at: WallTime,
    pub(crate) executor_epoch: ExecutorEpochId,
    /// `waiting`, `running`, `observing`, or `finished`, when the process
    /// that executes the operation gave the view.
    pub(crate) phase: Option<&'static str>,
    pub(crate) stop: Option<StopFenceView>,
    pub(crate) effects: EffectCounts,
    pub(crate) target_results: Vec<TargetResult>,
    /// The display path of each file target: the root path and the
    /// relative entry that the sealed plan binds. A display path is not
    /// evidence.
    pub(crate) target_paths: BTreeMap<TargetId, LosslessPath>,
    /// What the executor acted on. `None` when this client has no record.
    pub(crate) work: Option<WorkView>,
    /// The before and after observations, from the process that executes
    /// the operation, from the journal, or from the plan document of this
    /// client. `None` when none of them has a record; an empty list when
    /// the executor measured nothing.
    pub(crate) resource_effects: Option<Vec<ResourceEffect>>,
    /// True when a record of the operation is not in the durable journal.
    pub(crate) degraded_recording: Option<bool>,
    /// The time at which a user acknowledged the `UnknownOutcome` result
    /// (`operations acknowledge`). The acknowledgment released the leases
    /// of the operation and did not change its result.
    pub(crate) acknowledged_at: Option<WallTime>,
    /// The client role and the declared name of the apply request, from
    /// the journal. `None` when this view has no journal record.
    pub(crate) origin: Option<OriginView>,
    /// The hint of a capacity change that is smaller than a quarter of the
    /// removed bytes (`docs/ACTION_CONTRACTS.md` section 9, "Capacity
    /// shortfall hint"). A hint, not a result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) capacity_hint: Option<CapacityShortfall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) session_stop: Option<SessionStopView>,
    pub(crate) notes: Vec<&'static str>,
}

/// The time of the acknowledgment that the journal has for an operation.
/// `None` when it has none, or when the record cannot be read.
pub(crate) fn acknowledged_at(
    journal: &OperationJournal,
    operation_id: &OperationId,
) -> Option<WallTime> {
    journal
        .acknowledgment(operation_id)
        .ok()
        .flatten()
        .map(|acknowledgment| acknowledgment.acknowledged_at)
}

/// The resource observations that the journal has for an operation.
/// `None` when the journal has no record, or when the record cannot be
/// read: an observation that is not recorded is not an empty measurement.
pub(crate) fn recorded_effects(
    journal: &OperationJournal,
    operation_id: &OperationId,
) -> Option<Vec<ResourceEffect>> {
    journal
        .resource_effects(operation_id)
        .ok()
        .filter(|effects| !effects.is_empty())
}

fn phase_text(phase: Phase) -> &'static str {
    match phase {
        Phase::Waiting => "waiting",
        Phase::Running => "running",
        Phase::Observing { .. } => "observing",
        Phase::Finished => "finished",
    }
}

impl OperationReport {
    /// The view of a journal record.
    pub(crate) fn of_record(operation: &Operation, stop_fence: Option<bool>) -> Self {
        let results: Vec<TargetResult> = operation.target_results();
        Self {
            operation_id: operation.operation_id().clone(),
            plan_id: operation.plan_id().clone(),
            state: operation.state().clone(),
            settled: operation.state().is_settled(),
            dispatch: operation.dispatch(),
            durability: operation.durability(),
            trigger_class: operation.trigger_class().clone(),
            admitted_at: operation.admitted_at(),
            executor_epoch: operation.executor_epoch().clone(),
            phase: None,
            stop: stop_fence.map(|durable_stop_fence| StopFenceView { durable_stop_fence }),
            effects: EffectCounts::of(&results),
            target_results: results,
            target_paths: BTreeMap::new(),
            work: None,
            resource_effects: None,
            degraded_recording: None,
            acknowledged_at: None,
            origin: None,
            capacity_hint: None,
            session_stop: None,
            notes: Vec::new(),
        }
        .with_notes()
    }

    /// The view of the process that executes the operation.
    pub(crate) fn of_view(view: &OperationView) -> Self {
        let mut report = Self::of_record(&view.operation, None);
        report.phase = Some(phase_text(view.phase));
        report.work = Some(view.work.into());
        report.resource_effects = Some(view.resource_effects.clone());
        report.degraded_recording = Some(view.degraded_recording);
        report.with_notes()
    }

    /// Adds the resource observations that the journal has for the
    /// operation. Each client reads them, also a client that did not
    /// execute the operation. A journal with no record, or a record that
    /// cannot be read, adds nothing: the view then says that no
    /// observation is recorded.
    #[must_use]
    pub(crate) fn with_recorded_effects(mut self, journal: &OperationJournal) -> Self {
        if self.resource_effects.is_none() {
            self.resource_effects = recorded_effects(journal, &self.operation_id);
        }
        if self.work.is_none() {
            self.work = self
                .resource_effects
                .as_deref()
                .and_then(WorkTotals::recorded)
                .map(Into::into);
        }
        self.acknowledged_at = acknowledged_at(journal, &self.operation_id);
        self.origin = recorded_origin(journal, &self.operation_id);
        self.with_notes()
    }

    /// Adds the measurements that the plan document has, where the view
    /// has none.
    #[must_use]
    pub(crate) fn with_measurements(mut self, measurements: Option<&Measurements>) -> Self {
        if let Some(measurements) = measurements
            && measurements.operation_id == self.operation_id
        {
            if self.work.is_none() {
                self.work = Some(measurements.work);
            }
            if self.resource_effects.is_none() {
                self.resource_effects = Some(measurements.resource_effects.clone());
            }
        }
        self.with_notes()
    }

    /// Adds the display paths of the plan document.
    #[must_use]
    pub(crate) fn with_paths(mut self, paths: BTreeMap<TargetId, LosslessPath>) -> Self {
        self.target_paths = paths;
        self
    }

    /// Adds the capacity shortfall hint, with what the client knows about
    /// the local snapshots of the volume. The removed bytes are the
    /// allocated bytes that the executor measured; a Trash transfer is not
    /// a removal.
    #[must_use]
    pub(crate) fn with_capacity_hint(mut self, snapshots: SnapshotEvidence) -> Self {
        let removed: Option<Bytes> = self
            .work
            .filter(|work| work.removed_entries.get() > 0)
            .map(|work| work.removed_allocated_bytes);
        let capacity: Vec<&CapacityEffect> = self
            .resource_effects
            .iter()
            .flatten()
            .filter_map(|effect| match effect {
                ResourceEffect::Capacity(capacity) => Some(capacity),
                _ => None,
            })
            .collect();
        // The sum of the changes of each volume, when each one is known.
        let change: Option<ByteDelta> = capacity
            .iter()
            .map(|effect| effect.delta().map(ByteDelta::get))
            .sum::<Option<i128>>()
            .filter(|_| !capacity.is_empty())
            .and_then(|sum| ByteDelta::new(sum).ok());
        let settled: AfterSampleState = if capacity
            .iter()
            .all(|effect| effect.after_sample().state == AfterSampleState::Settled)
        {
            AfterSampleState::Settled
        } else {
            AfterSampleState::NotSettled
        };
        self.capacity_hint =
            removed.and_then(|removed| capacity_shortfall(removed, change, settled, snapshots));
        self
    }

    /// The measurements of this view, for the plan document.
    pub(crate) fn measurements(&self) -> Option<Measurements> {
        Some(Measurements {
            operation_id: self.operation_id.clone(),
            work: self.work?,
            resource_effects: self.resource_effects.clone()?,
        })
    }

    fn with_notes(mut self) -> Self {
        let mut notes: Vec<&'static str> = Vec::new();
        if self.effects.moved_to_trash > 0 {
            notes.push(TRASH_NOTE);
        }
        notes.extend(observation_note(self.resource_effects.as_deref()));
        if self.degraded_recording == Some(true) {
            notes.push(DEGRADED_NOTE);
        }
        self.session_stop = self
            .resource_effects
            .as_deref()
            .filter(|_| self.settled)
            .and_then(|effects| SessionStopView::of(&self.effects, effects));
        if self.session_stop.is_some() {
            notes.push(FOOTPRINT_NOTE);
        }
        self.notes = notes;
        self
    }

    /// The exit status of a command that waited for this operation
    /// (`docs/INTERFACES.md` section 8). An unknown outcome and a state
    /// that is not final give 5.
    pub(crate) fn waited_status(&self) -> ExitStatus {
        match &self.state {
            OperationState::Completed | OperationState::NoAction => ExitStatus::Success,
            OperationState::Partial | OperationState::Incomplete => ExitStatus::Partial,
            OperationState::Failed => ExitStatus::Failure,
            _ => ExitStatus::Conflict,
        }
    }

    fn render_work(&self, out: &mut String) {
        if let Some(work) = &self.work {
            if work.removed_entries.get() > 0 {
                put_line!(
                    out,
                    "  Permanently removed: {}{} entries, {} logical, {} allocated (an estimate: the sizes that the executor measured before each call)",
                    if work.exact { "" } else { "at least " },
                    work.removed_entries.get(),
                    human_bytes(work.removed_logical_bytes.get()),
                    human_bytes(work.removed_allocated_bytes.get()),
                );
            }
            if work.trashed_entries.get() > 0 {
                put_line!(
                    out,
                    "  Moved to Trash: {} entries (not reclaimed capacity)",
                    work.trashed_entries.get()
                );
            }
        }
    }

    /// The text form.
    pub(crate) fn render(&self, out: &mut String) {
        put_line!(
            out,
            "Operation {} (plan {}): {}{}",
            self.operation_id,
            self.plan_id,
            escape(self.state.as_str()),
            if self.settled {
                ""
            } else if self.state == OperationState::UnknownOutcome {
                " - the effect is not known; reconcile before conflicting work"
            } else {
                " - not a final result"
            }
        );
        put_line!(
            out,
            "  Dispatch: {}   Recording: {}   Admitted: {}",
            escape(self.dispatch.as_str()),
            escape(self.durability.as_str()),
            self.admitted_at
        );
        if let Some(phase) = self.phase {
            put_line!(out, "  Phase: {phase}");
        }
        if let Some(origin) = &self.origin {
            put_line!(out, "  Origin: {}", origin.text());
        }
        if let Some(stop) = &self.stop
            && stop.durable_stop_fence
        {
            out.push_str("  Stop fence: durable; the executor dispatches no further step\n");
        }
        if let Some(at) = self.acknowledged_at {
            put_line!(
                out,
                "  Acknowledged: {at}; the leases are released, and the outcome stays unknown"
            );
        }
        put_line!(out, "  Results: {}", self.effects.summary());
        if let Some(session_stop) = &self.session_stop {
            session_stop.render(out);
        }
        self.render_work(out);
        match &self.resource_effects {
            None => out.push_str("  Resource observation: not recorded for this view\n"),
            Some(effects) => {
                for effect in effects {
                    render_effect(effect, out);
                }
            }
        }
        if !self.target_results.is_empty() {
            out.push_str("  Targets:\n");
        }
        for result in self.target_results.iter().take(TEXT_TARGET_LIMIT) {
            let label: String = self
                .target_paths
                .get(&result.target_id)
                .map_or_else(|| result.target_id.to_string(), LosslessPath::display_label);
            let member: String = result
                .member
                .as_ref()
                .map_or_else(String::new, |member| format!(" [{member}]"));
            let failure: String = result.failure.as_ref().map_or_else(String::new, |failure| {
                format!(" ({})", escape(failure.code.as_str()))
            });
            put_line!(
                out,
                "    {}  {}  {label}{member}{failure}",
                escape(result.effect.as_str()),
                escape(result.stop_reason.as_str()),
            );
        }
        if self.target_results.len() > TEXT_TARGET_LIMIT {
            put_line!(
                out,
                "    ... and {} more; `--format json` has each record",
                self.target_results.len() - TEXT_TARGET_LIMIT
            );
        }
        render_hint(self.capacity_hint.as_ref(), out);
        for note in &self.notes {
            put_line!(out, "  Note: {note}");
        }
    }
}

/// The text of the capacity shortfall hint.
fn render_hint(hint: Option<&CapacityShortfall>, out: &mut String) {
    let Some(hint) = hint else {
        return;
    };
    let causes: Vec<String> = hint
        .causes
        .iter()
        .map(|cause| match cause {
            ShortfallCause::LocalSnapshots { count } => {
                format!("{count} local snapshot(s) can keep the blocks")
            }
            ShortfallCause::LocalSnapshotsUnknown => {
                "local snapshots can keep the blocks (not known)".to_owned()
            }
            ShortfallCause::NotSettled => "the after-sample did not settle".to_owned(),
            ShortfallCause::OtherWrites => {
                "other processes can write in the same interval".to_owned()
            }
        })
        .collect();
    put_line!(
        out,
        "  Hint: {} Causes: {}.",
        hint.statement,
        causes.join("; ")
    );
}

/// The statement about the resource observations of a view. The capacity
/// statement is only for a view with a capacity observation: a process
/// stop has a memory-pressure observation and no capacity.
fn observation_note(effects: Option<&[ResourceEffect]>) -> Option<&'static str> {
    match effects {
        Some(effects)
            if effects
                .iter()
                .any(|effect| matches!(effect, ResourceEffect::Capacity(_))) =>
        {
            Some(CAPACITY_NOTE)
        }
        Some(_) => None,
        None => Some(NO_MEASUREMENT_NOTE),
    }
}

pub(super) fn render_effect(effect: &ResourceEffect, out: &mut String) {
    match effect {
        ResourceEffect::Capacity(capacity) => {
            let scope: String = escape(capacity.before().scope.identity_id.as_str());
            if let Some(delta) = capacity.delta() {
                put_line!(
                    out,
                    "  Observed capacity change of {scope}: {} (other activity contributes to this value)",
                    human_byte_delta(delta.get())
                );
            } else {
                put_line!(
                    out,
                    "  Observed capacity change of {scope}: no value (a measurement was not available)"
                );
            }
            let sample: AfterSample = capacity.after_sample();
            let state: &str = match sample.state {
                AfterSampleState::Settled => "settled",
                AfterSampleState::NotSettled => "not settled",
                AfterSampleState::Pending => {
                    "pending (not settled when its coordinator stopped before the end)"
                }
            };
            put_line!(
                out,
                "  After-sample of {scope}: {state}, {} {}",
                sample.samples,
                if sample.samples == 1 {
                    "sample"
                } else {
                    "samples"
                }
            );
        }
        ResourceEffect::MemoryPressure { before, after } => {
            let state = |observation: &svalnir_core::observation::Observation<
                svalnir_core::state::PressureState,
            >| {
                crate::text::observed(observation, |state| {
                    serde_json::to_value(state)
                        .ok()
                        .and_then(|value| value.as_str().map(escape))
                        .unwrap_or_else(|| "unknown".to_owned())
                })
            };
            put_line!(
                out,
                "  Observed memory pressure: {} before, {} after",
                state(before),
                state(after)
            );
        }
        ResourceEffect::ScopeAllocation(scope) => {
            let target: String = escape(scope.target_id().as_str());
            if let Some(delta) = scope.delta() {
                put_line!(
                    out,
                    "  Observed change of the private size of the scope of {target}: {} (other writers contribute to this value)",
                    human_byte_delta(delta.get())
                );
            } else {
                put_line!(
                    out,
                    "  Observed change of the private size of the scope of {target}: no value (a complete measurement was not available)"
                );
            }
        }
        ResourceEffect::ToolEstimate(estimate) => {
            put_line!(
                out,
                "  Size that the tool reported at the plan for {}: {} bytes (a figure of the tool, not a measurement and not a change of the capacity)",
                escape(estimate.target_id.as_str()),
                estimate.estimate.bytes.get()
            );
        }
        ResourceEffect::FileWork(_) | ResourceEffect::FootprintBeforeStop { .. } => {}
        ResourceEffect::Unrecognized => {
            out.push_str("  A resource observation of a kind that this build does not recognize\n");
        }
    }
}

#[cfg(test)]
mod tests {
    use svalnir_core::action::OperationState;

    use svalnir_core::action::ResourceEffect;

    use super::{EffectCounts, NO_MEASUREMENT_NOTE, observation_note};

    #[test]
    fn only_a_capacity_observation_has_the_capacity_note() {
        assert_eq!(observation_note(Some(&[])), None);
        assert_eq!(
            observation_note(Some(&[ResourceEffect::Unrecognized])),
            None
        );
        assert_eq!(observation_note(None), Some(NO_MEASUREMENT_NOTE));
    }

    #[test]
    fn an_empty_count_has_a_text() {
        assert_eq!(EffectCounts::default().summary(), "no target record");
        let counts = EffectCounts {
            moved_to_trash: 2,
            permanently_removed: 1,
            ..EffectCounts::default()
        };
        assert_eq!(counts.summary(), "1 permanently removed, 2 moved to Trash");
    }

    #[test]
    fn a_target_with_a_graceful_and_a_force_step_counts_once() {
        use svalnir_core::action::{
            Attribution, Checked, DispatchState, Durability, EffectEvidence, NativeResult,
            StopReason, TargetEffect, TargetResult, TargetResultRecord,
        };
        use svalnir_core::id::{AdapterId, TargetId};
        use svalnir_core::time::WallTime;

        let record = |target: &str, effect: TargetEffect| -> TargetResult {
            // A verified effect is an observation with a source and a time.
            let verified: bool = effect.is_verified();
            let attribution = if verified {
                Attribution::Established
            } else {
                Attribution::NotApplicable
            };
            Checked::new(TargetResultRecord {
                target_id: TargetId::new(target).unwrap(),
                member: None,
                dispatch: DispatchState::Submitted,
                effect,
                evidence: EffectEvidence {
                    native: NativeResult::Succeeded,
                    source: verified.then(|| AdapterId::new("example.adapter").unwrap()),
                    observed_at: verified.then(|| WallTime::from_unix(1_794_830_400, 0).unwrap()),
                    ..EffectEvidence::none()
                },
                attribution,
                durability: Durability::Durable,
                stop_reason: StopReason::Completed,
                failure: None,
            })
            .unwrap()
        };
        // Defect D-18 of host run 5: the graceful step left the application
        // running and the force step verified its exit.
        let results = [
            record("app", TargetEffect::StillRunning),
            record("app", TargetEffect::ExitVerified),
        ];
        let counts = EffectCounts::of(&results);
        assert_eq!(
            counts,
            EffectCounts {
                exit_verified: 1,
                ..EffectCounts::default()
            }
        );
        assert_eq!(counts.summary(), "1 exit observed");
        // A graceful step that verified the exit, and a second target that
        // still runs after its only step.
        let results = [
            record("app", TargetEffect::ExitVerified),
            record("other", TargetEffect::StillRunning),
        ];
        assert_eq!(
            EffectCounts::of(&results).summary(),
            "1 exit observed, 1 still running"
        );
    }

    #[test]
    fn unknown_outcome_is_not_settled() {
        assert!(!OperationState::UnknownOutcome.is_settled());
        assert!(OperationState::Failed.is_settled());
    }

    fn observed(
        bytes: u64,
    ) -> svalnir_core::observation::Observation<svalnir_core::quantity::Bytes> {
        serde_json::from_value(serde_json::json!({
            "metric_id": "disk.available_bytes",
            "scope": { "kind": "volume", "identity_id": "volume_1" },
            "value": bytes.to_string(),
            "unit": "byte",
            "kind": "gauge",
            "availability": "available",
            "reason": null,
            "coverage": "complete",
            "source": {
                "adapter_id": "macos.statfs",
                "adapter_revision": "1",
                "native_api": "statfs",
                "native_field": "f_bavail * f_bsize",
                "worker_id": "worker_1"
            },
            "sample": {
                "sample_id": "sample_1",
                "clock_domain": "clock_1",
                "boot_id": "boot_1",
                "collector_epoch": "collector_1",
                "started_monotonic_ns": "120000000000",
                "finished_monotonic_ns": "120003000000",
                "captured_at": "2026-11-16T12:00:00.003Z"
            }
        }))
        .unwrap()
    }

    /// A report of an operation that removed 4000 allocated bytes, whose
    /// available capacity changed from 10 000 to `after`.
    fn removal(after: u64, removed_entries: u64) -> super::OperationReport {
        use svalnir_core::action::{
            AfterSample, AfterSampleState, CapacityEffect, DispatchState, Durability, TriggerClass,
        };
        use svalnir_core::id::{ExecutorEpochId, OperationId, PlanId};
        use svalnir_core::quantity::{Bytes, EntryCount};

        super::OperationReport {
            operation_id: OperationId::new("operation_1").unwrap(),
            plan_id: PlanId::new("plan_1").unwrap(),
            state: OperationState::Completed,
            settled: true,
            dispatch: DispatchState::Submitted,
            durability: Durability::Durable,
            trigger_class: TriggerClass::Manual,
            admitted_at: svalnir_core::time::WallTime::from_unix(1_794_830_400, 0).unwrap(),
            executor_epoch: ExecutorEpochId::new("epoch_1").unwrap(),
            phase: None,
            stop: None,
            effects: EffectCounts::default(),
            target_results: Vec::new(),
            target_paths: std::collections::BTreeMap::new(),
            work: Some(super::WorkView {
                removed_entries: EntryCount::new(removed_entries),
                removed_logical_bytes: Bytes::new(4_000),
                removed_allocated_bytes: Bytes::new(4_000),
                trashed_entries: EntryCount::new(0),
                exact: true,
            }),
            resource_effects: Some(vec![ResourceEffect::Capacity(
                CapacityEffect::new(observed(10_000), observed(after)).with_after_sample(
                    AfterSample {
                        state: AfterSampleState::Settled,
                        samples: 2,
                    },
                ),
            )]),
            degraded_recording: None,
            acknowledged_at: None,
            origin: None,
            capacity_hint: None,
            session_stop: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn capacity_text_identifies_the_volume_and_pending_samples() {
        let mut out = String::new();
        let capacity = svalnir_core::action::CapacityEffect::new(observed(100), observed(95));
        super::render_effect(&ResourceEffect::Capacity(capacity), &mut out);
        assert!(
            out.contains("Observed capacity change of volume_1:"),
            "{out}"
        );
        assert!(out.contains("After-sample of volume_1: pending"), "{out}");
        assert!(out.contains("1 sample"), "{out}");
    }

    fn session_stop(settled: bool) -> super::OperationReport {
        let mut report = removal(10_000, 0);
        report.work = None;
        report.settled = settled;
        report.effects = EffectCounts {
            exit_verified: 2,
            skipped: 1,
            refused: 1,
            unknown_outcome: 1,
            already_exited: 1,
            ..EffectCounts::default()
        };
        report.resource_effects = Some(vec![ResourceEffect::FootprintBeforeStop {
            planned: 3,
            processes: vec![
                observed(2 * 1024 * 1024 * 1024),
                observed(512 * 1024 * 1024),
            ],
        }]);
        report.with_notes()
    }

    #[test]
    fn a_settled_session_stop_has_the_counts_and_the_footprint_before_the_stop() {
        let report = session_stop(true);
        let mut text = String::new();
        report.render(&mut text);
        assert!(
            text.contains("  Session stop: 2 verified exits, 2 skipped, 1 unknown outcomes\n"),
            "{text}"
        );
        assert!(
            text.contains("  Footprint before the stop: 2.5 GiB (2 of 3 processes measured) (not reclaimed memory)\n"),
            "{text}"
        );
        assert!(report.notes.contains(&super::FOOTPRINT_NOTE));
        assert!(!text.to_lowercase().contains("reclaimed memory:"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["session_stop"]["verified_exits"], 2);
        assert_eq!(json["session_stop"]["skipped"], 2);
        assert_eq!(json["session_stop"]["unknown_outcomes"], 1);
        assert_eq!(json["session_stop"]["measured_processes"], 2);
        assert_eq!(json["session_stop"]["planned_processes"], 3);
        assert_eq!(
            json["session_stop"]["footprint_before_stop_bytes"],
            (2_u64 * 1024 * 1024 * 1024 + 512 * 1024 * 1024).to_string()
        );
    }

    #[test]
    fn an_operation_that_is_not_settled_or_has_no_footprint_has_no_session_line() {
        let mut text = String::new();
        session_stop(false).render(&mut text);
        assert!(!text.contains("Session stop:"), "{text}");
        let mut text = String::new();
        removal(10_000, 1).with_notes().render(&mut text);
        assert!(!text.contains("Session stop:"), "{text}");
    }

    #[test]
    fn the_capacity_hint_is_given_only_below_a_quarter_of_the_removed_bytes() {
        use svalnir_core::action::{ShortfallCause, SnapshotEvidence};

        // The capacity grew by 500 of 4000 removed bytes: a hint, with the
        // snapshots that the list has.
        let hinted = removal(10_500, 3).with_capacity_hint(SnapshotEvidence::Listed(2));
        let hint = hinted.capacity_hint.as_ref().unwrap();
        assert_eq!(
            hint.causes,
            [
                ShortfallCause::LocalSnapshots { count: 2 },
                ShortfallCause::OtherWrites
            ]
        );
        let mut text = String::new();
        hinted.render(&mut text);
        assert!(text.contains("Hint: A hint, not a result"), "{text}");
        assert!(text.contains("2 local snapshot(s)"), "{text}");
        let value = serde_json::to_value(&hinted).unwrap();
        assert_eq!(value["capacity_hint"]["observed_change"], "500");
        // The state is the same: a hint changes no result.
        assert_eq!(value["state"], "Completed");
        // At a quarter: no hint, and no field.
        let enough = removal(11_000, 3).with_capacity_hint(SnapshotEvidence::Unknown);
        assert_eq!(enough.capacity_hint, None);
        assert!(
            serde_json::to_value(&enough)
                .unwrap()
                .get("capacity_hint")
                .is_none()
        );
        // No removed entry (a Trash transfer): no hint.
        let trash = removal(10_000, 0).with_capacity_hint(SnapshotEvidence::Unknown);
        assert_eq!(trash.capacity_hint, None);
    }
}
