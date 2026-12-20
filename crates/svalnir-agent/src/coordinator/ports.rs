//! The interfaces that the coordinator needs from its environment.
//!
//! Each interface is a trait, so a test gives a temporary journal, a
//! controlled clock, synthetic measurements, and a synthetic process
//! backend. The production implementations are in this file also, where
//! one exists.

use std::fmt::Debug;

use svalnir_core::action::{
    Journal, Operation, Plan, PlanApproval, Principal, ResourceEffect, StopFence, TargetBinding,
};
use svalnir_core::authority::Generation;
use svalnir_core::file::FileObjectEvidence;
use svalnir_core::grant::{ActionRequest, Authorization, EvidenceStamp, IncidentBudget, Refusal};
use svalnir_core::id::{
    ExecutorEpochId, IncidentId, LeaseId, OperationId, RequestId, StepId, VolumeId,
};
use svalnir_core::observation::Observation;
use svalnir_core::plan::PlanMode;
use svalnir_core::policy::{EvaluationClock, ProtectionFact};
use svalnir_core::process::ProcessIdentity;
use svalnir_core::quantity::Bytes;
use svalnir_core::state::PressureState;
use svalnir_core::time::WallTime;

use crate::executor::fs::{AdmittedStep, ApprovedRoots, FsExecutor, StepOutcome, StopSignal};
use crate::executor::owner::{AdmittedOwnerStep, OwnerExecutor, OwnerRun};
use crate::executor::process::{
    ExecutorError, GenerationState, Observation as ExitObservation, ProcessControl,
    ProcessExecutor, StepClock, StepInput, StepRun, StopRequest,
};
use crate::journal::{
    Acknowledged, Acknowledgment, ClaimedRequest, CoordinationStart, CoordinatorLock,
    DescendantChange, IncidentUsage, OperationJournal, OperationJournalError, OwnerProcess,
    RecoveryRecord, RequestCompletion, UnreadableOperation, VolatilePersistReport, VolatileRecord,
};
use crate::platform::process::ProcessSource;
use crate::protection::ProtectedLocations;
use crate::rules::ProducerActivity;
use crate::rules::in_use::UnitUse;
use crate::rules::projects::UnitRecheck;
use crate::rules::worktrees::WorktreeStage;
use std::path::Path;
use svalnir_core::rule::RuleRef;
use svalnir_core::rule::owner::OwnerOperation;

/// One reading of the clocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeReading {
    /// The monotonic time with its clock domain and its boot.
    pub clock: EvaluationClock,
    /// The wall-clock time, for history records and grant expiry.
    pub wall: WallTime,
}

/// The clocks of the coordinator.
///
/// The coordinator never sleeps and reads no other clock, so a test moves
/// the time between two calls of
/// [`Coordinator::step`](super::Coordinator::step).
pub trait Clock: Debug {
    /// The current time. `None` when a clock gave no value: the
    /// coordinator then dispatches nothing.
    fn now(&self) -> Option<TimeReading>;
}

/// The revisions that are in effect now, for the comparison with the
/// revisions that a plan is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevisionSnapshot {
    /// The policy revision in effect. `None` before the first activation.
    pub policy_revision: Option<svalnir_core::id::PolicyRevisionId>,
    /// The current generation of each action grant that is in effect.
    pub action_grants: Vec<svalnir_core::authority::ActionGrantRef>,
    /// The rule revisions that the registry has now for the mode.
    pub rules: Vec<RuleRef>,
}

/// Whether the trigger of an automatic plan holds at a dispatch boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerStanding {
    /// The qualified predicate holds, with the newest measurement that
    /// supports it.
    Holds(EvidenceStamp),
    /// The predicate does not hold now. The incident can stay open.
    Cleared,
    /// No fresh evaluation exists. This permits no dispatch.
    Unknown,
}

/// The authority records and the policy facts that admission and each
/// dispatch boundary read.
///
/// The foreground protection of an automatic step, read now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForegroundCheck {
    /// Foreground protection is off in the policy revision in effect, or
    /// no process of the target belongs to the active application.
    Permitted,
    /// A process of the target belongs to the active application, and
    /// foreground protection is on.
    Foreground,
    /// The foreground state of the target is not known, and foreground
    /// protection is on. This state is not `Permitted`.
    Unknown,
}

/// The owner of the records (the controller and the agent runtime) changes
/// them between two calls; the coordinator reads them again at each
/// boundary and keeps no copy.
pub trait AuthoritySource: Debug {
    /// Asks [`svalnir_core::grant::authorize`] with the current records.
    ///
    /// # Errors
    ///
    /// Returns the [`Refusal`] of the grant module.
    fn authorize(
        &self,
        request: &ActionRequest<'_>,
        time: &TimeReading,
    ) -> Result<Authorization, Refusal>;

    /// The revisions in effect, for a plan of `mode`.
    fn revisions(&self, mode: PlanMode, time: &TimeReading) -> RevisionSnapshot;

    /// The budget record of an incident.
    fn incident(&self, incident_id: &IncidentId) -> Option<IncidentBudget>;

    /// Whether the trigger of an automatic plan holds now.
    fn trigger(&self, plan: &Plan, time: &TimeReading) -> TriggerStanding;

    /// The fact of the hard-protection catalog for the processes of a
    /// target, with the control plane of this process: the members of an
    /// application target, or the one process of a process target
    /// ([`TargetBinding::processes`]). `limit` is the limit of the rule
    /// "System executable" for a process target with the sealed facts of a
    /// leftover in a manual plan ([`TargetBinding::leftover_limit`]); it
    /// applies only to a list of one process.
    fn protection(
        &self,
        processes: &[ProcessIdentity],
        limit: Option<svalnir_core::policy::LeftoverLimit>,
    ) -> ProtectionFact;

    /// The foreground protection of an automatic step on the processes of a
    /// target: the members of an application target, or the one process
    /// of a process target. The coordinator asks it immediately before the
    /// call of each step of an automatic plan (`docs/POLICY_SPEC.md`
    /// section 10, "Foreground protection is checked before each step").
    /// Only [`ForegroundCheck::Permitted`] permits the call.
    fn foreground(&self, processes: &[ProcessIdentity]) -> ForegroundCheck;

    /// The home directory of the user and the state directory of Svalnir,
    /// for the catalog of protected file locations
    /// ([`ProtectedLocations`]). The coordinator applies the catalog to
    /// each file target of a plan at admission. A location that is not
    /// known gives an unknown protection, which refuses the plan.
    fn protected_locations(&self) -> ProtectedLocations;

    /// One reading of the mount table, for the catalog of protected file
    /// locations. `None` when the table cannot be read: the coordinator
    /// then refuses a plan with a file target, because the protection of
    /// the path is not known.
    fn mount_table(&self) -> Option<crate::platform::volume::MountTable> {
        crate::platform::volume::MountTable::read().ok()
    }

    /// The `[protections]` table of the policy revision in effect. The
    /// coordinator applies it to each target of a plan at admission, with
    /// the predicates of the plan builders. `None` when the table is not
    /// known, which refuses the plan.
    fn protections(&self) -> Option<svalnir_core::config::Protections>;

    /// The approved roots of this process for an automatic operation, as
    /// the owner of the records resolved them from the rule declarations
    /// and the configuration in effect. A process with no automatic
    /// operation gives an empty set.
    fn automatic_roots(&self) -> ApprovedRoots;

    /// Whether the producer of the data of `rule` is active now, from
    /// evidence that this call reads. The coordinator asks immediately
    /// before each step of an eviction. Only
    /// [`ProducerActivity::Inactive`] permits the step.
    fn producer_activity(&self, rule: &RuleRef) -> ProducerActivity;

    /// Whether a process of the user uses the file target at `path` now,
    /// from an inventory that this call reads (`docs/CLEANUP_RULES.md`
    /// section 6). The coordinator asks immediately before each step of an
    /// eviction, after [`producer_activity`](Self::producer_activity). Only
    /// [`UnitUse::NotInUse`] permits the step.
    fn unit_use(&self, path: &Path) -> UnitUse;

    /// The checks of the rule for the file target at `path` below its
    /// approved root `root`, from evidence that this call reads: for
    /// `project.dependency-directory`, the layout `layout` of the sealed
    /// plan with its markers, the protected children, and the build
    /// processes of the project. The coordinator asks immediately before
    /// each step of an eviction, after [`unit_use`](Self::unit_use). Only
    /// [`UnitRecheck::Passed`] permits the step.
    ///
    /// The default has no evidence for that rule, so it refuses its steps;
    /// a rule with no such check passes.
    fn unit_recheck(
        &self,
        rule: &RuleRef,
        layout: Option<&str>,
        _root: &Path,
        _path: &Path,
        _admitted: &[svalnir_core::action::AdmittedRepository],
        _trigger: &svalnir_core::action::TriggerClass,
    ) -> UnitRecheck {
        if rule.id.as_str() == crate::rules::projects::PROJECT_RULE_ID
            || crate::rules::clear::is_clear_rule(rule.id.as_str())
            || rule.id.as_str() == crate::rules::XCODE_DERIVED_DATA_RULE_ID
            || layout == Some(crate::rules::XCODE_ORPHAN_LAYOUT)
        {
            UnitRecheck::Unknown("unit_recheck_unavailable")
        } else {
            UnitRecheck::Passed
        }
    }

    /// The checks of `git.linked-worktree` for a step of the plan of one
    /// linked worktree (`docs/CLEANUP_RULES.md` section 12, "Removal
    /// mode"), from evidence that this call reads: for
    /// [`WorktreeStage::Directory`] and [`WorktreeStage::Missing`], the
    /// inspection of the worktree again, compared with the sealed binding
    /// `worktree`; for [`WorktreeStage::Record`] and
    /// [`WorktreeStage::Missing`], the identity of the record and the commit
    /// of its `HEAD`. The coordinator asks immediately before each step of
    /// such a plan, after [`unit_use`](Self::unit_use). Only
    /// [`UnitRecheck::Passed`] permits the step.
    ///
    /// The default has no evidence, so it refuses each step.
    fn worktree_recheck(
        &self,
        _worktree: &svalnir_core::action::WorktreeBinding,
        _stage: WorktreeStage,
    ) -> UnitRecheck {
        UnitRecheck::Unknown(crate::rules::worktrees::WORKTREE_RECHECK_UNAVAILABLE)
    }

    /// The check of a step of a duplicate plan (`docs/ACTION_CONTRACTS.md`
    /// section 7, `MoveToTrash`, duplicate plan): the kept copy and the
    /// target at `target`, with the object `target_object`, are read again
    /// in full and compared with the sealed record `sealed`. The coordinator
    /// asks immediately before each step of such a plan. Only
    /// [`UnitRecheck::Passed`] permits the step, and
    /// [`UnitRecheck::Absent`] is a target that is gone.
    ///
    /// `stop` is read between the blocks of each read; a stopped read fails
    /// the check. The default reads the two files
    /// ([`crate::duplicates::recheck()`]): the check needs no record of the
    /// authority.
    fn duplicate_recheck(
        &self,
        target: &Path,
        target_object: Option<&FileObjectEvidence>,
        sealed: &svalnir_core::action::DuplicateTarget,
        stop: &dyn Fn() -> bool,
    ) -> UnitRecheck {
        crate::duplicates::recheck(target, target_object, sealed, stop)
    }

    /// The reviewed owner-operation declaration of the exact rule revision
    /// `rule`, from the registry of the records
    /// ([`svalnir_core::rule::RuleRegistry::owner_operation`]). The
    /// coordinator makes the command of an owner step again from it at
    /// admission. `None` for a rule with no owner operation.
    fn owner_operation(&self, rule: &RuleRef) -> Option<OwnerOperation>;
}

/// The measurements of outcome verification.
///
/// A measurement that is not available is an unavailable observation. It
/// is never zero.
pub trait Measurements: Debug {
    /// The available capacity of a volume.
    fn capacity(&mut self, volume: &VolumeId) -> Observation<Bytes>;

    /// The memory pressure of the host.
    fn memory_pressure(&mut self) -> Observation<PressureState>;

    fn process_footprints(&mut self, _processes: &[ProcessIdentity]) -> Vec<Observation<Bytes>> {
        Vec::new()
    }
}

/// The identities that the coordinator makes.
pub trait IdSource: Debug {
    /// A new operation identity. Each call gives a different value.
    fn operation_id(&mut self) -> Option<OperationId>;

    /// A new lease identity. Each call gives a different value.
    fn lease_id(&mut self) -> Option<LeaseId>;
}

/// The filesystem executor, as the coordinator calls it.
pub trait FilesystemExecutor: Debug {
    /// Does one admitted step under `roots`.
    ///
    /// The caller reads its stop conditions before the call. The
    /// executor reads `signal` between the entries of a directory target,
    /// and issues no further call after a stop. A stopped directory
    /// target has one of these results: `Skipped` with no submission (no
    /// call was issued), `UnknownOutcome` with a submission and the stop
    /// reason of the signal (a part of the tree was removed), or
    /// `Refused` (each issued call had no effect).
    ///
    /// # Errors
    ///
    /// Returns the fault of the executor: it finished the work on the
    /// target and made no consistent target result.
    fn execute(
        &self,
        roots: &ApprovedRoots,
        step: AdmittedStep<'_>,
        signal: &dyn StopSignal,
    ) -> StepOutcome;
}

impl FilesystemExecutor for FsExecutor {
    fn execute(
        &self,
        roots: &ApprovedRoots,
        step: AdmittedStep<'_>,
        signal: &dyn StopSignal,
    ) -> StepOutcome {
        self.execute_step_until(roots, step, signal)
    }
}

/// The owner executor, as the coordinator calls it.
pub trait OwnerOperationExecutor: Debug {
    /// Starts one admitted owner step under `roots` on a worker thread and
    /// returns its handle; the call does not wait for the command
    /// (`docs/ACTION_CONTRACTS.md` section 7).
    fn begin(&self, roots: &ApprovedRoots, step: AdmittedOwnerStep<'_>) -> OwnerRun;
}

impl OwnerOperationExecutor for OwnerExecutor {
    fn begin(&self, roots: &ApprovedRoots, step: AdmittedOwnerStep<'_>) -> OwnerRun {
        Self::begin(self, roots, step)
    }
}

/// The process executor, as the coordinator calls it. Neither function
/// waits.
pub trait ApplicationExecutor: Debug {
    /// Starts one step.
    ///
    /// # Errors
    ///
    /// Returns the [`ExecutorError`] of the executor. No call was issued.
    fn begin(&self, input: StepInput<'_>) -> Result<StepRun, ExecutorError>;

    /// Reads the members of an observation one time.
    ///
    /// # Errors
    ///
    /// Returns the [`ExecutorError`] of the executor.
    fn poll(
        &self,
        observation: Box<ExitObservation>,
        stop: Option<StopRequest>,
    ) -> Result<StepRun, ExecutorError>;
}

impl<S, C, K> ApplicationExecutor for ProcessExecutor<S, C, K>
where
    S: ProcessSource + Debug,
    C: ProcessControl + Debug,
    K: StepClock + Debug,
{
    fn begin(&self, input: StepInput<'_>) -> Result<StepRun, ExecutorError> {
        ProcessExecutor::begin(self, input)
    }

    fn poll(
        &self,
        observation: Box<ExitObservation>,
        stop: Option<StopRequest>,
    ) -> Result<StepRun, ExecutorError> {
        observation.poll(self, stop)
    }
}

/// What a fresh reading shows about a planned file object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProbe {
    /// The name has no entry.
    Absent,
    /// The name has the planned object.
    PlannedObject,
    /// The name has a different object, or the plan has no identity to
    /// compare. A different object is a different target.
    OtherObject,
    /// The reading failed. It supports no conclusion.
    Unknown,
}

/// The fresh evidence of restart reconciliation. Each function only
/// reads.
pub trait TargetProbe: Debug {
    /// Reads the entry of a file target.
    fn file(&self, target: &TargetBinding) -> FileProbe;

    /// Reads one planned process generation.
    fn process(&self, planned: &ProcessIdentity) -> GenerationState;

    /// Whether a process of the recorded command of an owner step lives:
    /// the command, a process of its group, or a process for which it is
    /// responsible. The default reads the process table of the host
    /// ([`crate::executor::owner::process_lives`]).
    fn owner_process_lives(&self, process: &OwnerProcess) -> bool {
        crate::executor::owner::process_lives(process)
    }

    /// Stops each live process of the recorded command of an owner step,
    /// for the reconciliation after a restart. Returns whether a process
    /// of the command lives after the stop. The default signals the
    /// processes of the host by their identities
    /// ([`crate::executor::owner::stop_recorded`]).
    fn stop_owner_process(&self, process: &OwnerProcess) -> bool {
        crate::executor::owner::stop_recorded(process, crate::executor::owner::RECORDED_STOP_GRACE)
    }
}

/// The probe of the running system: `lstat` on the approved root, on each
/// directory below it, and on the entry of a file target, and the
/// process source of the collector for a process generation. The probe
/// reads by path: it is evidence for a record, and no action follows it.
#[derive(Debug)]
pub struct SystemProbe<S> {
    roots: ApprovedRoots,
    source: S,
}

impl<S: ProcessSource + Debug> SystemProbe<S> {
    /// Makes the probe for the approved roots and a process source.
    pub const fn new(roots: ApprovedRoots, source: S) -> Self {
        Self { roots, source }
    }
}

impl<S: ProcessSource + Debug> TargetProbe for SystemProbe<S> {
    fn file(&self, target: &TargetBinding) -> FileProbe {
        use std::os::unix::fs::MetadataExt;

        let TargetBinding::File(file) = target else {
            return FileProbe::Unknown;
        };
        // A root record of this process that is not the root of the plan
        // gives no conclusion: the entry name below a different directory
        // is not the target. With no record of this process, the reading
        // uses the root that the sealed plan binds: the reading changes
        // nothing, and each comparison below is with the plan.
        if self
            .roots
            .root(&file.root_id)
            .is_some_and(|root| root.path != file.root_path || root.object != file.root_object)
        {
            return FileProbe::Unknown;
        }
        // `st_dev` is a signed number, and the standard library gives it
        // with its sign extended.
        let is_object = |metadata: &std::fs::Metadata, object: &FileObjectEvidence| {
            u64::from_ne_bytes(i64::from(object.device.get()).to_ne_bytes()) == metadata.dev()
                && object.inode.get() == metadata.ino()
        };
        // The root must be the approved directory. A root that is absent
        // (a volume that is not mounted) or replaced gives no conclusion
        // about an entry below it.
        let mut path = file.root_path.to_path_buf();
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && is_object(&metadata, &file.root_object) => {}
            _ => return FileProbe::Unknown,
        }
        // Each directory between the root and the entry must be a
        // directory and not a symbolic link: a link can lead to a place
        // where the name is absent.
        let relative = file.relative_entry.to_path_buf();
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            path.push(component);
            if components.peek().is_none() {
                break;
            }
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return FileProbe::Absent;
                }
                Ok(_) | Err(_) => return FileProbe::Unknown,
            }
        }
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => match &file.object {
                Some(object) if is_object(&metadata, object) => FileProbe::PlannedObject,
                _ => FileProbe::OtherObject,
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => FileProbe::Absent,
            Err(_) => FileProbe::Unknown,
        }
    }

    fn process(&self, planned: &ProcessIdentity) -> GenerationState {
        use crate::platform::process::QueryFailure;

        match self.source.process_info(planned.pid) {
            Err(QueryFailure::Gone) => GenerationState::Exited,
            Err(failure) => GenerationState::Unknown(failure),
            Ok(info) if info.pid != planned.pid => {
                GenerationState::Unknown(QueryFailure::Inconsistent)
            }
            Ok(info) if info.start_time != planned.start_time => GenerationState::Replaced,
            Ok(info) if info.zombie => GenerationState::Exited,
            Ok(_) => GenerationState::Running,
        }
    }
}

/// The operation journal with the coordination, queue, and recovery
/// functions that the coordinator calls.
///
/// [`OperationJournal`] is the implementation. A test wraps it to make a
/// write fail at a selected point.
pub trait CoordinatorJournal: Journal {
    /// Registers this coordinator. See
    /// [`OperationJournal::begin_coordination`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn begin_coordination(
        &mut self,
        lock: &CoordinatorLock,
        epoch: &ExecutorEpochId,
        started_at: WallTime,
    ) -> Result<CoordinationStart, OperationJournalError>;

    /// Ends a pending reconciliation.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn complete_reconciliation(
        &mut self,
        epoch: &ExecutorEpochId,
    ) -> Result<(), OperationJournalError>;

    /// Releases the registration at a clean stop.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn end_coordination(&mut self, epoch: &ExecutorEpochId) -> Result<(), OperationJournalError>;

    /// The number of operations that are not settled.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn unsettled_operation_count(&self) -> Result<u64, OperationJournalError>;

    /// The operations that are not settled, with their recovery evidence.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn recovery_records(&self, limit: usize) -> Result<Vec<RecoveryRecord>, OperationJournalError>;

    /// The operations that are not settled and whose record cannot be
    /// read. See [`OperationJournal::unreadable_operations`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn unreadable_operations(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadableOperation>, OperationJournalError>;

    /// The consumed budget of an incident. See
    /// [`OperationJournal::incident_usage`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn incident_usage(
        &self,
        incident_id: &IncidentId,
        generation: Generation,
    ) -> Result<Option<IncidentUsage>, OperationJournalError>;

    /// Records the acknowledgment of an `UnknownOutcome` operation. See
    /// [`OperationJournal::acknowledge_unknown_outcome`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn acknowledge_unknown_outcome(
        &mut self,
        operation_id: &OperationId,
        principal: &Principal,
        at: WallTime,
        epoch: &ExecutorEpochId,
    ) -> Result<Acknowledged, OperationJournalError>;

    /// The acknowledgment of an operation. See
    /// [`OperationJournal::acknowledgment`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn acknowledgment(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<Acknowledgment>, OperationJournalError>;

    /// Claims the oldest queued request.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn claim_next_request(
        &mut self,
        epoch: &ExecutorEpochId,
    ) -> Result<Option<ClaimedRequest>, OperationJournalError>;

    /// Completes a claimed request.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn complete_request(
        &mut self,
        request_id: &RequestId,
        epoch: &ExecutorEpochId,
        completion: &RequestCompletion,
    ) -> Result<(), OperationJournalError>;

    /// Writes the pending records of the volatile record to this journal.
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn persist_volatile(
        &mut self,
        record: &mut VolatileRecord,
    ) -> Result<VolatilePersistReport, OperationJournalError>;

    /// Records the resource observations of an operation. See
    /// [`OperationJournal::record_resource_effects`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn record_resource_effects(
        &mut self,
        operation_id: &OperationId,
        effects: &[ResourceEffect],
    ) -> Result<(), OperationJournalError>;

    /// The recorded resource observations of an operation. See
    /// [`OperationJournal::resource_effects`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn resource_effects(
        &self,
        operation_id: &OperationId,
    ) -> Result<Vec<ResourceEffect>, OperationJournalError>;

    /// Records the process of the command of an owner step. See
    /// [`OperationJournal::record_owner_process`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn record_owner_process(
        &mut self,
        operation_id: &OperationId,
        step_id: &StepId,
        process: &OwnerProcess,
    ) -> Result<(), OperationJournalError>;

    /// Applies a change of the descendants to the process record of an
    /// owner step. See
    /// [`OperationJournal::record_owner_descendants`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn record_owner_descendants(
        &mut self,
        operation_id: &OperationId,
        step_id: &StepId,
        change: &DescendantChange,
    ) -> Result<(), OperationJournalError>;

    /// The process records of the owner steps of an operation. See
    /// [`OperationJournal::owner_processes`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn owner_processes(
        &self,
        operation_id: &OperationId,
    ) -> Result<Vec<OwnerProcess>, OperationJournalError>;

    /// The operation of an earlier apply of the plan. See
    /// [`OperationJournal::earlier_operation`].
    ///
    /// # Errors
    ///
    /// Returns the error of the journal.
    fn earlier_operation(
        &self,
        approval: &PlanApproval,
        principal: &Principal,
    ) -> Result<Option<Operation>, OperationJournalError>;

    /// Writes the stop fence of an operation. The result says whether the
    /// fence is durable or is a stop of this instance only.
    fn stop_fence(&mut self, operation_id: &OperationId) -> StopFence {
        match self.set_stop_fence(operation_id) {
            Ok(()) => StopFence::Durable,
            Err(_) => StopFence::CurrentInstance,
        }
    }
}

impl CoordinatorJournal for OperationJournal {
    fn earlier_operation(
        &self,
        approval: &PlanApproval,
        principal: &Principal,
    ) -> Result<Option<Operation>, OperationJournalError> {
        Self::earlier_operation(self, approval, principal)
    }

    fn begin_coordination(
        &mut self,
        lock: &CoordinatorLock,
        epoch: &ExecutorEpochId,
        started_at: WallTime,
    ) -> Result<CoordinationStart, OperationJournalError> {
        Self::begin_coordination(self, lock, epoch, started_at)
    }

    fn complete_reconciliation(
        &mut self,
        epoch: &ExecutorEpochId,
    ) -> Result<(), OperationJournalError> {
        Self::complete_reconciliation(self, epoch)
    }

    fn end_coordination(&mut self, epoch: &ExecutorEpochId) -> Result<(), OperationJournalError> {
        Self::end_coordination(self, epoch)
    }

    fn unsettled_operation_count(&self) -> Result<u64, OperationJournalError> {
        Self::unsettled_operation_count(self)
    }

    fn recovery_records(&self, limit: usize) -> Result<Vec<RecoveryRecord>, OperationJournalError> {
        Self::recovery_records(self, limit)
    }

    fn unreadable_operations(
        &self,
        limit: usize,
    ) -> Result<Vec<UnreadableOperation>, OperationJournalError> {
        Self::unreadable_operations(self, limit)
    }

    fn record_resource_effects(
        &mut self,
        operation_id: &OperationId,
        effects: &[ResourceEffect],
    ) -> Result<(), OperationJournalError> {
        Self::record_resource_effects(self, operation_id, effects)
    }

    fn resource_effects(
        &self,
        operation_id: &OperationId,
    ) -> Result<Vec<ResourceEffect>, OperationJournalError> {
        Self::resource_effects(self, operation_id)
    }

    fn incident_usage(
        &self,
        incident_id: &IncidentId,
        generation: Generation,
    ) -> Result<Option<IncidentUsage>, OperationJournalError> {
        Self::incident_usage(self, incident_id, generation)
    }

    fn acknowledge_unknown_outcome(
        &mut self,
        operation_id: &OperationId,
        principal: &Principal,
        at: WallTime,
        epoch: &ExecutorEpochId,
    ) -> Result<Acknowledged, OperationJournalError> {
        Self::acknowledge_unknown_outcome(self, operation_id, principal, at, epoch)
    }

    fn acknowledgment(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<Acknowledgment>, OperationJournalError> {
        Self::acknowledgment(self, operation_id)
    }

    fn claim_next_request(
        &mut self,
        epoch: &ExecutorEpochId,
    ) -> Result<Option<ClaimedRequest>, OperationJournalError> {
        Self::claim_next_request(self, epoch)
    }

    fn complete_request(
        &mut self,
        request_id: &RequestId,
        epoch: &ExecutorEpochId,
        completion: &RequestCompletion,
    ) -> Result<(), OperationJournalError> {
        Self::complete_request(self, request_id, epoch, completion)
    }

    fn persist_volatile(
        &mut self,
        record: &mut VolatileRecord,
    ) -> Result<VolatilePersistReport, OperationJournalError> {
        record.persist_into(self)
    }

    fn record_owner_process(
        &mut self,
        operation_id: &OperationId,
        step_id: &StepId,
        process: &OwnerProcess,
    ) -> Result<(), OperationJournalError> {
        Self::record_owner_process(self, operation_id, step_id, process)
    }

    fn owner_processes(
        &self,
        operation_id: &OperationId,
    ) -> Result<Vec<OwnerProcess>, OperationJournalError> {
        Self::owner_processes(self, operation_id)
    }

    fn record_owner_descendants(
        &mut self,
        operation_id: &OperationId,
        step_id: &StepId,
        change: &DescendantChange,
    ) -> Result<(), OperationJournalError> {
        Self::record_owner_descendants(self, operation_id, step_id, change)
    }
}
