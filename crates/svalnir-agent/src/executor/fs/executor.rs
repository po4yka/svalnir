//! The filesystem executor: one admitted step to one target result.

use std::cell::Cell;
use std::ffi::CString;
use std::os::fd::AsFd as _;
use std::time::SystemTime;

use svalnir_core::action::{
    ActionClass, ActionStage, Attribution, Checked, DispatchState, EffectEvidence, NativeResult,
    StopReason, TargetEffect, TargetResultRecord, WorkCharge,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::rule::HardLinkPolicy;
use svalnir_core::time::WallTime;

use super::errors::{CallVerdict, Cause, code, mutation_verdict};
use super::model::{
    AdmittedStep, ApprovedRoots, BatchOutcome, ConfigError, ExecutionFault, ExecutorLimits,
    FsExecutorConfig, FsTargetOutcome, MAX_BATCH_STEPS, NeverStop, ProcessedWork, StepOutcome,
    Stop, StopSignal, path_components,
};
use super::native::{self, Kind};
use super::remove::{
    Attempt, BLOCK_BYTES, EntryOutcome, Observed, TreeBounds, TreeHardLinks, TreeRemoval,
    count_removed, observe_entry, remove_file, remove_tree,
};
use super::resolve::{Checkpoint, HomeGuard, Injection, Located, Refusal, Resolution, locate};
use super::trash::{SystemTrash, TrashBackend, TrashFailure, TrashReply, TrashRequest};

/// How a directory target of `class` with the bound hard-link policy
/// `policy` treats a hard-linked regular file. Only an eviction with the
/// confined policy accepts one; a policy that the build does not recognize
/// refuses it.
fn tree_hard_links(class: &ActionClass, policy: &HardLinkPolicy) -> TreeHardLinks {
    match (class, policy) {
        (ActionClass::EvictRegenerableData, HardLinkPolicy::Confined) => TreeHardLinks::Confined,
        (ActionClass::EvictRegenerableData, HardLinkPolicy::Shared) => TreeHardLinks::Shared,
        (ActionClass::EvictRegenerableData, _) => TreeHardLinks::Refuse,
        _ => TreeHardLinks::Permit,
    }
}

/// The checks of a permanent removal before its first call, after the
/// revalidation of the target:
///
/// - The parent directory has no locking flag. Its entries cannot be
///   removed, and a directory target would be removed in part.
/// - A regular file of an eviction has one name. The removal of one name
///   of several frees no space. The confined hard-link policy applies to a
///   directory target only, in [`remove_tree`].
/// - A regular file or a symbolic link is not larger than the work charge of
///   the binding. A directory target is compared in [`remove_tree`].
fn check_removal(
    located: &Located,
    charge: WorkCharge,
    class: &ActionClass,
) -> Result<(), Refusal> {
    let parent: native::Metadata = native::stat_descriptor(located.parent.as_fd())
        .map_err(|error| Refusal::read_failure(&error))?;
    if parent.locked {
        return Err(Refusal::skipped(Cause::eligibility(code::LOCKED_OBJECT)));
    }
    let metadata: &native::Metadata = &located.metadata;
    if *class == ActionClass::EvictRegenerableData
        && metadata.kind == Kind::File
        && metadata.link_count > 1
    {
        return Err(Refusal::skipped(Cause::eligibility(
            code::TARGET_HARD_LINKED,
        )));
    }
    if matches!(metadata.kind, Kind::File | Kind::Symlink) {
        // A negative block count is not a valid measurement; it refuses
        // the target.
        let allocated: Option<u64> = u64::try_from(metadata.blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(BLOCK_BYTES));
        if allocated.is_none_or(|bytes| bytes > charge.work_bytes.get()) {
            return Err(Refusal::skipped(Cause::evidence(code::TARGET_GREW)));
        }
    }
    Ok(())
}

/// The parts of one target result before the consistency check.
#[derive(Debug)]
struct Draft {
    dispatch: DispatchState,
    effect: TargetEffect,
    native: NativeResult,
    /// Whether the executor observed the entry for this result.
    observed: bool,
    attribution: Attribution,
    stop_reason: StopReason,
    failure: Option<(Cause, ActionStage)>,
    work: ProcessedWork,
    trash_item: Option<LosslessPath>,
}

impl Draft {
    /// A target for which no call was issued.
    fn not_submitted(effect: TargetEffect, stop_reason: StopReason) -> Self {
        Self {
            dispatch: DispatchState::NotSubmitted,
            effect,
            native: NativeResult::NotCalled,
            observed: false,
            attribution: Attribution::NotApplicable,
            stop_reason,
            failure: None,
            work: ProcessedWork::none(),
            trash_item: None,
        }
    }

    /// A target that was not started because of a stop.
    fn stopped(stop: Stop) -> Self {
        Self::not_submitted(TargetEffect::Skipped, stop.stop_reason())
    }

    /// A target that a check did not permit, or for which a read-only call
    /// failed.
    fn refused(refusal: Refusal) -> Self {
        let mut draft = Self::not_submitted(TargetEffect::Skipped, refusal.stop_reason);
        draft.failure = Some((refusal.cause, ActionStage::Dispatch));
        draft
    }

    /// A target that was absent at its revalidation.
    fn absent_before_call() -> Self {
        let mut draft = Self::not_submitted(TargetEffect::AlreadyAbsent, StopReason::Completed);
        draft.observed = true;
        draft
    }

    /// A target for which a call was issued.
    fn submitted(effect: TargetEffect, native: NativeResult, work: ProcessedWork) -> Self {
        Self {
            dispatch: DispatchState::Submitted,
            effect,
            native,
            observed: true,
            attribution: Attribution::NotApplicable,
            stop_reason: StopReason::Completed,
            failure: None,
            work,
            trash_item: None,
        }
    }

    /// The backend found no entry: the entry was absent when the call ran.
    /// The cause of the absence is not established. `native` is what the
    /// backend returned.
    fn absent_at_call(native: NativeResult, work: ProcessedWork) -> Self {
        let mut draft = Self::submitted(TargetEffect::AlreadyAbsent, native, work);
        draft.attribution = Attribution::Possible;
        draft
    }

    /// The call definitely had no effect on the target.
    fn no_effect(errno: Option<i32>, cause: Cause, work: ProcessedWork) -> Self {
        let mut draft = Self::submitted(TargetEffect::Refused, native_of(errno), work);
        draft.stop_reason = StopReason::Failed;
        draft.failure = Some((cause, ActionStage::Execution));
        draft
    }

    /// The effect of the call is not established.
    fn unknown(native: NativeResult, cause: Cause, work: ProcessedWork) -> Self {
        let mut draft = Self::submitted(TargetEffect::UnknownOutcome, native, work);
        draft.attribution = Attribution::Possible;
        draft.stop_reason = StopReason::Failed;
        draft.failure = Some((cause, ActionStage::Verification));
        draft
    }

    /// The result of one `unlinkat` call for the target itself.
    fn of_entry(outcome: EntryOutcome, work: ProcessedWork) -> Self {
        match outcome {
            // macOS has no conditional unlink, so the call can have removed
            // a replacement of the planned object: each removal is
            // possible, never established.
            EntryOutcome::Removed { errno } => {
                let native: NativeResult = errno.map_or(NativeResult::Succeeded, |errno| {
                    NativeResult::Errno { errno }
                });
                let mut draft = Self::submitted(TargetEffect::Removed, native, work);
                draft.attribution = Attribution::Possible;
                draft
            }
            EntryOutcome::Absent => Self::absent_at_call(
                NativeResult::Errno {
                    errno: libc::ENOENT,
                },
                work,
            ),
            EntryOutcome::NoEffect { errno, cause } => Self::no_effect(errno, cause, work),
            EntryOutcome::Unknown { errno, cause } => {
                // A call that returned success has no error number.
                let native: NativeResult = errno.map_or(NativeResult::Succeeded, |errno| {
                    NativeResult::Errno { errno }
                });
                Self::unknown(native, cause, work)
            }
        }
    }
}

/// A stop signal that keeps the first stop that it gave.
struct Latch<'a> {
    signal: &'a dyn StopSignal,
    seen: Cell<Option<Stop>>,
}

impl StopSignal for Latch<'_> {
    fn check(&self) -> Option<Stop> {
        if self.seen.get().is_none() {
            self.seen.set(self.signal.check());
        }
        self.seen.get()
    }
}

/// The native result of a call that failed.
fn native_of(errno: Option<i32>) -> NativeResult {
    errno.map_or(NativeResult::Refused, |errno| NativeResult::Errno { errno })
}

/// Makes the checked target result of a draft.
fn seal(step: &AdmittedStep<'_>, draft: Draft) -> StepOutcome {
    let envelope = step.envelope();
    // The fault keeps the work and the Trash item of the draft: the
    // calls ran, and only the record of them was rejected.
    let fault = |dispatch: &DispatchState, reason| {
        Box::new(ExecutionFault {
            target_id: step.target_id().clone(),
            dispatch: dispatch.clone(),
            reason,
            work: draft.work,
            trash_item: draft.trash_item.clone(),
        })
    };
    let failure = match &draft.failure {
        Some((cause, stage)) => Some(
            cause
                .to_action_error(stage.clone(), draft.dispatch.clone(), envelope)
                .map_err(|error| fault(&draft.dispatch, error.into()))?,
        ),
        None => None,
    };
    let observed_at: Option<WallTime> = if draft.observed {
        WallTime::try_from(SystemTime::now()).ok()
    } else {
        None
    };
    // The record has the Trash item only for a `Trashed` effect. The
    // outcome keeps the item for each reply that names one.
    let record_item: Option<LosslessPath> = if matches!(draft.effect, TargetEffect::Trashed) {
        draft.trash_item.clone()
    } else {
        None
    };
    let record = TargetResultRecord {
        target_id: step.target_id().clone(),
        member: None,
        dispatch: draft.dispatch.clone(),
        effect: draft.effect,
        evidence: EffectEvidence {
            native: draft.native,
            source: draft.observed.then(|| envelope.adapter.clone()),
            observed_at,
            trash_item: record_item,
        },
        attribution: draft.attribution,
        durability: step.durability().clone(),
        stop_reason: draft.stop_reason,
        failure,
    };
    let result = Checked::new(record).map_err(|error| fault(&draft.dispatch, error.into()))?;
    Ok(FsTargetOutcome {
        result,
        work: draft.work,
        trash_item: draft.trash_item,
    })
}

/// The filesystem executor of the user agent.
///
/// The executor does one admitted filesystem step at a time: it
/// revalidates the target, issues the call of the action class, observes
/// the entry, and returns the target result. It decides no policy, reads
/// no clock for a deadline, and writes no journal. It measures no capacity:
/// the caller does that after each batch.
#[derive(Debug)]
pub struct FsExecutor {
    home: HomeGuard,
    limits: ExecutorLimits,
    trash: Box<dyn TrashBackend>,
    injection: Injection,
}

impl FsExecutor {
    /// Makes an executor with the Trash backend `trash`.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] when the home directory of `config` is
    /// not an absolute normalized path below `/`, or cannot be opened from
    /// `/` with no symbolic link in its path.
    pub fn new(
        config: &FsExecutorConfig,
        trash: Box<dyn TrashBackend>,
    ) -> Result<Self, ConfigError> {
        let components: Vec<CString> = path_components(config.home_directory.as_bytes(), true)
            .ok_or(ConfigError::HomeDirectory)?;
        let home: HomeGuard =
            HomeGuard::anchor(components).map_err(|_| ConfigError::HomeUnavailable)?;
        Ok(Self {
            home,
            limits: config.limits,
            trash,
            injection: Injection::default(),
        })
    }

    /// Makes an executor with the Trash of the operating system.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] when the home directory of `config` is
    /// not an absolute normalized path below `/`, or cannot be opened from
    /// `/` with no symbolic link in its path.
    pub fn with_system_trash(config: &FsExecutorConfig) -> Result<Self, ConfigError> {
        Self::new(config, Box::new(SystemTrash))
    }

    /// Replaces the hooks, for a test.
    #[cfg(test)]
    pub(super) fn with_injection(mut self, injection: Injection) -> Self {
        self.injection = injection;
        self
    }

    /// Does the steps of one batch in their sequence.
    ///
    /// The executor reads `stop` at the start of the batch and before each
    /// target. After a stop it starts no target: each step that was not
    /// started has a `Skipped` result with the stop reason and no
    /// submission. A step that was done keeps its result; a call that was
    /// issued is not reported as undone.
    ///
    /// The result has one entry for each step. A step after the first
    /// [`MAX_BATCH_STEPS`] steps is skipped with a `limits` error.
    pub fn execute_batch(
        &self,
        roots: &ApprovedRoots,
        steps: Vec<AdmittedStep<'_>>,
        stop: &dyn StopSignal,
    ) -> BatchOutcome {
        let mut outcomes: Vec<StepOutcome> = Vec::with_capacity(steps.len());
        // A stop inside a directory target stays for each later target.
        let stop = Latch {
            signal: stop,
            seen: Cell::new(None),
        };
        for (index, step) in steps.into_iter().enumerate() {
            let outcome: StepOutcome = if let Some(stop) = stop.check() {
                seal(&step, Draft::stopped(stop))
            } else if index >= MAX_BATCH_STEPS {
                let refusal = Refusal::skipped(Cause::limits(code::BATCH_LIMIT));
                seal(&step, Draft::refused(refusal))
            } else {
                self.execute_step_until(roots, step, &stop)
            };
            outcomes.push(outcome);
        }
        BatchOutcome {
            outcomes,
            stopped: stop.seen.get(),
        }
    }

    /// Does one step.
    ///
    /// The executor revalidates the target immediately before the call. A
    /// target that does not pass has a `Skipped` result with the reason and
    /// no submission; an absent target has `AlreadyAbsent`.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionFault`] when the executor could not make a
    /// consistent target result. That is a defect of the executor; the
    /// fault says whether a call was submitted.
    pub fn execute_step(&self, roots: &ApprovedRoots, step: AdmittedStep<'_>) -> StepOutcome {
        self.execute_step_until(roots, step, &NeverStop)
    }

    /// Does one step, and reads `signal` between the entries of a directory
    /// target.
    ///
    /// The caller reads the signal before the step. A file target is one
    /// call, so the executor does not read the signal for it. For a
    /// directory target, the executor reads the signal before each
    /// directory below the target and at intervals between the other
    /// entries. After a stop it issues no call: the entries that it removed
    /// stay removed, the target directory stays, and the result is
    /// `UnknownOutcome` with the stop reason of the signal and the counts
    /// in [`ProcessedWork`]. A target with no removed entry has `Skipped`
    /// (no call was issued) or `Refused` (each call had no effect).
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionFault`], as [`FsExecutor::execute_step`] does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the step is consumed: one dispatch consumption gives one call"
    )]
    pub fn execute_step_until(
        &self,
        roots: &ApprovedRoots,
        step: AdmittedStep<'_>,
        signal: &dyn StopSignal,
    ) -> StepOutcome {
        // The thread materializes no dataless object while the step runs: a
        // call that needs the content of a cloud placeholder fails with
        // `EDEADLK` (`dataless_object`) and starts no download. The
        // measurement refuses a dataless object, and this closes the
        // interval between the measurement and each later call, for example
        // the read of a directory that became dataless, which downloaded
        // its content and used disk space in a disk incident. The scanner
        // does the same on its threads.
        let _materialization = crate::scan::MaterializationOff::for_this_thread();
        seal(&step, self.draft_of(roots, &step, signal))
    }

    fn draft_of(
        &self,
        roots: &ApprovedRoots,
        step: &AdmittedStep<'_>,
        signal: &dyn StopSignal,
    ) -> Draft {
        let envelope = step.envelope();
        // The user executor changes only the objects of its own user, with
        // the rights of that user.
        if native::effective_uid() != envelope.principal.uid.get() {
            return Draft::refused(Refusal::skipped(Cause::authority(code::PRINCIPAL_MISMATCH)));
        }
        let class: &ActionClass = step.action_class();
        let is_trash: bool = match class {
            ActionClass::MoveToTrash | ActionClass::RestoreFromTrash => true,
            ActionClass::DeleteSelectedFiles | ActionClass::EvictRegenerableData => false,
            _ => {
                return Draft::refused(Refusal::skipped(Cause::request(
                    code::ACTION_CLASS_UNSUPPORTED,
                )));
            }
        };
        let located: Located = match locate(step.file(), roots, &self.home, &self.injection) {
            Resolution::Located(located) => located,
            Resolution::Absent if *class == ActionClass::RestoreFromTrash => {
                return Draft::refused(Refusal::skipped(Cause::evidence("trash_item_missing")));
            }
            Resolution::Absent => return Draft::absent_before_call(),
            Resolution::Refused(refusal) => return Draft::refused(refusal),
        };
        self.injection.reach(Checkpoint::Revalidated, &located.path);
        // A dataless object is a cloud placeholder. Its removal, or its
        // move to the Trash, can remove the copy in the cloud, which the
        // plan does not measure. It is refused for each action class.
        if located.metadata.dataless {
            match located.metadata.kind {
                Kind::File => {
                    return Draft::refused(Refusal::skipped(Cause::eligibility(
                        code::DATALESS_OBJECT,
                    )));
                }
                Kind::Directory => {
                    return Draft::refused(Refusal::skipped(Cause::eligibility(
                        code::DATALESS_DIRECTORY,
                    )));
                }
                Kind::Symlink | Kind::Other => {}
            }
        }
        // A locked object cannot be removed or moved. It gets no call.
        if located.metadata.locked {
            return Draft::refused(Refusal::skipped(Cause::eligibility(code::LOCKED_OBJECT)));
        }
        if is_trash {
            return self.move_to_trash(&located, step, signal);
        }
        if let Err(refusal) = check_removal(&located, step.file().charge, class) {
            return Draft::refused(refusal);
        }
        match located.metadata.kind {
            Kind::File | Kind::Symlink => {
                if let Some(stop) = signal.check() {
                    return Draft::stopped(stop);
                }
                if let Some(sealed) = &step.file().tree_digest
                    && let Err(refusal) = super::remove::verify_leaf(&located, sealed)
                {
                    return Draft::refused(refusal);
                }
                let outcome: EntryOutcome = remove_file(&located, &self.injection);
                let mut work = ProcessedWork::none();
                if matches!(outcome, EntryOutcome::Removed { .. }) {
                    count_removed(&mut work, &located.metadata);
                } else if matches!(
                    outcome,
                    EntryOutcome::NoEffect { .. } | EntryOutcome::Unknown { .. }
                ) {
                    work.remaining_entries = EntryCount::new(1);
                } else if matches!(outcome, EntryOutcome::Absent) {
                    work.vanished_entries = EntryCount::new(1);
                }
                Draft::of_entry(outcome, work)
            }
            Kind::Directory => {
                let tree = TreeBounds {
                    charge: step.file().charge,
                    tree_digest: step.file().tree_digest.as_ref(),
                    hard_links: tree_hard_links(class, &step.file().hard_links),
                    refuse_repositories: *class == ActionClass::EvictRegenerableData
                        || located
                            .path
                            .split(|b| *b == b'/')
                            .any(|part| part.eq_ignore_ascii_case(b".Trash")),
                    admitted: &step.file().repositories,
                };
                match remove_tree(
                    &located,
                    tree,
                    &self.home,
                    &self.limits,
                    &self.injection,
                    signal,
                ) {
                    Ok(removal) => Self::draft_of_tree(removal),
                    Err(refusal) => Draft::refused(refusal),
                }
            }
            Kind::Other => Draft::refused(Refusal::skipped(Cause::eligibility(
                code::UNSUPPORTED_FILE_TYPE,
            ))),
        }
    }

    /// The result of a directory target.
    fn draft_of_tree(removal: TreeRemoval) -> Draft {
        let TreeRemoval {
            root,
            work,
            first_cause,
            indeterminate,
            called,
        } = removal;
        let outcome: EntryOutcome = match root {
            Attempt::Stopped(stop) => {
                return Self::draft_of_stopped_tree(stop, work, first_cause, indeterminate, called);
            }
            // The comparison of the target directory comes before each
            // call, so no call was issued.
            Attempt::Vanished => return Draft::absent_before_call(),
            Attempt::NotAttempted(refusal) => return Draft::refused(refusal),
            Attempt::Called(outcome) => outcome,
        };
        match outcome {
            // The directory was absent at its call, after the executor
            // removed entries of it: another actor removed or moved the
            // empty directory. `AlreadyAbsent` states a no-op, which is
            // false here. The name is absent, and the executor did a part
            // of the removal.
            EntryOutcome::Absent if work.removed_entries > EntryCount::ZERO => {
                let native = NativeResult::Errno {
                    errno: libc::ENOENT,
                };
                let mut draft = Draft::submitted(TargetEffect::Removed, native, work);
                draft.attribution = Attribution::Possible;
                draft
            }
            // The directory is gone, or its condition is not established.
            EntryOutcome::Removed { .. } | EntryOutcome::Absent | EntryOutcome::Unknown { .. } => {
                Draft::of_entry(outcome, work)
            }
            EntryOutcome::NoEffect { errno, cause } => match indeterminate {
                // The directory stays and the effect of a call on one of
                // its entries is not established.
                Some(unknown) => Draft::unknown(native_of(errno), unknown, work),
                // The directory stays and a part of its entries was
                // removed. The target results of the action contract have
                // no effect for a target that was removed in part.
                // `Refused` has the attribution `not_applicable`, which
                // states that nothing changed; that is false here. The
                // result is thus `UnknownOutcome`, which never understates
                // the effect, and `ProcessedWork` has the exact counts.
                // The first entry that was not removed gives the cause.
                None if work.removed_entries > EntryCount::ZERO => {
                    Draft::unknown(native_of(errno), first_cause.unwrap_or(cause), work)
                }
                // The directory stays and no entry was removed. The first
                // entry that was not removed gives the cause; the error
                // number is that of the call on the directory.
                None => Draft::no_effect(errno, first_cause.unwrap_or(cause), work),
            },
        }
    }

    /// The result of a directory target whose removal a stop ended. The
    /// target directory got no call and stays.
    fn draft_of_stopped_tree(
        stop: Stop,
        work: ProcessedWork,
        first_cause: Option<Cause>,
        indeterminate: Option<Cause>,
        called: bool,
    ) -> Draft {
        if !called {
            let mut draft = Draft::stopped(stop);
            draft.work = work;
            return draft;
        }
        if let Some(unknown) = indeterminate {
            return Draft::unknown(NativeResult::Unavailable, unknown, work);
        }
        if work.removed_entries > EntryCount::ZERO {
            // A part of the entries was removed. As for each other target
            // that was removed in part, the result is `UnknownOutcome`,
            // which never understates the effect.
            let mut draft = Draft::submitted(
                TargetEffect::UnknownOutcome,
                NativeResult::Unavailable,
                work,
            );
            draft.attribution = Attribution::Possible;
            draft.stop_reason = stop.stop_reason();
            return draft;
        }
        // Each call that was issued had no effect.
        Draft::no_effect(
            None,
            first_cause.unwrap_or(Cause::native(code::NATIVE_ERROR)),
            work,
        )
    }

    fn restore(
        located: &Located,
        restore: &svalnir_core::action::RestoreBinding,
        signal: &dyn StopSignal,
    ) -> Draft {
        use super::resolve::identity_of;
        let refuse = |code| Draft::refused(Refusal::skipped(Cause::evidence(code)));
        let Some(mut parts) = path_components(restore.destination.as_bytes(), true) else {
            return refuse("restore_destination_invalid");
        };
        let Some(name) = parts.pop() else {
            return refuse("restore_destination_invalid");
        };
        let Ok(mut directory) = native::open_filesystem_root() else {
            return refuse("restore_parent_unavailable");
        };
        for part in parts {
            let Ok(next) = native::open_directory_at(directory.as_fd(), &part) else {
                return refuse("restore_parent_unavailable");
            };
            directory = next;
        }
        let parent = directory.as_fd();
        if native::stat_descriptor(parent)
            .ok()
            .as_ref()
            .and_then(identity_of)
            != Some(restore.parent)
        {
            return refuse("restore_parent_changed");
        }
        let destination = || native::stat_at(parent, &name);
        if !destination().is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
            return refuse("restore_destination_occupied");
        }
        let source = || native::stat_at(located.parent.as_fd(), &located.name);
        if let Some(stop) = signal.check() {
            return Draft::stopped(stop);
        }
        if !source().is_ok_and(|m| m == located.metadata) {
            return refuse("trash_item_changed");
        }
        let work = ProcessedWork::none();
        match native::rename_exclusive(located.parent.as_fd(), &located.name, parent, &name) {
            Ok(())
                if destination().ok().as_ref().and_then(identity_of) == Some(located.object)
                    && source().is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
            {
                let mut draft =
                    Draft::submitted(TargetEffect::Restored, NativeResult::Succeeded, work);
                draft.attribution = Attribution::Established;
                draft
            }
            Ok(()) => Draft::unknown(
                NativeResult::Succeeded,
                Cause::outcome(code::OUTCOME_UNVERIFIED),
                work,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Draft::no_effect(
                error.raw_os_error(),
                Cause::native("restore_destination_occupied"),
                work,
            ),
            Err(error) => match mutation_verdict(error.raw_os_error()) {
                CallVerdict::NoEffect(cause) => Draft::no_effect(error.raw_os_error(), cause, work),
                CallVerdict::Absent => Draft::no_effect(
                    error.raw_os_error(),
                    Cause::native("trash_item_missing"),
                    work,
                ),
                CallVerdict::Indeterminate(cause) => {
                    Draft::unknown(native_of(error.raw_os_error()), cause, work)
                }
            },
        }
    }

    /// Moves a revalidated target to Trash. A failure is reported; it is
    /// never replaced with a permanent removal.
    fn move_to_trash(
        &self,
        located: &Located,
        step: &AdmittedStep<'_>,
        signal: &dyn StopSignal,
    ) -> Draft {
        if let Some(sealed) = &step.file().tree_digest
            && let Err(refusal) = super::remove::verify_trash(
                located,
                step.file().charge,
                sealed,
                &self.home,
                &self.limits,
                &self.injection,
            )
        {
            return Draft::refused(refusal);
        }
        if let Some(stop) = signal.check() {
            return Draft::stopped(stop);
        }
        if let Some(restore) = step.file().restore.as_deref() {
            return Self::restore(located, restore, signal);
        }
        let Ok(path) = LosslessPath::from_bytes(located.path.clone()) else {
            return Draft::refused(Refusal::skipped(Cause::request(
                code::RELATIVE_ENTRY_INVALID,
            )));
        };
        let request = TrashRequest {
            path: &path,
            is_directory: located.metadata.kind == Kind::Directory,
        };
        let reply: TrashReply = self.trash.move_to_trash(&request);
        let observed: Observed = observe_entry(
            located.parent.as_fd(),
            &located.name,
            Some(located.object),
            &self.injection,
            &located.path,
        );
        let mut remaining = ProcessedWork::none();
        remaining.remaining_entries = EntryCount::new(1);
        let unverified = || Cause::outcome(code::OUTCOME_UNVERIFIED);
        match reply {
            TrashReply::Moved { item, item_object } => {
                let mut draft: Draft = if observed == Observed::Present {
                    // The backend reports a move and the object of the
                    // plan is where it was.
                    Draft::unknown(NativeResult::Succeeded, unverified(), remaining)
                } else if item_object.is_none() && observed != Observed::Gone {
                    // The backend gave no item identity, so only the
                    // absence of the source name can show that the object
                    // of the plan was moved. The name cannot be read, or
                    // another object has it: an actor changed the name
                    // near the call, and the moved object is not known.
                    Draft::unknown(NativeResult::Succeeded, unverified(), remaining)
                } else if item_object.is_some_and(|object| object != located.object) {
                    // The backend moved another object: a component of the
                    // path changed between the revalidation and the call.
                    let cause = Cause::outcome(code::TRASH_ITEM_IDENTITY_MISMATCH);
                    Draft::unknown(NativeResult::Succeeded, cause, remaining)
                } else {
                    let mut work = ProcessedWork::none();
                    work.trashed_entries = EntryCount::new(1);
                    work.trashed_logical_bytes = match located.metadata.kind {
                        Kind::File | Kind::Symlink => {
                            u64::try_from(located.metadata.size).ok().map(Bytes::new)
                        }
                        Kind::Directory | Kind::Other => None,
                    };
                    let mut draft =
                        Draft::submitted(TargetEffect::Trashed, NativeResult::Succeeded, work);
                    // The identity of the item in Trash establishes that
                    // the object of the plan was moved. Without it, the
                    // absence of the source name is the only evidence.
                    draft.attribution = if item_object.is_some() {
                        Attribution::Established
                    } else {
                        Attribution::Possible
                    };
                    draft
                };
                draft.trash_item = item;
                draft
            }
            TrashReply::Failed(failure) => {
                Self::draft_of_trash_failure(failure, observed, remaining)
            }
            TrashReply::Unknown => Draft::unknown(
                NativeResult::Unavailable,
                Cause::outcome(code::TRASH_RESULT_UNKNOWN),
                remaining,
            ),
        }
    }

    /// The result of a Trash backend that reports a failure. The reply is
    /// compared with the name in the open parent directory: the backend
    /// resolves the path again, so its reply alone does not show the
    /// condition of the object of the plan.
    fn draft_of_trash_failure(
        failure: TrashFailure,
        observed: Observed,
        remaining: ProcessedWork,
    ) -> Draft {
        let (errno, verdict): (Option<i32>, CallVerdict) = match failure {
            TrashFailure::Errno(errno) => (Some(errno), mutation_verdict(Some(errno))),
            TrashFailure::PermissionDenied => (
                None,
                CallVerdict::NoEffect(Cause::native(code::PERMISSION_DENIED)),
            ),
            TrashFailure::ReadOnlyVolume => (
                None,
                CallVerdict::NoEffect(Cause::native(code::READ_ONLY_FILESYSTEM)),
            ),
            TrashFailure::Unsupported => (
                None,
                CallVerdict::NoEffect(Cause::native(code::TRASH_UNSUPPORTED)),
            ),
            TrashFailure::NotFound => (None, CallVerdict::Absent),
            TrashFailure::Other => (
                None,
                CallVerdict::Indeterminate(Cause::outcome(code::TRASH_FAILED)),
            ),
        };
        match (verdict, observed) {
            // The backend found no entry, and the name is absent in the
            // open parent directory also.
            (CallVerdict::Absent, Observed::Gone) => {
                let mut work = ProcessedWork::none();
                work.vanished_entries = EntryCount::new(1);
                Draft::absent_at_call(native_of(errno), work)
            }
            // The backend found no entry at the path, and the object of
            // the plan is where it was: a component of the path changed.
            // Nothing was moved.
            (CallVerdict::Absent, Observed::Present) => {
                Draft::no_effect(errno, Cause::evidence(code::ENTRY_ABSENT), remaining)
            }
            // The backend reports a failure and the object of the plan is
            // where it was: the call had no effect.
            (CallVerdict::NoEffect(cause), Observed::Present) => {
                Draft::no_effect(errno, cause, remaining)
            }
            (CallVerdict::Indeterminate(cause), Observed::Present) => {
                Draft::no_effect(errno, Cause::native(cause.code), remaining)
            }
            // The backend reports a failure and the object is not where it
            // was.
            (CallVerdict::Absent | CallVerdict::NoEffect(_), _) => Draft::unknown(
                native_of(errno),
                Cause::outcome(code::OUTCOME_UNVERIFIED),
                remaining,
            ),
            (CallVerdict::Indeterminate(cause), _) => {
                Draft::unknown(native_of(errno), cause, remaining)
            }
        }
    }
}
