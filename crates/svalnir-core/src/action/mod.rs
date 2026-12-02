//! The action contract: classes, plans, operations, steps, outcomes,
//! errors, budgets, leases, and the journal interface.
//!
//! `docs/ACTION_CONTRACTS.md` owns the contract. This module has types and
//! pure functions only. It deletes no file and signals no process.
//!
//! | Module | Contents | Section of `docs/ACTION_CONTRACTS.md` |
//! | --- | --- | --- |
//! | [`class`] | Action classes and trigger classes | 1, 3 |
//! | [`plan`] | The immutable plan, its bindings, and its approval | 2, 3 |
//! | [`envelope`] | The immutable request envelope of one step | 3 |
//! | [`budget`] | Budgets and resource leases | 5 |
//! | [`state`] | Plan, operation, and step states and their transitions | 6 |
//! | [`operation`] | The operation record and its steps | 2, 6, 9 |
//! | [`outcome`] | Target results, aggregation, and resource effects | 9 |
//! | [`error`] | The error and retry taxonomy | 10 |
//! | [`journal`] | The journal interface and the recording rule | 11, 12 |
//! | [`reconciliation`] | The result of the reconciliation of one step | 12 |
//! | [`worktree`] | The worktree binding of a plan that moves a linked Git worktree to the Trash | 7 |
//! | [`duplicate`] | The duplicate binding of a plan that moves copies of duplicate groups to the Trash | 7 |
//! | [`checked`] | Records that passed a consistency check | |

pub mod budget;
pub mod checked;
pub mod class;
pub mod client_name;
pub mod duplicate;
pub mod envelope;
pub mod error;
pub mod journal;
pub mod operation;
pub mod outcome;
pub mod owner;
pub mod plan;
pub mod reconciliation;
pub mod shortfall;
pub mod state;
pub mod uninstall;
pub mod worktree;

#[cfg(test)]
mod tests;

pub use budget::{
    BudgetError, BudgetScope, LeaseResource, ResourceLease, ScopedAllowance, SlotAllowance,
    WorkAllowance, WorkBudget, WorkBudgetError, WorkCharge,
};
pub use checked::{Check, Checked};
pub use class::{ActionClass, TriggerClass};
pub use client_name::{ClientName, ClientNameError, MAX_CLIENT_NAME_CHARS, is_unprintable};
pub use duplicate::{DuplicateBinding, DuplicateTarget, KeptCopy};
pub use envelope::{
    Correlation, EnvelopeContent, EnvelopeError, EvidenceBinding, RecordingMode, RequestEnvelope,
    Reservation, StepLimits,
};
pub use error::{
    ActionError, ActionStage, ErrorCode, ErrorCodeError, ErrorFamily, PermittedNextStep,
};
pub use journal::{
    Admission, DispatchConsumption, DispatchReceipt, Journal, JournalError, RecordingRefusal,
    StopFence, VolatileJournal, VolatileJournalError, check_dispatch_recording,
    critical_exception_applies,
};
pub use operation::{Operation, OperationError, Step};
pub use outcome::{
    AfterSample, AfterSampleState, Attribution, CapacityEffect, CapacityEffectError,
    EffectEvidence, NativeResult, OutcomeError, ResourceEffect, StopReason, TargetEffect,
    TargetResult, TargetResultRecord, aggregate, aggregate_step, counted_results, final_results,
};
pub use owner::{
    DENIED_ENVIRONMENT_NAMES, DENIED_ENVIRONMENT_PREFIXES, EnvironmentEntry, ExecutableBinding,
    FileTimestamp, GROUP_OR_OTHER_WRITE, InterpreterBinding, MAX_OWNER_ARGUMENTS,
    MAX_OWNER_DEADLINE, MAX_OWNER_ENVIRONMENT, MAX_OWNER_TEXT_BYTES, OwnerOperationBinding,
    OwnerOperationBound, OwnerOperationKind, ScopeAllocationEffect, ScopeAllocationError,
    ScopeMeasurement, executable_is_trusted, is_denied_environment, is_environment_name,
};
pub use plan::{
    AdmittedRepository, ApplicationBinding, CandidateBindingError, ClientRole, Escalation,
    ExecutorRole, FileBinding, FileObjectType, MAX_ADMITTED_REPOSITORIES, MAX_APPLICATION_MEMBERS,
    MAX_LEFTOVER_TARGETS, MAX_PLAN_TARGETS, PLAN_SCHEMA_VERSION, Plan, PlanApproval, PlanContent,
    PlanError, PlanLimits, PlanTarget, PlannedStep, Principal, ProcessBinding, RepositoryKind,
    TargetBinding, Trigger, Validity,
};
pub use reconciliation::StepReconciliation;
pub use shortfall::{
    CapacityShortfall, SHORTFALL_STATEMENT, ShortfallCause, SnapshotEvidence, capacity_shortfall,
};
pub use state::{
    DispatchState, Durability, OperationState, PlanState, StepProgress, StepState, TransitionError,
};
pub use uninstall::UninstallBinding;
pub use worktree::{
    MAX_WORKTREE_ITEM_BYTES, MAX_WORKTREE_ITEMS, WORKTREE_RULE_ID, WorktreeBinding, WorktreeCount,
    WorktreeDirectory, WorktreeFact, WorktreeFacts, WorktreeLanded, WorktreeVerdict, WorktreeWork,
};
