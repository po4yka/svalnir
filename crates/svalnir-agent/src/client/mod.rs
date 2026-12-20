//! The client side of the request queue and of the authority record.
//!
//! This build has no socket and no XPC service. A client process (the CLI
//! or the GPUI client) reaches the agent through the operation journal: it
//! writes a request to the queue of the journal and reads its completion,
//! or it writes a new authority record with a compare-and-set on the record
//! revision. The functions here are that shared path, so that each client
//! uses the same identities, the same wait, and the same write.
//!
//! No function here admits a plan, executes a step, or takes the
//! coordinator lock. The coordinator of the agent decides each request.
//!
//! [`cleanup`] has the rule checks, the discoveries, the inspections, and
//! the plan builder calls of the manual cleanup plans that the clients
//! share. [`link`] makes and removes the link of the CLI in
//! `~/.local/bin`, [`location`] selects the default state directory, log
//! directory, and `LaunchAgent` label of a build, [`setup`] has the
//! steps of the first run and the activation of a configuration revision,
//! and [`state`] reads the versions of a state directory and sets aside a
//! state directory that the build does not read.

pub mod cancel;
#[cfg(unix)]
pub mod cleanup;
pub mod history;
#[cfg(unix)]
pub mod link;
pub mod location;
pub mod report;
pub mod scan_compare;
#[cfg(unix)]
pub mod service;
pub mod session_end;
pub mod setup;
#[cfg(unix)]
pub mod state;
pub mod storage;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use svalnir_core::action::{ClientName, ClientRole, Principal};
use svalnir_core::authority::AuthorityBinding;
use svalnir_core::config::{ValidatedConfig, parse_and_validate};
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::LosslessPath;
use svalnir_core::grant::{
    Acknowledged, ActiveRevision, AuthorityState, Change, InstanceInhibition, Persistence,
};
use svalnir_core::id::{ApplicationInstanceId, PlanId, RequestId, StepId, TargetId};
use svalnir_core::plan::{
    LeftoverStopRequest, LeftoverTarget, MAX_LEFTOVER_TARGETS, PlanBuildError, PlanContext,
    PlanOutcome, StopLimits, StopRequest, StopStepIds, StopStrategy, build_leftover_stop_plan,
    build_stop_plan, manual_plan_lifetime,
};
use svalnir_core::policy::{
    ApplicationCandidate, ContinuityGeneration, EvaluationClock, ProtectionContext,
};
use svalnir_core::process::{ProcessAssociation, VerifiedMembership};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::session::{ProcessKey, SessionFacts, SessionId, SessionReport, SessionState};
use svalnir_core::time::WallTime;

use crate::journal::{
    AgentRecord, CoordinatorLock, CoordinatorRole, LockState, OperationJournal,
    OperationJournalError, RequestCompletion, RequestStatus,
};
use crate::observe::{self, CoordinatorPresence, StoredAuthority};
use crate::platform::memory::{ClockError, CollectionContext};
use crate::platform::process::{
    ProcessRecord, ProcessSnapshot, application_candidates, attributed_application_candidates,
};

/// Which process holds the coordinator lock of a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentPresence {
    /// The agent holds the lock, so a request in the queue is served.
    Agent,
    /// A client process holds the lock as a transient coordinator. It can
    /// stop before it serves a request of a different client.
    OtherCoordinator,
    /// No process holds the lock.
    Absent,
    /// The lock file cannot be read, so the holder is not known.
    Unknown,
}

/// Reads which process holds the coordinator lock of the journal at
/// `journal_path`. The reading takes no lock and makes no file
/// ([`CoordinatorLock::probe`]).
#[must_use]
pub fn agent_presence(journal_path: &Path) -> AgentPresence {
    match CoordinatorLock::probe(journal_path) {
        Ok(LockState::Held(CoordinatorRole::Agent)) => AgentPresence::Agent,
        Ok(LockState::Held(CoordinatorRole::Client)) => AgentPresence::OtherCoordinator,
        Ok(LockState::Free) => AgentPresence::Absent,
        Err(_) => AgentPresence::Unknown,
    }
}

/// Why [`create_state_directory`] gives no state directory. The function
/// made no record in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StateDirectoryError {
    /// The directory cannot be made.
    #[error("the state directory cannot be created: {0}")]
    NotWritable(std::io::ErrorKind),
    /// The path is a symbolic link or not a directory, has a different
    /// owner, or permits access to the group or to other users.
    #[error("the state directory is not a private directory of this user")]
    NotPrivate,
}

/// Makes the state directory `directory` and its parents when they do not
/// exist, for a client that must write a record in it.
///
/// The CLI and the GPUI client call this one function, so that both make
/// the directory with the same mode and refuse the same directory. A new
/// directory is readable only by its owner (mode `0700`), because the
/// records can name private paths. A directory that exists must also be
/// private ([`is_private_directory`]). The function makes no journal and
/// takes no lock. The caller checks that `HOME` is the home directory of
/// the account record before it calls this function.
///
/// # Errors
///
/// Returns [`StateDirectoryError::NotWritable`] when the directory cannot
/// be made, and [`StateDirectoryError::NotPrivate`] when the path is not a
/// private directory of this user.
pub fn create_state_directory(directory: &Path) -> Result<(), StateDirectoryError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(directory)
        .map_err(|error| StateDirectoryError::NotWritable(error.kind()))?;
    // The builder sets the mode only of a directory that it makes. A
    // directory that exists must also be private.
    if is_private_directory(directory) {
        Ok(())
    } else {
        Err(StateDirectoryError::NotPrivate)
    }
}

/// Whether `path` is a directory, not a symbolic link, that the user of
/// this process owns and that gives no access to the group or to other
/// users.
#[must_use]
pub fn is_private_directory(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // The six low bits of the mode are the permissions of the group
        // and of each other user. A private directory has none of them.
        metadata.uid() == observe::current_uid().get() && metadata.mode().trailing_zeros() >= 6
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The principal of a request of a client with the role `role`. The journal
/// is same-user state: the principal is a record, not an authentication.
#[must_use]
pub fn principal(role: ClientRole) -> Principal {
    Principal {
        uid: observe::current_uid(),
        session: None,
        role,
        client_name: None,
    }
}

/// The principal of a request of a coding agent, with the name that the
/// agent declares (`docs/ACTION_CONTRACTS.md` section 3). The name is a
/// label: it is not an identity, and no decision reads it.
#[must_use]
pub fn coding_agent_principal(client_name: Option<ClientName>) -> Principal {
    Principal {
        client_name,
        ..principal(ClientRole::CodingAgent)
    }
}

/// A new identity text: the prefix, the wall-clock time, the process ID,
/// and a counter of this process.
#[must_use]
pub fn new_id(prefix: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanoseconds: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "{prefix}_{nanoseconds:x}_{:x}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

/// The number of reads in sequence that a wait tries again when the
/// journal is busy.
pub const BUSY_READS: u32 = 40;

/// The count of the failed reads in sequence of a wait on the journal.
///
/// A busy journal is read again, because a different process writes to it
/// and a read changes nothing. The wait does not go on without a bound:
/// after [`BUSY_READS`] busy reads in sequence the error of the read is
/// the result. A read that succeeds starts the count again, and an error
/// that is not "busy" is never tried again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BusyReads(u32);

impl BusyReads {
    /// Records a read that succeeded.
    pub const fn succeeded(&mut self) {
        self.0 = 0;
    }

    /// Records a read that failed. Returns `true` when the wait reads the
    /// journal again: the failure is a busy journal, and fewer than
    /// [`BUSY_READS`] busy reads came before it in sequence.
    pub const fn reads_again(&mut self, is_busy: bool) -> bool {
        if is_busy && self.0 < BUSY_READS {
            self.0 = self.0.saturating_add(1);
            true
        } else {
            false
        }
    }
}

/// The time between two reads of the queue while the coordinator serves a
/// request.
pub const QUEUE_POLL: Duration = Duration::from_millis(100);

/// The number of queue reads between two reads of the coordinator lock.
pub const PRESENCE_CHECK_INTERVAL: u32 = 10;

/// Why a wait for the completion of a request ended with no completion.
#[derive(Debug, thiserror::Error)]
pub enum WaitError {
    /// The wait ended first. The request stays in the queue, and the
    /// coordinator can serve it later.
    #[error("the coordinator did not serve the request before the end of the wait")]
    Pending,
    /// No process holds the coordinator lock now: the coordinator stopped
    /// before it served the request. The request stays in the queue.
    #[error("the coordinator stopped before it served the request")]
    CoordinatorStopped,
    /// The journal gave no answer.
    #[error("the request queue cannot be read: {0}")]
    Journal(OperationJournalError),
}

/// Reads the queue of `journal` until the coordinator completes the
/// request `request_id`, and returns its completion.
///
/// The wait reads the queue every [`QUEUE_POLL`], and the coordinator lock
/// of `journal_path` every [`PRESENCE_CHECK_INTERVAL`] reads.
///
/// # Errors
///
/// Returns [`WaitError::Pending`] when `timeout` ends first,
/// [`WaitError::CoordinatorStopped`] when no process holds the lock, and
/// [`WaitError::Journal`] for a read that failed and is not a busy journal,
/// or after [`BUSY_READS`] busy reads in sequence.
pub fn wait_for_completion(
    journal: &OperationJournal,
    journal_path: &Path,
    request_id: &RequestId,
    timeout: Duration,
) -> Result<RequestCompletion, WaitError> {
    let started: Instant = Instant::now();
    let mut reads: u32 = 0;
    let mut busy: BusyReads = BusyReads::default();
    loop {
        reads = reads.wrapping_add(1);
        match journal.request_status(request_id) {
            Ok(Some(RequestStatus::Completed { completion })) => return Ok(completion),
            Ok(_) => busy.succeeded(),
            // A busy journal is read again: a different process writes to
            // it.
            Err(error) => {
                let is_busy: bool = matches!(error, OperationJournalError::Busy(_));
                if !busy.reads_again(is_busy) {
                    return Err(WaitError::Journal(error));
                }
            }
        }
        if reads.is_multiple_of(PRESENCE_CHECK_INTERVAL)
            && observe::coordinator_presence(journal_path) == CoordinatorPresence::NotRunning
        {
            return Err(WaitError::CoordinatorStopped);
        }
        if started.elapsed() >= timeout {
            return Err(WaitError::Pending);
        }
        std::thread::sleep(QUEUE_POLL);
    }
}

/// Writes the new authority record of `change` and gives the
/// acknowledgement. The write is a compare-and-set on the revision of
/// `stored`, so a record that a different process changed after the read
/// is not replaced. A change that needs no write writes nothing.
///
/// The second value is `true` when the journal has a new record.
///
/// # Errors
///
/// Returns [`OperationJournalError::Conflict`] when the record changed
/// after the read, or a different journal error. On an error the record is
/// not changed, so the change is not in effect.
pub fn write_authority<R>(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    change: Change<R>,
    now: WallTime,
) -> Result<(Acknowledged<R>, bool), OperationJournalError> {
    let inhibition = InstanceInhibition::default();
    if !change.needs_persistence() {
        return Ok((change.acknowledge(&inhibition, Persistence::Durable), false));
    }
    journal.put_agent_record(
        AgentRecord::Authority,
        &change.next,
        Some(stored.revision),
        now,
    )?;
    Ok((change.acknowledge(&inhibition, Persistence::Durable), true))
}

/// Reads the clocks of a control request from `context`: the monotonic
/// time with its clock domain and boot, and the wall-clock time.
///
/// # Errors
///
/// Returns the [`ClockError`] of a clock that gave no value.
pub fn control_time(
    context: &CollectionContext,
) -> Result<(EvaluationClock, WallTime), ClockError> {
    let identity = context.identity();
    let clock = EvaluationClock {
        now: context.clock().monotonic_now()?,
        clock_domain: identity.clock_domain.clone(),
        boot_id: identity.boot_id.clone(),
        continuity: ContinuityGeneration::new(0),
        last_discontinuity: None,
    };
    Ok((clock, context.clock().wall_now()?))
}

/// The grace period of a manual stop when the user gives none.
pub const DEFAULT_STOP_GRACE: Duration = Duration::from_secs(10);

/// The longest grace period of a manual stop.
pub const MAX_STOP_GRACE: Nanoseconds = Nanoseconds::new(5 * 60 * 1_000_000_000);

/// The time in which the executor observes the exit after a force signal.
const FORCE_VERIFICATION_WINDOW: Nanoseconds = Nanoseconds::new(5 * 1_000_000_000);

/// The time that the deadline of a stop has in addition to its steps.
const STOP_DEADLINE_MARGIN: Nanoseconds = Nanoseconds::new(5 * 1_000_000_000);

/// How a manual stop ends the processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopMode {
    /// A request to exit. The grace period is the time in which the
    /// executor observes the exit.
    Graceful,
    /// A request to exit, then a force quit after the grace period.
    ForceAfterGrace,
    /// A force quit at once.
    ImmediateForce,
}

/// The strategy and the durations of a manual stop with the grace period
/// `grace`, for [`svalnir_core::plan::StopRequest`]. The caller checks that
/// `grace` is at most [`MAX_STOP_GRACE`].
#[must_use]
pub fn manual_stop(mode: StopMode, grace: Nanoseconds) -> (StopStrategy, StopLimits) {
    let (strategy, window): (StopStrategy, Nanoseconds) = match mode {
        StopMode::ImmediateForce => (StopStrategy::ImmediateForce, FORCE_VERIFICATION_WINDOW),
        StopMode::ForceAfterGrace => (
            StopStrategy::ForceAfterGrace { grace },
            FORCE_VERIFICATION_WINDOW,
        ),
        StopMode::Graceful => (StopStrategy::Graceful, grace),
    };
    let steps: u64 = window.get().saturating_mul(2);
    let deadline: Nanoseconds = Nanoseconds::new(
        strategy
            .grace()
            .map_or(0, Nanoseconds::get)
            .saturating_add(steps)
            .saturating_add(STOP_DEADLINE_MARGIN.get()),
    );
    (
        strategy,
        StopLimits {
            execution_deadline: deadline,
            verification_window: window,
            max_grace: MAX_STOP_GRACE,
            max_verification_window: MAX_STOP_GRACE,
            max_execution_deadline: deadline,
        },
    )
}

/// Why the configuration of the revision in effect is not usable.
#[derive(Debug, thiserror::Error)]
pub enum ActiveConfigError {
    /// No policy revision is in effect.
    #[error("no policy revision is in effect")]
    NoActiveRevision,
    /// The journal could not give the configuration text.
    #[error("the configuration text cannot be read: {0}")]
    Journal(OperationJournalError),
    /// The journal has no configuration text for the revision, or the text
    /// does not agree with the revision.
    #[error("the journal has no usable configuration text for the revision in effect")]
    SourceNotUsable,
}

/// The revision in effect and its validated configuration.
#[derive(Debug, Clone)]
pub struct ActiveConfig {
    /// The revision and its scope.
    pub active: ActiveRevision,
    /// The validated configuration of the revision.
    pub config: ValidatedConfig,
    /// The configuration text of the revision.
    pub text: String,
}

/// Reads the configuration text of the revision in effect of `state` and
/// validates it against the content digest of the revision, as the agent
/// does.
///
/// # Errors
///
/// Returns [`ActiveConfigError::NoActiveRevision`] with no revision,
/// [`ActiveConfigError::Journal`] for a read that failed, and
/// [`ActiveConfigError::SourceNotUsable`] when the text is absent or does
/// not agree with the revision.
pub fn active_config(
    journal: &OperationJournal,
    state: &AuthorityState,
) -> Result<ActiveConfig, ActiveConfigError> {
    let active: &ActiveRevision = state
        .active
        .as_ref()
        .ok_or(ActiveConfigError::NoActiveRevision)?;
    let source: String = journal
        .policy_revision_source(&active.revision.revision_id)
        .map_err(ActiveConfigError::Journal)?
        .ok_or(ActiveConfigError::SourceNotUsable)?;
    if ContentDigest::of_bytes(source.as_bytes()) != active.revision.content {
        return Err(ActiveConfigError::SourceNotUsable);
    }
    let config: ValidatedConfig = parse_and_validate(&source)
        .config()
        .cloned()
        .ok_or(ActiveConfigError::SourceNotUsable)?;
    Ok(ActiveConfig {
        active: active.clone(),
        config,
        text: source,
    })
}

/// What the configuration in effect says about a request of a coding
/// agent that changes state (`[coding_agents].allow_changes`,
/// `docs/POLICY_SPEC.md` section 3, "Coding agents").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodingAgentChanges {
    /// The revision in effect permits the request.
    Permitted,
    /// No revision is in effect, so the template value `true` applies.
    PermittedWithNoRevision,
    /// The revision in effect has `allow_changes = false`.
    Refused,
}

impl CodingAgentChanges {
    /// True when a request of a coding agent can change state.
    #[must_use]
    pub const fn permits(self) -> bool {
        matches!(self, Self::Permitted | Self::PermittedWithNoRevision)
    }
}

/// Reads `[coding_agents].allow_changes` of the revision in effect of
/// `state`. A caller reads it again at each request: a later revision can
/// change it.
///
/// # Errors
///
/// Returns [`ActiveConfigError::Journal`] for a read that failed, and
/// [`ActiveConfigError::SourceNotUsable`] when the text of the revision is
/// absent or does not agree with the revision. A caller refuses the
/// request on an error: a key that cannot be read permits nothing.
pub fn coding_agent_changes(
    journal: &OperationJournal,
    state: &AuthorityState,
) -> Result<CodingAgentChanges, ActiveConfigError> {
    match active_config(journal, state) {
        Ok(active) if active.config.coding_agents().allow_changes => {
            Ok(CodingAgentChanges::Permitted)
        }
        Ok(_) => Ok(CodingAgentChanges::Refused),
        Err(ActiveConfigError::NoActiveRevision) => Ok(CodingAgentChanges::PermittedWithNoRevision),
        Err(error) => Err(error),
    }
}

/// The application or managed-job instance of `candidate`: the instance
/// of the verified membership of its members. `None` for a candidate with
/// no member that has a verified membership.
#[must_use]
pub fn candidate_instance(candidate: &ApplicationCandidate) -> Option<&ApplicationInstanceId> {
    match candidate
        .processes
        .first()?
        .association
        .verified_membership()?
    {
        VerifiedMembership::Application { instance_id, .. }
        | VerifiedMembership::ManagedJob { instance_id, .. } => Some(instance_id),
    }
}

/// Which verified members of an application instance a manual stop of
/// the group binds.
///
/// The default is [`GroupMembership::Bundle`], the membership of an
/// automatic plan. A managed-job instance has the same members with each
/// choice: its membership is the job label, not descent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupMembership {
    /// The registered process of the application and the attributed
    /// processes whose executable is inside its bundle
    /// ([`application_candidates`]).
    #[default]
    Bundle,
    /// Also each process that the system attributes to the application
    /// through its responsible process from outside the bundle, for
    /// example a build daemon, a development server, or a coding agent that
    /// a terminal of the application started, also when it was reparented
    /// to `launchd` ([`attributed_application_candidates`]). Only an
    /// explicit choice of the user selects it.
    Attributed,
}

impl GroupMembership {
    /// The text of the choice in a record and in structured output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::Attributed => "attributed",
        }
    }
}

/// The candidate of the application or managed-job instance `instance` in
/// `snapshot` with the members of `membership`: only the processes with a
/// verified membership in the instance are its members, never the
/// processes that have the same name. With [`GroupMembership::Bundle`]
/// the candidate binds the members of an automatic plan
/// ([`application_candidates`]); with [`GroupMembership::Attributed`] it
/// also binds each attributed process outside the bundle
/// ([`attributed_application_candidates`]). The confirmation of a manual
/// stop lists each bound process, and with the default choice it names
/// the members that [`members_outside_bundle`] gives.
///
/// `None` when the snapshot has no verified member of the instance for the
/// choice, for example an application whose registered process is not in
/// the snapshot with [`GroupMembership::Bundle`], or when the instance has
/// no candidate because no membership identity or footprint observation
/// can be made for it.
#[must_use]
pub fn group_candidate(
    snapshot: &ProcessSnapshot,
    protection: &ProtectionContext<'_>,
    instance: &ApplicationInstanceId,
    membership: GroupMembership,
) -> Option<ApplicationCandidate> {
    let candidates: Vec<ApplicationCandidate> = match membership {
        GroupMembership::Bundle => application_candidates(snapshot, protection),
        GroupMembership::Attributed => attributed_application_candidates(snapshot, protection),
    };
    candidates
        .into_iter()
        .find(|candidate| candidate_instance(candidate) == Some(instance))
}

/// The verified members of the application instance `instance` in
/// `snapshot` that a stop with [`GroupMembership::Attributed`] binds and a
/// stop with [`GroupMembership::Bundle`] does not: the attributed
/// processes outside the bundle of the application, in the order of their
/// process ID. Empty for a managed-job instance and for an instance with
/// no candidate.
#[must_use]
pub fn members_outside_bundle<'a>(
    snapshot: &'a ProcessSnapshot,
    protection: &ProtectionContext<'_>,
    instance: &ApplicationInstanceId,
) -> Vec<&'a ProcessRecord> {
    let Some(attributed) =
        group_candidate(snapshot, protection, instance, GroupMembership::Attributed)
    else {
        return Vec::new();
    };
    let key = |pid, start_time| ProcessKey { pid, start_time };
    let bound: Vec<ProcessKey> =
        group_candidate(snapshot, protection, instance, GroupMembership::Bundle).map_or_else(
            Vec::new,
            |candidate| {
                candidate
                    .processes
                    .iter()
                    .map(|process| key(process.pid, process.start_time))
                    .collect()
            },
        );
    let mut outside: Vec<&ProcessRecord> = attributed
        .processes
        .iter()
        .filter(|process| !bound.contains(&key(process.pid, process.start_time)))
        .filter_map(|process| {
            snapshot.records.iter().find(|record| {
                record.identity.pid == process.pid
                    && record.identity.start_time == process.start_time
            })
        })
        .collect();
    outside.sort_by_key(|record| record.identity.pid);
    outside
}

/// The inputs of the plan of a manual stop.
#[derive(Debug, Clone, Copy)]
pub struct ManualStopPlan<'a> {
    /// The identity text of the plan, from [`new_id`]. The target and the
    /// steps have identities that start with it.
    pub plan_id: &'a str,
    /// The principal of the plan.
    pub principal: &'a Principal,
    /// The revision in effect, which the plan binds.
    pub active: &'a ActiveRevision,
    /// The validated configuration of the revision.
    pub config: &'a ValidatedConfig,
    /// The clock of the plan.
    pub clock: &'a EvaluationClock,
    /// The wall-clock time of the plan.
    pub created_wall: WallTime,
    /// The canonical home directory, for the protections of the
    /// configuration.
    pub home_directory: Option<&'a LosslessPath>,
    /// The processes to stop: one process, or the verified members of one
    /// instance.
    pub candidate: &'a ApplicationCandidate,
    /// The protection context of the client.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy and the durations, from [`manual_stop`].
    pub strategy: StopStrategy,
    /// The durations of the stop, from [`manual_stop`].
    pub limits: StopLimits,
}

/// Why the plan of a manual stop was not built.
#[derive(Debug, thiserror::Error)]
pub enum ManualStopError {
    /// An identity of the plan, of its target, or of a step is not valid.
    #[error("an identity of the plan is not valid")]
    Identity,
    /// The plan builder refused the request.
    #[error("{0}")]
    Build(PlanBuildError),
}

/// Builds the plan of a manual stop with [`build_stop_plan`], as each
/// client does: the plan binds the revision in effect and no grant, and it
/// has the lifetime of a manual plan of the configuration.
///
/// The result has no plan when the builder left the candidate out, for
/// example for a protection; its preview has the reasons.
///
/// # Errors
///
/// Returns [`ManualStopError::Identity`] for an identity that is not valid,
/// and [`ManualStopError::Build`] when the builder refuses the request or
/// the configuration has no usable lifetime of a manual plan
/// ([`PlanBuildError::Lifetime`]).
pub fn build_manual_stop(input: &ManualStopPlan<'_>) -> Result<PlanOutcome, ManualStopError> {
    let identity = |suffix: &str| format!("{}-{suffix}", input.plan_id);
    let lifetime: Nanoseconds = manual_plan_lifetime(input.config)
        .ok_or(ManualStopError::Build(PlanBuildError::Lifetime))?;
    let context = PlanContext {
        plan_id: PlanId::new(input.plan_id).map_err(|_| ManualStopError::Identity)?,
        principal: input.principal.clone(),
        authority: AuthorityBinding {
            policy_revision: input.active.revision.revision_id.clone(),
            action_grants: Vec::new(),
            privilege_grant: None,
        },
        clock: input.clock,
        created_wall: input.created_wall,
        lifetime,
        protections: input.config.protections(),
        home_directory: input.home_directory,
    };
    let request = StopRequest {
        target_id: TargetId::new(identity("app")).map_err(|_| ManualStopError::Identity)?,
        candidate: input.candidate,
        protection: input.protection,
        strategy: input.strategy,
        steps: StopStepIds {
            graceful: StepId::new(identity("graceful")).map_err(|_| ManualStopError::Identity)?,
            force: StepId::new(identity("force")).map_err(|_| ManualStopError::Identity)?,
        },
        limits: input.limits,
    };
    build_stop_plan(&context, &request).map_err(ManualStopError::Build)
}

/// What a stop of leftovers selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftoverSelection {
    /// The leftovers of one closed set of sessions (`--session`).
    Session(SessionId),
    /// The leftovers of each closed session (`--closed-sessions`).
    AllClosed,
}

/// Why a selection has no leftover to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeftoverSelectionError {
    /// The session is open or its state is not known: only the leftovers of
    /// a closed session are stopped.
    #[error("the session is not closed")]
    NotClosed,
    /// The report has no such session, or the session has no leftover.
    #[error("the reading has no leftover of the selection")]
    NoLeftover,
}

/// One leftover of a selection: its record of the inventory and its session
/// facts.
#[derive(Debug, Clone)]
pub struct SelectedLeftover<'a> {
    /// The record of the process in the inventory.
    pub record: &'a ProcessRecord,
    /// The session facts that the plan seals.
    pub facts: SessionFacts,
    /// The first session of the process in the report, the first key of
    /// the fixed order of the leftovers.
    pub session: Option<SessionId>,
}

/// One leftover that macOS attributes to a running application, for
/// example to the terminal application that ran the coding agent, through
/// the responsible process. A stop of leftovers shows it and does not stop
/// it: such a process is a target only through its application instance.
#[derive(Debug, Clone)]
pub struct AttributedLeftover<'a> {
    /// The record of the process in the inventory.
    pub record: &'a ProcessRecord,
    /// The bundle identifier of the application of the association.
    pub bundle_identifier: &'a str,
}

/// The leftovers of a selection.
#[derive(Debug, Clone)]
pub struct LeftoverSelectionResult<'a> {
    /// The leftovers that the inventory has with no application
    /// association, in the fixed order of [`select_leftovers`]: by session,
    /// then by process ID. These are the targets of the plans.
    pub leftovers: Vec<SelectedLeftover<'a>>,
    /// The leftovers that the inventory has with an application
    /// association, sorted by generation. No plan binds them.
    pub attributed: Vec<AttributedLeftover<'a>>,
    /// The leftovers of the report that the inventory does not have with the
    /// same start time: they started or changed after the inventory, or the
    /// inventory could not read them.
    pub not_in_inventory: Vec<ProcessKey>,
}

/// The leftovers of `selection` in `report`, each with its record in
/// `snapshot`: the same process ID and the same start time. A process is
/// never selected by its name.
///
/// # Errors
///
/// Returns [`LeftoverSelectionError::NotClosed`] for a session that is not
/// a closed set, and [`LeftoverSelectionError::NoLeftover`] when the report
/// has no leftover of the selection.
pub fn select_leftovers<'a>(
    snapshot: &'a ProcessSnapshot,
    report: &SessionReport,
    selection: LeftoverSelection,
) -> Result<LeftoverSelectionResult<'a>, LeftoverSelectionError> {
    let keys: Vec<ProcessKey> = match selection {
        LeftoverSelection::Session(id) => {
            if id.state() != SessionState::Closed {
                return Err(LeftoverSelectionError::NotClosed);
            }
            report
                .session(&id)
                .map_or_else(Vec::new, |session| session.processes.clone())
        }
        LeftoverSelection::AllClosed => report
            .processes
            .iter()
            .filter(|process| process.leftover)
            .map(|process| process.process)
            .collect(),
    };
    let mut leftovers: Vec<SelectedLeftover<'a>> = Vec::new();
    let mut applications: Vec<AttributedLeftover<'a>> = Vec::new();
    let mut not_in_inventory: Vec<ProcessKey> = Vec::new();
    for key in keys {
        let Some(attributed) = report.process(&key).filter(|process| process.leftover) else {
            continue;
        };
        match snapshot
            .find_pid(key.pid)
            .filter(|record| record.identity.start_time == key.start_time)
        {
            Some(record) => match &record.identity.association {
                ProcessAssociation::Application {
                    bundle_identifier, ..
                } => applications.push(AttributedLeftover {
                    record,
                    bundle_identifier,
                }),
                _ => leftovers.push(SelectedLeftover {
                    record,
                    facts: SessionFacts::of(attributed),
                    session: attributed.sessions.iter().min().copied(),
                }),
            },
            None => not_in_inventory.push(key),
        }
    }
    if leftovers.is_empty() && applications.is_empty() && not_in_inventory.is_empty() {
        return Err(LeftoverSelectionError::NoLeftover);
    }
    // The fixed order of the plans: by session, then by process ID
    // (`docs/INTERFACES.md` section 4, `processes stop`).
    leftovers.sort_by(|left, right| {
        let key = |leftover: &SelectedLeftover<'_>| {
            (
                leftover.session,
                leftover.record.identity.pid,
                leftover.record.identity.start_time,
            )
        };
        key(left).cmp(&key(right))
    });
    applications.sort_by(|left, right| {
        left.record
            .identity
            .generation_id
            .cmp(&right.record.identity.generation_id)
    });
    not_in_inventory.sort();
    Ok(LeftoverSelectionResult {
        leftovers,
        attributed: applications,
        not_in_inventory,
    })
}

/// The part of the lifetime of a plan of leftovers that the question and
/// the wait for the admission can take before the first step.
pub const LEFTOVER_PLAN_MARGIN: Nanoseconds = Nanoseconds::new(60_000_000_000);

/// The largest number of leftovers that one plan of a stop in `mode` with
/// the grace period `grace` binds: at most [`MAX_LEFTOVER_TARGETS`], and
/// at most the number whose execution deadline ([`leftover_stop`]) ends
/// before a plan of the lifetime `lifetime` expires, with
/// [`LEFTOVER_PLAN_MARGIN`] taken off the lifetime. At least 1, so that a
/// plan of one leftover whose steps do not fit reports its own refusal.
#[must_use]
pub fn leftover_capacity(mode: StopMode, grace: Nanoseconds, lifetime: Nanoseconds) -> usize {
    let (_, one) = manual_stop(mode, grace);
    let each: u64 = one.execution_deadline.get().max(1);
    // The deadline of `n` targets is `n * each`, and it must end before
    // the plan expires, also after the time of the question and of the
    // wait for the admission.
    let usable: u64 = lifetime.get().saturating_sub(LEFTOVER_PLAN_MARGIN.get());
    let fits: u64 = usable.saturating_sub(1) / each;
    usize::try_from(fits)
        .unwrap_or(usize::MAX)
        .clamp(1, MAX_LEFTOVER_TARGETS)
}

/// The batches of the plans of a stop of `leftovers`, in their order: each
/// batch has at most `capacity` leftovers ([`leftover_capacity`], at most
/// [`MAX_LEFTOVER_TARGETS`]), and each plan binds one batch under its own
/// approval (owner decision of 2026-12-02).
pub fn leftover_batches<'s, 'a>(
    leftovers: &'s [SelectedLeftover<'a>],
    capacity: usize,
) -> std::slice::Chunks<'s, SelectedLeftover<'a>> {
    leftovers.chunks(capacity.clamp(1, MAX_LEFTOVER_TARGETS))
}

/// The strategy and the durations of a stop of `count` leftovers with the
/// grace period `grace`: the durations of [`manual_stop`], with an
/// execution deadline for the steps of each target, which the coordinator
/// runs one after another.
#[must_use]
pub fn leftover_stop(
    mode: StopMode,
    grace: Nanoseconds,
    count: usize,
) -> (StopStrategy, StopLimits) {
    let (strategy, limits) = manual_stop(mode, grace);
    let count: u64 = u64::try_from(count.max(1)).unwrap_or(u64::MAX);
    let deadline: Nanoseconds =
        Nanoseconds::new(limits.execution_deadline.get().saturating_mul(count));
    (
        strategy,
        StopLimits {
            execution_deadline: deadline,
            max_execution_deadline: deadline,
            ..limits
        },
    )
}

/// The inputs of the plan of a stop of leftovers.
#[derive(Debug, Clone)]
pub struct LeftoverStopPlan<'a> {
    /// The identity text of the plan, from [`new_id`].
    pub plan_id: &'a str,
    /// The principal of the plan.
    pub principal: &'a Principal,
    /// The revision in effect, which the plan binds.
    pub active: &'a ActiveRevision,
    /// The validated configuration of the revision.
    pub config: &'a ValidatedConfig,
    /// The clock of the plan.
    pub clock: &'a EvaluationClock,
    /// The wall-clock time of the plan.
    pub created_wall: WallTime,
    /// The canonical home directory, for the protections of the
    /// configuration.
    pub home_directory: Option<&'a LosslessPath>,
    /// The leftovers, from [`select_leftovers`].
    pub leftovers: &'a [SelectedLeftover<'a>],
    /// The protection context of the client.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy, from [`leftover_stop`].
    pub strategy: StopStrategy,
    /// The durations, from [`leftover_stop`].
    pub limits: StopLimits,
}

/// Builds the plan of a manual stop of leftovers with
/// [`build_leftover_stop_plan`], as each client does: one plan with one
/// process target for each leftover that no protection leaves out, with
/// its sealed session facts, the revision in effect, no grant, and the
/// lifetime of a manual plan of the configuration. The preview has each
/// protected leftover with its reasons.
///
/// # Errors
///
/// Returns [`ManualStopError::Identity`] for an identity that is not
/// valid, and [`ManualStopError::Build`] when the builder refuses the
/// request.
pub fn build_leftover_stop(input: &LeftoverStopPlan<'_>) -> Result<PlanOutcome, ManualStopError> {
    let identity = |suffix: &str| format!("{}-{suffix}", input.plan_id);
    let lifetime: Nanoseconds = manual_plan_lifetime(input.config)
        .ok_or(ManualStopError::Build(PlanBuildError::Lifetime))?;
    let context = PlanContext {
        plan_id: PlanId::new(input.plan_id).map_err(|_| ManualStopError::Identity)?,
        principal: input.principal.clone(),
        authority: AuthorityBinding {
            policy_revision: input.active.revision.revision_id.clone(),
            action_grants: Vec::new(),
            privilege_grant: None,
        },
        clock: input.clock,
        created_wall: input.created_wall,
        lifetime,
        protections: input.config.protections(),
        home_directory: input.home_directory,
    };
    let mut targets: Vec<LeftoverTarget<'_>> = Vec::new();
    for (index, leftover) in input.leftovers.iter().enumerate() {
        let id = |suffix: &str| identity(&format!("p{index}{suffix}"));
        targets.push(LeftoverTarget {
            target_id: TargetId::new(id("")).map_err(|_| ManualStopError::Identity)?,
            process: &leftover.record.identity,
            facts: leftover.facts.clone(),
            steps: StopStepIds {
                graceful: StepId::new(id("-graceful")).map_err(|_| ManualStopError::Identity)?,
                force: StepId::new(id("-force")).map_err(|_| ManualStopError::Identity)?,
            },
        });
    }
    let request = LeftoverStopRequest {
        targets,
        protection: input.protection,
        strategy: input.strategy,
        limits: input.limits,
    };
    build_leftover_stop_plan(&context, &request).map_err(ManualStopError::Build)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use svalnir_core::action::{ActionError, ActionStage, DispatchState, ErrorCode, ErrorFamily};
    use svalnir_core::grant::{ResumeRequest, resume};
    use svalnir_core::id::{ExecutorEpochId, OperationId};

    use super::*;
    use crate::journal::{JournalOptions, QueuedRequest, RequestBody};

    fn journal_in(directory: &tempfile::TempDir) -> (OperationJournal, PathBuf) {
        let path: PathBuf = directory.path().join("operations.sqlite");
        let journal = OperationJournal::open(&path, &JournalOptions::default())
            .unwrap_or_else(|error| panic!("journal: {error}"));
        (journal, path)
    }

    fn request(id: &str) -> QueuedRequest {
        QueuedRequest {
            request_id: RequestId::new(id).unwrap_or_else(|error| panic!("{error}")),
            principal: principal(ClientRole::Gui),
            body: RequestBody::Acknowledge {
                operation_id: OperationId::new("op-1").unwrap_or_else(|error| panic!("{error}")),
            },
            enqueued_at: WallTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn with_no_revision_in_effect_the_template_value_permits_a_coding_agent() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (journal, _path) = journal_in(&directory);
        let state = AuthorityState::new(observe::current_uid());
        assert!(state.active.is_none());
        let changes =
            coding_agent_changes(&journal, &state).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(changes, CodingAgentChanges::PermittedWithNoRevision);
        assert!(changes.permits());
        assert!(!CodingAgentChanges::Refused.permits());
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(path)
            .unwrap_or_else(|error| panic!("{error}"))
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    fn empty_snapshot() -> ProcessSnapshot {
        use svalnir_core::id::{BootId, ClockDomainId};
        use svalnir_core::observation::Reading;
        use svalnir_core::time::MonotonicNanos;
        ProcessSnapshot {
            boot_id: BootId::new("boot_1").unwrap(),
            clock_domain: ClockDomainId::new("clock_1").unwrap(),
            started_monotonic_ns: MonotonicNanos::new(1),
            finished_monotonic_ns: MonotonicNanos::new(2),
            captured_at: WallTime::from_unix(1_800_000_000, 0).unwrap(),
            sleep_time: Reading::Available(Nanoseconds::ZERO),
            records: Vec::new(),
            omissions: crate::platform::process::Omissions::default(),
            launch_services_unavailable: None,
            application_list_may_be_stale: false,
            responsible_process_unavailable: None,
        }
    }

    /// A report in which process 300 is a leftover of Gemini CLI.
    fn leftover_report() -> SessionReport {
        use svalnir_core::file::LosslessPath;
        use svalnir_core::observation::Reading;
        use svalnir_core::process::{Pid, ProcessStartTime, Uid};
        use svalnir_core::session::{
            SessionMarkers, SessionProcess, SessionSnapshot, attribute_sessions,
        };
        attribute_sessions(&SessionSnapshot {
            principal: Uid::new(501),
            launchd_markers: Reading::Available(SessionMarkers::default()),
            processes: vec![SessionProcess {
                pid: Pid::new(300).unwrap(),
                start_time: Some(ProcessStartTime::new(7)),
                parent_pid: Some(Pid::new(1).unwrap()),
                uid: Uid::new(501),
                executable: Some(LosslessPath::from_bytes("/Users/u/project/server").unwrap()),
                markers: Reading::Available(SessionMarkers::from_names(["GEMINI_CLI"])),
            }],
            complete: true,
        })
    }

    #[test]
    fn a_selection_takes_only_the_leftovers_of_a_closed_set() {
        use svalnir_core::session::AgentKind;
        let snapshot: ProcessSnapshot = empty_snapshot();
        let report: SessionReport = leftover_report();
        assert_eq!(report.processes.len(), 1);
        assert!(report.processes[0].leftover);
        // An open or unknown session is refused, and a closed set with no
        // leftover in the report gives no leftover.
        assert!(matches!(
            select_leftovers(
                &snapshot,
                &report,
                LeftoverSelection::Session(SessionId::Unknown(AgentKind::GeminiCli))
            ),
            Err(LeftoverSelectionError::NotClosed)
        ));
        assert!(matches!(
            select_leftovers(
                &snapshot,
                &report,
                LeftoverSelection::Session(SessionId::Closed(AgentKind::ClaudeCode))
            ),
            Err(LeftoverSelectionError::NoLeftover)
        ));
        // The leftover is not in the inventory: it is reported apart, and
        // no record is selected for it.
        for selection in [
            LeftoverSelection::AllClosed,
            LeftoverSelection::Session(SessionId::Closed(AgentKind::GeminiCli)),
        ] {
            let selected = select_leftovers(&snapshot, &report, selection).unwrap();
            assert_eq!(selected.leftovers.len(), 0);
            assert_eq!(selected.not_in_inventory, vec![report.processes[0].process]);
        }
    }

    #[test]
    fn a_plan_of_leftovers_binds_at_most_what_its_lifetime_permits() {
        let grace: Nanoseconds = Nanoseconds::new(10_000_000_000);
        let (_, one) = manual_stop(StopMode::ForceAfterGrace, grace);
        let each: u64 = one.execution_deadline.get();
        // A long lifetime: the limit of 64.
        let hour: Nanoseconds = Nanoseconds::new(3_600_000_000_000);
        assert_eq!(
            leftover_capacity(StopMode::ForceAfterGrace, grace, hour),
            MAX_LEFTOVER_TARGETS
        );
        // A lifetime of exactly three deadlines and the margin: two fit,
        // because the deadline must end before the plan expires.
        let three: Nanoseconds = Nanoseconds::new(each * 3 + LEFTOVER_PLAN_MARGIN.get());
        assert_eq!(
            leftover_capacity(StopMode::ForceAfterGrace, grace, three),
            2
        );
        let (_, two) = leftover_stop(StopMode::ForceAfterGrace, grace, 2);
        assert!(two.execution_deadline < three);
        // A lifetime shorter than one deadline still gives one, and the
        // builder refuses that plan with its own reason.
        assert_eq!(
            leftover_capacity(StopMode::ForceAfterGrace, grace, Nanoseconds::new(1)),
            1
        );
    }

    #[test]
    fn the_deadline_of_a_stop_of_leftovers_covers_each_target() {
        let grace: Nanoseconds = Nanoseconds::new(10_000_000_000);
        let (_, one) = manual_stop(StopMode::ForceAfterGrace, grace);
        let (strategy, three) = leftover_stop(StopMode::ForceAfterGrace, grace, 3);
        assert_eq!(strategy, StopStrategy::ForceAfterGrace { grace });
        assert_eq!(
            three.execution_deadline.get(),
            one.execution_deadline.get() * 3
        );
        assert_eq!(three.max_execution_deadline, three.execution_deadline);
        assert_eq!(three.verification_window, one.verification_window);
    }

    #[test]
    fn an_absent_state_directory_is_made_private_with_its_parents() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let state: PathBuf = directory.path().join("parent").join("state");
        assert_eq!(create_state_directory(&state), Ok(()));
        assert_eq!(mode_of(&state), 0o700);
        assert!(is_private_directory(&state));
        // A second call finds the private directory and changes nothing.
        assert_eq!(create_state_directory(&state), Ok(()));
        assert_eq!(mode_of(&state), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_that_others_can_read_is_refused_and_not_changed() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let state: PathBuf = directory.path().join("state");
        std::fs::create_dir(&state).unwrap_or_else(|error| panic!("{error}"));
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o750))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            create_state_directory(&state),
            Err(StateDirectoryError::NotPrivate)
        );
        assert_eq!(mode_of(&state), 0o750);
        assert!(!is_private_directory(&state));
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_through_a_symbolic_link_is_refused() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let target: PathBuf = directory.path().join("target");
        assert_eq!(create_state_directory(&target), Ok(()));
        let link: PathBuf = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            create_state_directory(&link),
            Err(StateDirectoryError::NotPrivate)
        );
    }

    #[test]
    fn a_state_directory_below_a_file_cannot_be_made() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let file: PathBuf = directory.path().join("file");
        std::fs::write(&file, b"").unwrap_or_else(|error| panic!("{error}"));
        assert!(matches!(
            create_state_directory(&file.join("state")),
            Err(StateDirectoryError::NotWritable(_))
        ));
        assert!(!is_private_directory(&file));
    }

    #[test]
    fn presence_follows_the_role_of_the_holder() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (_journal, path) = journal_in(&directory);
        assert_eq!(agent_presence(&path), AgentPresence::Absent);
        let agent = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(agent_presence(&path), AgentPresence::Agent);
        drop(agent);
        let client = CoordinatorLock::try_acquire(&path, CoordinatorRole::Client)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(agent_presence(&path), AgentPresence::OtherCoordinator);
        drop(client);
        assert_eq!(agent_presence(&path), AgentPresence::Absent);
    }

    #[test]
    fn the_principal_has_the_role_of_the_client() {
        assert_eq!(principal(ClientRole::Gui).role, ClientRole::Gui);
        assert_eq!(principal(ClientRole::Cli).uid, observe::current_uid());
    }

    #[test]
    fn identities_are_distinct() {
        assert_ne!(new_id("request"), new_id("request"));
        assert!(new_id("plan").starts_with("plan_"));
    }

    #[test]
    fn a_busy_journal_is_read_again_for_a_bounded_number_of_reads_in_sequence() {
        let mut busy = BusyReads::default();
        // An error that is not a busy journal is never tried again, and it
        // does not use a place of the bound.
        assert!(!busy.reads_again(false));
        for _ in 0..BUSY_READS {
            assert!(busy.reads_again(true));
        }
        // The bound is reached: the error of the read is the result.
        assert!(!busy.reads_again(true));
        assert!(!busy.reads_again(true));
        // A read that succeeds starts the count again.
        busy.succeeded();
        for _ in 0..BUSY_READS {
            assert!(busy.reads_again(true));
            assert!(!busy.reads_again(false));
        }
        assert!(!busy.reads_again(true));
    }

    #[test]
    fn the_wait_gives_the_completion_of_the_coordinator() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (mut journal, path) = journal_in(&directory);
        let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let epoch = ExecutorEpochId::new("agent-1").unwrap_or_else(|error| panic!("{error}"));
        journal
            .begin_coordination(&lock, &epoch, WallTime::UNIX_EPOCH)
            .unwrap_or_else(|error| panic!("{error}"));
        let queued = request("request-1");
        journal
            .enqueue_request(&queued)
            .unwrap_or_else(|error| panic!("{error}"));
        let claimed = journal
            .claim_next_request(&epoch)
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(claimed.is_some());
        let rejected = RequestCompletion::Rejected {
            error: ActionError {
                code: ErrorCode::new("operation_not_found")
                    .unwrap_or_else(|error| panic!("{error}")),
                family: ErrorFamily::Request,
                stage: ActionStage::Admission,
                dispatch: DispatchState::NotSubmitted,
                plan_id: None,
                operation_id: None,
                step_id: None,
            },
        };
        journal
            .complete_request(&queued.request_id, &epoch, &rejected)
            .unwrap_or_else(|error| panic!("{error}"));
        let completion =
            wait_for_completion(&journal, &path, &queued.request_id, Duration::from_secs(1))
                .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(completion, rejected);
    }

    #[test]
    fn the_wait_ends_when_the_time_ends() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (mut journal, path) = journal_in(&directory);
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let queued = request("request-2");
        journal
            .enqueue_request(&queued)
            .unwrap_or_else(|error| panic!("{error}"));
        let result = wait_for_completion(&journal, &path, &queued.request_id, Duration::ZERO);
        assert!(matches!(result, Err(WaitError::Pending)));
    }

    #[test]
    fn the_wait_ends_when_no_coordinator_holds_the_lock() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (mut journal, path) = journal_in(&directory);
        let queued = request("request-3");
        journal
            .enqueue_request(&queued)
            .unwrap_or_else(|error| panic!("{error}"));
        let result =
            wait_for_completion(&journal, &path, &queued.request_id, Duration::from_secs(10));
        assert!(matches!(result, Err(WaitError::CoordinatorStopped)));
    }

    #[test]
    fn no_revision_has_no_configuration() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (journal, _path) = journal_in(&directory);
        let state = AuthorityState::new(observe::current_uid());
        assert!(matches!(
            active_config(&journal, &state),
            Err(ActiveConfigError::NoActiveRevision)
        ));
    }

    #[test]
    fn a_changed_record_is_not_replaced() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let (mut journal, _path) = journal_in(&directory);
        let uid = observe::current_uid();
        let state = AuthorityState::new(uid);
        // A different process wrote a record after the read of revision 0.
        journal
            .put_agent_record(AgentRecord::Authority, &state, None, WallTime::UNIX_EPOCH)
            .unwrap_or_else(|error| panic!("{error}"));
        let earlier_read = StoredAuthority {
            state: state.clone(),
            revision: 0,
        };
        let clock = EvaluationClock {
            now: svalnir_core::time::MonotonicNanos::new(1),
            clock_domain: svalnir_core::id::ClockDomainId::new("domain")
                .unwrap_or_else(|error| panic!("{error}")),
            boot_id: svalnir_core::id::BootId::new("boot")
                .unwrap_or_else(|error| panic!("{error}")),
            continuity: ContinuityGeneration::new(0),
            last_discontinuity: None,
        };
        let paused = svalnir_core::grant::pause(
            &state,
            &svalnir_core::grant::PauseRequest {
                principal: uid,
                duration: None,
            },
            &svalnir_core::grant::ControlClock {
                clock: &clock,
                wall: WallTime::UNIX_EPOCH,
            },
        )
        .unwrap_or_else(|error| panic!("{error:?}"));
        let result = write_authority(&mut journal, &earlier_read, paused, WallTime::UNIX_EPOCH);
        assert!(matches!(result, Err(OperationJournalError::Conflict)));
        // A change that needs no write writes nothing.
        let unchanged = resume(
            &state,
            &InstanceInhibition::default(),
            &ResumeRequest { principal: uid },
            &svalnir_core::grant::ControlClock {
                clock: &clock,
                wall: WallTime::UNIX_EPOCH,
            },
        )
        .unwrap_or_else(|error| panic!("{error:?}"));
        let (_, written) =
            write_authority(&mut journal, &earlier_read, unchanged, WallTime::UNIX_EPOCH)
                .unwrap_or_else(|error| panic!("{error}"));
        assert!(!written);
    }

    fn group_pids(candidate: &ApplicationCandidate) -> Vec<i32> {
        let mut pids: Vec<i32> = candidate
            .processes
            .iter()
            .map(|process| process.pid.get())
            .collect();
        pids.sort_unstable();
        pids
    }

    /// The inventory of an IDE: its registered process (200), a helper app
    /// (201) and an XPC service (202) in its bundle, a build daemon that a
    /// terminal of the IDE started (210), and a development server that
    /// was reparented to `launchd` (211).
    #[test]
    fn a_group_stop_binds_the_bundle_by_default_and_the_attributed_members_by_choice() {
        let snapshot: ProcessSnapshot = crate::platform::process::fake::ide_snapshot();
        let protection = ProtectionContext {
            principal: svalnir_core::process::Uid::new(501),
            control_plane: Some(&[]),
        };
        let wide = attributed_application_candidates(&snapshot, &protection);
        let [only] = wide.as_slice() else {
            panic!("the inventory has one instance");
        };
        let instance: ApplicationInstanceId = candidate_instance(only)
            .unwrap_or_else(|| panic!("no instance"))
            .clone();
        assert_eq!(GroupMembership::default(), GroupMembership::Bundle);

        let bundle = group_candidate(&snapshot, &protection, &instance, GroupMembership::Bundle)
            .unwrap_or_else(|| panic!("no bundle candidate"));
        assert_eq!(group_pids(&bundle), vec![200, 201, 202]);
        let attributed = group_candidate(
            &snapshot,
            &protection,
            &instance,
            GroupMembership::Attributed,
        )
        .unwrap_or_else(|| panic!("no attributed candidate"));
        assert_eq!(group_pids(&attributed), vec![200, 201, 202, 210, 211]);
        // The two choices are two different memberships.
        assert_ne!(bundle.membership_snapshot, attributed.membership_snapshot);
        // The default choice binds the members of an automatic plan.
        let automatic = application_candidates(&snapshot, &protection);
        assert_eq!(automatic.len(), 1);
        assert_eq!(automatic[0].membership_snapshot, bundle.membership_snapshot);

        // The members that the default choice leaves out: the terminal
        // child and the reparented server, with their names.
        let outside: Vec<(i32, Option<String>)> =
            members_outside_bundle(&snapshot, &protection, &instance)
                .into_iter()
                .map(|record| (record.identity.pid.get(), record.display_label()))
                .collect();
        assert_eq!(
            outside,
            vec![
                (210, Some("java".to_owned())),
                (211, Some("node".to_owned())),
            ]
        );

        // An instance that the snapshot does not have has no candidate and
        // no member outside the bundle.
        let other: ApplicationInstanceId =
            ApplicationInstanceId::new("app-999-1").unwrap_or_else(|error| panic!("{error}"));
        for membership in [GroupMembership::Bundle, GroupMembership::Attributed] {
            assert!(group_candidate(&snapshot, &protection, &other, membership).is_none());
        }
        assert_eq!(
            members_outside_bundle(&snapshot, &protection, &other).len(),
            0
        );
        assert_eq!(GroupMembership::Bundle.as_str(), "bundle");
        assert_eq!(GroupMembership::Attributed.as_str(), "attributed");
    }
}
