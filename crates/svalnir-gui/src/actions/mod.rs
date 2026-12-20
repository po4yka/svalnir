//! The state-changing actions of the client.
//!
//! Each queued action reaches the agent through
//! the operation journal, on the path that the CLI uses when the agent
//! holds the coordinator lock (`svalnir_agent::client`):
//!
//! - The pause, the resume, and the enable and disable of a guard write a
//!   new authority record with a compare-and-set on its revision, with the
//!   shared function of the CLI (`client::write_authority`). The client
//!   writes the record also when no agent holds the lock, as the CLI does,
//!   and the state line names the path ([`AuthorityPath`]). The agent reads
//!   the record at its next tick, or when it starts.
//! - The rearm of an incident, the cancel and the acknowledgment of an
//!   operation, and the stop of an application group write a request to the
//!   queue of the journal. The coordinator of the agent decides it, and the
//!   client reads the completion. With no agent that holds the lock, each
//!   of these is refused with the cause, and nothing is written.
//!
//! Only local Trash deletion takes the lock. For a pause, a resume, or
//! a disable with no state directory or no journal, it makes the private
//! state directory and the journal through the shared function of the CLI
//! (`client::create_state_directory`); no other action makes them.

pub mod browser;
pub mod cleanup;
pub mod detail;
pub mod fixture;
pub mod fixture_cleanup;
pub mod live;
mod live_cleanup;
mod live_detail;
mod live_duplicates;
mod live_sessions;
pub mod queue;
pub(crate) mod trash_review;

use crate::data::model::OperationPhase;
use crate::ui::pill::Tone;
use cleanup::{CleanupProposal, CleanupRequest, CleanupSnapshot};
use gpui_kit::component::IconName;
use std::{
    collections::HashMap,
    fmt::Debug,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use svalnir_agent::client::GroupMembership;
use svalnir_agent::scan::CancellationToken;
use svalnir_core::{action::ActionClass, action::Plan, policy::PolicyId};

/// The control that an action belongs to. A control shows the state of
/// its last action.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Slot {
    /// The pause control of the Automation screen and of the menu bar.
    Pause,
    /// The enable and disable control of one guard.
    Guard(PolicyId),
    /// The rearm control of one incident.
    Incident(String),
    /// The cancel and acknowledge controls of one operation.
    Operation(String),
    /// The stop control of one application or job instance.
    Stop(String),
    /// The plan control of one cleanup rule.
    Cleanup(String),
    /// The exclude and remove controls of one path exclusion, by its path
    /// text.
    Exclusion(String),
    /// The choice of the guarded folders of a scan (`[scan].guarded_folders`).
    GuardedFolders,
    /// The deletion of the local history of History.
    HistoryPrune,
    /// The protect and remove controls of one executable path of
    /// `[protections].protected_executable_paths` (`GUI-01`), by its path
    /// text.
    Protection(String),
}

/// What the user asks for. Each value has the identities that the user
/// saw, so that the request binds what the confirmation showed.
#[derive(Debug, Clone)]
pub enum Action {
    /// Pause automatic interventions. `None`: until a resume.
    Pause {
        /// The length of the pause.
        duration: Option<Duration>,
    },
    /// End the pause.
    Resume,
    /// Enable a guard for the reviewed revision with the action classes of
    /// its scope.
    Enable {
        /// The guard.
        policy: PolicyId,
        /// The revision that the confirmation showed.
        revision: String,
        /// The action classes that the confirmation showed.
        classes: Vec<ActionClass>,
    },
    /// Disable a guard.
    Disable {
        /// The guard.
        policy: PolicyId,
    },
    /// Rearm an incident of a guard: a new budget generation.
    Rearm {
        /// The guard.
        policy: PolicyId,
        /// The incident.
        incident: String,
        /// The budget generation that the confirmation showed.
        generation: u64,
    },
    /// Stop the dispatch of the further steps of an operation.
    Cancel {
        /// The operation.
        operation: String,
    },
    /// Acknowledge an `UnknownOutcome` operation and release its leases.
    Acknowledge {
        /// The operation.
        operation: String,
    },
    /// Stop an application group with the plan that the confirmation
    /// showed.
    Stop {
        /// The reviewed plans and their targets.
        proposal: Arc<StopProposal>,
        /// `true`: the force-quit plan; `false`: the quit plan.
        force: bool,
    },
    /// Apply the sealed cleanup plan that the confirmation showed.
    Clean {
        /// The reviewed plan and what it binds.
        proposal: Arc<CleanupProposal>,
    },
    /// Add a path exclusion, or remove one that the user added: a new
    /// configuration document of the revision in effect, validated and
    /// activated as `config apply` does.
    Exclude {
        /// The path text of the configuration grammar.
        path: String,
        /// The list of the exclusion.
        scope: svalnir_core::config::ExclusionScope,
        /// `true` adds the path; `false` removes it.
        add: bool,
    },
    /// Write the choice of the guarded folders that a scan opens: a new
    /// configuration revision through validation and the activation of
    /// `config apply`.
    GuardedFolders {
        /// The folders that a scan opens; each other one is left out.
        include: Vec<svalnir_core::config::GuardedFolder>,
    },
    /// Delete the settled history before `before`, after the confirmation
    /// of its count (`HIST-01`): the function of `history prune`.
    PruneHistory {
        /// The time before which the records go.
        before: svalnir_core::time::WallTime,
    },
    /// Add an executable path to `[protections].protected_executable_paths`,
    /// or remove one entry of it (`GUI-01`): a new configuration document of
    /// the revision in effect that differs in that one entry, validated and
    /// activated as `config apply` does.
    Protect {
        /// The path text of the configuration grammar.
        path: String,
        /// `true` adds the path; `false` removes the entry.
        add: bool,
    },
}

impl Action {
    /// The control of the action.
    #[must_use]
    pub fn slot(&self) -> Slot {
        match self {
            Self::Pause { .. } | Self::Resume => Slot::Pause,
            Self::Enable { policy, .. } | Self::Disable { policy } => Slot::Guard(*policy),
            Self::Rearm { incident, .. } => Slot::Incident(incident.clone()),
            Self::Cancel { operation } | Self::Acknowledge { operation } => {
                Slot::Operation(operation.clone())
            }
            Self::Stop { proposal, .. } => Slot::Stop(proposal.instance.clone()),
            Self::Clean { proposal } => Slot::Cleanup(proposal.rule.clone()),
            Self::Exclude { path, .. } => Slot::Exclusion(path.clone()),
            Self::GuardedFolders { .. } => Slot::GuardedFolders,
            Self::PruneHistory { .. } => Slot::HistoryPrune,
            Self::Protect { path, .. } => Slot::Protection(path.clone()),
        }
    }

    /// The name of the action for a state line, for example "Pause".
    #[must_use]
    pub fn verb(&self) -> &'static str {
        match self {
            Self::Pause { .. } => "Pause",
            Self::Resume => "Resume",
            Self::Enable { .. } => "Enable",
            Self::Disable { .. } => "Disable",
            Self::Rearm { .. } => "Rearm",
            Self::Cancel { .. } => "Cancel",
            Self::Acknowledge { .. } => "Acknowledge",
            Self::Stop { force: false, .. } => "Quit",
            Self::Stop { force: true, .. } => "Force quit",
            Self::Clean { proposal } => match proposal.kind {
                cleanup::PlanKind::Evict => "Remove",
                cleanup::PlanKind::Owner => "Run",
                cleanup::PlanKind::Trash | cleanup::PlanKind::Worktree => "Move to Trash",
            },
            Self::Exclude { add: true, .. } => "Exclude",
            Self::Exclude { add: false, .. } => "Remove exclusion",
            Self::GuardedFolders { .. } => "Save the choice of folders",
            Self::PruneHistory { .. } => "Delete history",
            Self::Protect { add: true, .. } => "Protect",
            Self::Protect { add: false, .. } => "Remove protection",
        }
    }
}

/// One process that a stop plan binds, with the identity evidence that the
/// plan binds for it. The executor checks this evidence again before it
/// signals the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopTarget {
    /// The process ID.
    pub pid: i32,
    /// The name of the process, from the process reading of the plans.
    pub name: String,
    /// The start time that the kernel reports, in microseconds since the
    /// Unix epoch. It is identity evidence, not a time for display.
    pub start_time: u64,
    /// The user that owns the process.
    pub uid: u32,
    /// The executable path for display, when the plan binds one.
    pub executable: Option<String>,
    /// The file object of the executable ("device 1, inode 2"), when the
    /// plan binds one.
    pub file: Option<String>,
    /// The signing identifier and the team of the executable, when the plan
    /// binds a validated signature.
    pub signature: Option<String>,
}

impl StopTarget {
    /// The identity evidence as one line, for example
    /// "start 1794830400.250000 · user 501 · /Applications/Editor.app/…".
    #[must_use]
    pub fn evidence(&self) -> String {
        let mut parts: Vec<String> = vec![
            format!(
                "start {}.{:06}",
                self.start_time / 1_000_000,
                self.start_time % 1_000_000
            ),
            format!("user {}", self.uid),
        ];
        match &self.executable {
            Some(path) => parts.push(path.clone()),
            None => parts.push("no executable evidence".to_owned()),
        }
        if let Some(file) = &self.file {
            parts.push(file.clone());
        }
        if let Some(signature) = &self.signature {
            parts.push(format!("signed {signature}"));
        }
        parts.join(" · ")
    }
}

/// What a stop dialog stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopScope {
    /// The verified members of one application or job instance.
    Group,
    /// The leftovers of closed coding-agent sessions (`SES-08`).
    Leftovers,
    /// The hand end of one open coding-agent session (`SES-09`). `busy`:
    /// the session record does not say `idle`, so the session can have
    /// work in progress, and the dialog needs the explicit consent of the
    /// user before it sends a plan.
    EndSession {
        /// The record does not say `idle`.
        busy: bool,
    },
}

/// A stop of coding-agent session processes that the window asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStop {
    /// The leftovers of one closed set (`ses-KIND-closed`), or of each
    /// closed set (`None`, "Stop all leftovers").
    Leftovers {
        /// The closed set, or `None` for each one.
        session: Option<String>,
    },
    /// The hand end of one open session.
    End {
        /// The session identity `ses-KIND-PID-START`.
        session: String,
        /// The title of its card, for the dialog.
        title: String,
    },
}

impl SessionStop {
    /// The key of the stop dialog and of the state of its control.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Leftovers {
                session: Some(session),
            } => format!("leftovers:{session}"),
            Self::Leftovers { session: None } => "leftovers:all".to_owned(),
            Self::End { session, .. } => format!("end:{session}"),
        }
    }

    /// The object of the dialog, for its title and its buttons.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Leftovers { session: None } => "all leftovers".to_owned(),
            Self::Leftovers { .. } => "the leftovers".to_owned(),
            Self::End { title, .. } => format!("the session {title}"),
        }
    }
}

/// The two stop plans of one application group, made from one process
/// reading, and the processes that they bind. Nothing is recorded until
/// the user confirms one plan.
#[derive(Debug, Clone)]
pub struct StopProposal {
    /// The instance identity of the group.
    pub instance: String,
    /// The name of the group.
    pub name: String,
    /// The processes of the plans: exactly the members that the sealed
    /// plans bind, in the order of the plans.
    pub targets: Vec<StopTarget>,
    /// The wall-clock time at which the plans expire.
    pub expires_at: SystemTime,
    /// The quit plan: a request to exit. `None` for a fixture.
    pub quit: Option<Arc<Plan>>,
    /// The force-quit plan. `None` for a fixture.
    pub force: Option<Arc<Plan>>,
    /// What the plans stop.
    pub scope: StopScope,
    /// One sentence for each process of the selection that the plans do
    /// not bind, with its reason, and for the leftovers that need a later
    /// plan. For a group with [`GroupMembership::Bundle`], one sentence
    /// for each attributed member outside the bundle.
    pub notes: Vec<String>,
    /// The members that the plans of a group bind: the application process
    /// and its bundle helpers, or also the attributed members outside the
    /// bundle. [`GroupMembership::Bundle`] for a stop of session processes.
    pub membership: GroupMembership,
    /// The number of processes of the reading that macOS attributes to the
    /// application from outside its bundle: the members that only
    /// [`GroupMembership::Attributed`] binds. 0 for a managed job and for a
    /// stop of session processes.
    pub outside: usize,
}

impl StopProposal {
    /// Whether the plans expired at `now`.
    #[must_use]
    pub fn expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }
}

/// The stop plans of the dialog that is open.
#[derive(Debug, Clone)]
pub enum Proposal {
    /// The client reads the processes and makes the plans.
    Preparing,
    /// The plans are ready for the confirmation.
    Ready(Arc<StopProposal>),
    /// No plan was made.
    Failed(ActionState),
}

/// Why an action cannot reach the agent. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// No process holds the coordinator lock.
    NoAgent,
    /// A client process holds the lock as a transient coordinator, not the
    /// agent.
    OtherCoordinator,
    /// The lock file cannot be read.
    AgentUnknown,
    /// The state directory has no journal.
    NoJournal,
    /// The state directory is not known.
    NoStateDirectory,
    /// `HOME` is not the home directory of the account record.
    Home(String),
    /// A clock of the host gave no value.
    Clock,
}

impl Unavailable {
    /// One sentence that names the cause and what the user can do.
    #[must_use]
    pub fn sentence(&self) -> String {
        match self {
            Self::NoAgent => "No agent holds the coordinator lock, so no process can decide the request (agent_not_running). This window does not act in place of the agent. Open Automation to install or repair the agent.".to_owned(),
            Self::OtherCoordinator => "A command-line client holds the coordinator lock, not the agent. Wait for the command to end, then try again.".to_owned(),
            Self::AgentUnknown => "The coordinator lock cannot be read, so it is not known whether the agent runs.".to_owned(),
            Self::NoJournal => "The state directory has no operation journal, so no agent runs on it. The window does not make one.".to_owned(),
            Self::NoStateDirectory => "The state directory is not known.".to_owned(),
            Self::Home(reason) => format!("{reason}. The window changes nothing in this state."),
            Self::Clock => "A clock of this host gave no value.".to_owned(),
        }
    }
}

/// The path on which a pause, a resume, or an enable or disable of a guard
/// reached the authority record. The window reads the coordinator lock just
/// before the write, so an agent that starts or stops in between can make
/// the sentence name the wrong reader; the write itself does not depend on
/// it. The client writes the record with the
/// same compare-and-set as the CLI on each path; the path tells the user
/// which process reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityPath {
    /// The agent holds the coordinator lock. It reads the record at its
    /// next tick.
    Agent,
    /// No process holds the coordinator lock. The window wrote the record
    /// directly, as the CLI does.
    NoAgent,
    /// A command-line client holds the lock as a transient coordinator,
    /// which evaluates no guard.
    OtherCoordinator,
    /// The lock file cannot be read, so it is not known whether the agent
    /// runs.
    Unknown,
}

impl AuthorityPath {
    /// One sentence that names the path and which process reads the
    /// record.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::Agent => {
                "Path: the agent holds the coordinator lock and reads the record at its next tick."
            }
            Self::NoAgent => {
                "Path: no agent runs, so the window wrote the record directly, as the command-line client does. An agent reads it when it starts."
            }
            Self::OtherCoordinator => {
                "Path: a command-line client holds the coordinator lock and evaluates no guard; the window wrote the record directly. An agent reads it when it starts."
            }
            Self::Unknown => {
                "Path: the coordinator lock cannot be read, so the window wrote the record directly. An agent that runs reads it at its next tick."
            }
        }
    }

    /// The accepted state `state` with the sentence of the path when the
    /// journal has a new record (`written`), or with the sentence that
    /// nothing was written when the record already had the requested state.
    /// A state that is not accepted does not change: nothing was written.
    #[must_use]
    pub fn annotate(self, state: ActionState, written: bool) -> ActionState {
        match state {
            ActionState::Accepted { detail } if written => ActionState::Accepted {
                detail: format!("{detail} {}", self.sentence()),
            },
            ActionState::Accepted { detail } => ActionState::Accepted {
                detail: format!("{detail} {NOTHING_WRITTEN}"),
            },
            other => other,
        }
    }
}

/// The most reads of the outcome of one cleanup operation that gave
/// nothing: the state line then stays the one of the final record.
pub const OUTCOME_READS: u8 = 3;

/// The sentence of an authority change that needed no write.
pub const NOTHING_WRITTEN: &str =
    "Nothing was written: the authority record already had this state.";

/// The state of a control after an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionState {
    /// The request was sent, and no answer came yet.
    Pending,
    /// The journal has the change, or the agent accepted the request.
    Accepted {
        /// What is now true.
        detail: String,
    },
    /// The plan of a stop is recorded and its request is in the queue, and
    /// the agent did not admit it yet. The window reads the request again
    /// at each poll until it has a result or `until` passes.
    AwaitingAdmission {
        /// The identity of the queued request.
        request: String,
        /// When the request was sent, on the monotonic clock of this
        /// process, so that a change of the wall clock does not end the
        /// wait.
        since: Instant,
        /// When the window stops to follow the request: a short time after
        /// the plan expires, when the agent can only refuse it. `Instant`
        /// does not advance while the host sleeps, but the plan clock does,
        /// so after a sleep the window follows the request longer than
        /// needed; it never stops early.
        until: Instant,
    },
    /// The agent admitted the stop. The exit is not confirmed.
    WaitingForExit {
        /// The operation of the stop.
        operation: String,
        /// When the window read the admission, on the monotonic clock of
        /// this process.
        since: Instant,
    },
    /// The agent admitted a cleanup plan. Its result is not read yet.
    Running {
        /// The operation of the cleanup.
        operation: String,
        /// When the window read the admission, on the monotonic clock of
        /// this process.
        since: Instant,
    },
    /// The cleanup operation has its final record.
    Finished {
        /// The operation of the cleanup.
        operation: String,
        /// The phase of its final record.
        phase: OperationPhase,
        /// The operation-state name of its final record in the journal.
        state: String,
        /// The removal that the executor verified and the observed
        /// capacity change, once the window read them.
        outcome: Option<Box<cleanup::CleanupOutcome>>,
        /// The reads of the outcome that gave nothing. The window stops to
        /// read after [`OUTCOME_READS`].
        reads: u8,
    },
    /// The window did not read the final record of the cleanup operation in
    /// time. The operation can still end; History shows it.
    ResultNotRead {
        /// The operation of the cleanup.
        operation: String,
    },
    /// The stop operation has its final record.
    Settled {
        /// The operation of the stop.
        operation: String,
        /// The phase of its final record.
        phase: OperationPhase,
        /// The operation-state name of its final record in the journal, for
        /// example "Incomplete". Two states can have one phase.
        state: String,
    },
    /// The window did not read the final record of the stop operation in
    /// time. The operation can still end; History shows it.
    ExitNotConfirmed {
        /// The operation of the stop.
        operation: String,
    },
    /// The request is in the queue and the window read no answer: the wait
    /// ended, the coordinator stopped, or the read of the queue failed. The
    /// agent can decide the request later.
    Queued,
    /// The window read no admission of a stop before its plan expired and
    /// the grace after it ended. The agent refuses an expired plan. An
    /// answer to `request` that arrives later replaces this state.
    NotAdmitted {
        /// The identity of the queued request.
        request: String,
    },
    /// The request was refused. Nothing changed.
    Refused {
        /// The error code.
        code: String,
        /// One sentence.
        reason: String,
    },
    /// The request did not reach the agent. Nothing was written.
    Unavailable(Unavailable),
}

impl ActionState {
    /// A refusal with the sentence of its code.
    #[must_use]
    pub fn refused(code: &str) -> Self {
        Self::Refused {
            code: code.to_owned(),
            reason: reason_of(code).to_owned(),
        }
    }

    /// Whether an answer is not there yet, so the control takes no second
    /// request.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Pending
                | Self::AwaitingAdmission { .. }
                | Self::WaitingForExit { .. }
                | Self::Running { .. }
        )
    }

    /// The text, tone, and icon of the state pill. A state has two
    /// signals: the tone and the text.
    #[must_use]
    pub fn pill(&self) -> (&'static str, Tone, IconName) {
        match self {
            Self::Pending => ("Sent", Tone::Brand, IconName::Loader),
            Self::Accepted { .. } => ("Accepted", Tone::Positive, IconName::CircleCheck),
            Self::AwaitingAdmission { .. } => {
                ("Waiting for admission", Tone::Brand, IconName::Loader)
            }
            Self::WaitingForExit { .. } => ("Waiting for exit", Tone::Brand, IconName::Loader),
            Self::Running { .. } => ("Running", Tone::Brand, IconName::Loader),
            Self::Finished { phase, state, .. } => match phase {
                OperationPhase::Completed => ("Completed", Tone::Positive, IconName::CircleCheck),
                OperationPhase::Partial if state == "Incomplete" => {
                    ("Incomplete", Tone::Warning, IconName::TriangleAlert)
                }
                OperationPhase::Partial => ("Partial", Tone::Warning, IconName::TriangleAlert),
                OperationPhase::NoAction => ("No action", Tone::Neutral, IconName::Minus),
                OperationPhase::Failed => ("Failed", Tone::Negative, IconName::CircleX),
                _ => ("Unknown outcome", Tone::Warning, IconName::Info),
            },
            Self::ResultNotRead { .. } => ("Result not read", Tone::Warning, IconName::Info),
            Self::Settled { phase, state, .. } => match phase {
                OperationPhase::Completed => ("Exited", Tone::Positive, IconName::CircleCheck),
                OperationPhase::Partial if state == "Incomplete" => {
                    ("Incomplete", Tone::Warning, IconName::TriangleAlert)
                }
                OperationPhase::Partial => ("Partial", Tone::Warning, IconName::TriangleAlert),
                OperationPhase::NoAction => ("No action", Tone::Neutral, IconName::Minus),
                OperationPhase::Failed => ("Failed", Tone::Negative, IconName::CircleX),
                _ => ("Unknown outcome", Tone::Warning, IconName::Info),
            },
            Self::ExitNotConfirmed { .. } => ("Exit not confirmed", Tone::Warning, IconName::Info),
            Self::Queued | Self::NotAdmitted { .. } => {
                ("Not answered", Tone::Warning, IconName::Info)
            }
            Self::Refused { .. } => ("Refused", Tone::Negative, IconName::CircleX),
            Self::Unavailable(_) => ("Unavailable", Tone::Neutral, IconName::Info),
        }
    }

    /// One sentence for the state line at `now`.
    #[must_use]
    pub fn sentence(&self, now: Instant) -> String {
        match self {
            Self::Pending => "The request is sent. The agent did not answer yet.".to_owned(),
            Self::Accepted { detail } => detail.clone(),
            Self::AwaitingAdmission { since, .. } => {
                let seconds: u64 = now.saturating_duration_since(*since).as_secs();
                format!(
                    "The plan is recorded and the request is in the queue. The agent did not admit it yet: {seconds} s. The window follows the request until 30 s after the plan expires."
                )
            }
            Self::WaitingForExit { operation, since } => {
                let seconds: u64 = now.saturating_duration_since(*since).as_secs();
                format!("The agent admitted operation {operation}. Waiting for exit: {seconds} s.")
            }
            Self::Running { operation, since } => {
                let seconds: u64 = now.saturating_duration_since(*since).as_secs();
                format!("The agent admitted operation {operation} and runs its steps: {seconds} s.")
            }
            Self::Finished {
                operation,
                phase,
                state,
                outcome,
                ..
            } => match (phase, outcome) {
                (_, Some(outcome)) => format!(
                    "Operation {operation} ended in the state {state}. {}",
                    outcome.sentence(*phase)
                ),
                (OperationPhase::Completed, None) => format!(
                    "Operation {operation} completed. History shows the effect of each target and the observed change of the volume."
                ),
                (_, None) => format!("Operation {operation} ended in the state {state}. See History."),
            },
            Self::Settled {
                operation,
                phase,
                state,
            } => match phase {
                OperationPhase::Completed => {
                    format!("Operation {operation} completed: the agent confirmed the exit.")
                }
                _ => format!("Operation {operation} ended in the state {state}. See History."),
            },
            Self::ExitNotConfirmed { operation } | Self::ResultNotRead { operation } => format!("The window did not read the final record of operation {operation} in 5 min. The operation can still end; History shows its state."),
            Self::Queued => "The request is in the queue, and the window read no answer from the agent. The agent can decide it later. See History.".to_owned(),
            Self::NotAdmitted { .. } => "The window read no admission before the plan expired. The agent refuses an expired plan; History shows an operation only if the agent admitted it. Prepare a new plan to stop the group.".to_owned(),
            Self::Refused { code, reason }
                if code == UNEXPECTED_COMPLETION || code == FENCE_NOT_WRITTEN =>
            {
                format!("{reason} ({code}).")
            }
            Self::Refused { code, reason } => format!("{reason} ({code}). Nothing changed."),
            Self::Unavailable(cause) => cause.sentence(),
        }
    }
}

/// The code of a completion of a different kind than the request. The
/// request reached the agent, so this refusal does not say that nothing
/// changed.
pub const UNEXPECTED_COMPLETION: &str = "unexpected_completion";

/// The code of a journal of a version that this build does not read. The
/// text names the command that sets the state directory aside
/// (`docs/INTERFACES.md` section 4).
pub const JOURNAL_VERSION_NOT_SUPPORTED: &str = "journal_version_not_supported";

/// The code of a cancel whose request is in the queue and whose stop fence
/// the journal did not take. The agent can still serve the request, so
/// this refusal does not say that nothing changed.
pub const FENCE_NOT_WRITTEN: &str = "stop_fence_not_written";

/// The sentence of an accepted cancel of an operation.
pub const CANCEL_ACCEPTED: &str = "The stop fence is recorded. The agent dispatches no further step. A call that was issued is not recalled, so the operation can end as Partial, Incomplete, or UnknownOutcome.";

/// The sentence of a cancel that the agent stopped only in its executor:
/// the journal did not take the stop fence.
pub const CANCEL_CURRENT_INSTANCE: &str = "The agent stopped the operation in its executor, but the journal did not take the stop fence. A restart of the agent before the operation settles does not keep the stop. A call that was issued is not recalled.";

/// The sentence of a cancel for which the window wrote the stop fence
/// itself, as the CLI does (owner decision of 2026-12-02).
#[must_use]
pub fn cancel_fence_sentence(cause: svalnir_agent::client::cancel::FenceCause) -> String {
    use svalnir_agent::client::cancel::{CANCEL_WAIT, FenceCause};

    let why: String = match cause {
        FenceCause::NotServed => format!(
            "The agent did not answer the cancel in {} s",
            CANCEL_WAIT.as_secs()
        ),
        FenceCause::Unreadable => {
            "The request queue could not be read after the cancel request was written".to_owned()
        }
        FenceCause::NotQueued => {
            "The cancel request was not queued: the queue is full, or the journal is at its size limit".to_owned()
        }
        FenceCause::Unexpected => {
            "The agent completed the cancel request with a result of a different kind".to_owned()
        }
    };
    let queue: &str = if cause.request_queued() {
        " The request stays in the queue, and the agent finds the fence when it serves it."
    } else {
        ""
    };
    format!(
        "{why}, so the window wrote the stop fence in the journal itself. The agent dispatches no further step after it reads the fence.{queue} A call that was issued is not recalled, so the operation can end as Partial, Incomplete, or UnknownOutcome."
    )
}

/// The sentence of an error code of the coordinator, of the authority
/// logic, or of this client.
#[must_use]
pub fn reason_of(code: &str) -> &'static str {
    match code {
        "plan_expired" => "The plan expired before the agent admitted it. Prepare a new plan",
        FENCE_NOT_WRITTEN => {
            "The window could not write the stop fence in the journal. The cancel request stays in the queue, and the agent can still serve it; History shows the operation"
        }
        "plan_not_found" => "The journal has no plan with this identity",
        "approval_mismatch" | "manual_approval_mismatch" => {
            "The approval does not agree with the stored plan"
        }
        "policy_revision_changed" | "policy_revision_mismatch" => {
            "The configuration revision changed after the plan was made. Prepare a new plan"
        }
        "no_active_policy_revision" => "No configuration revision is in effect",
        "policy_revision_source_not_usable" => {
            "The journal has no usable configuration text for the revision in effect"
        }
        "target_protected" => "A hard protection applies to a process of the group",
        "target_protection_unknown" => "The protection of a process of the group is not known",
        "target_not_eligible" => "The group is not a permitted target",
        "group_not_found" => "The group has no verified member now. Read the processes again",
        "lease_unavailable" => "A different operation uses the same process or root. Wait for it",
        "queue_full" => "The request queue of the journal is full",
        "reconciliation_pending" => "An earlier operation has an unknown effect",
        "wrong_principal" | "principal_mismatch" => "The record is of a different user",
        "operation_not_found" => "The journal has no operation with this identity",
        "operation_not_unknown_outcome" => "The operation is not in the state UnknownOutcome",
        "authority_record_changed" => {
            "A different process changed the authority record at the same time. Read the state again"
        }
        "revision_conflict" => "The revision in effect is not the revision that was shown",
        "reviewed_revision_required" => "The request does not name the reviewed revision",
        "observe_profile" => "The profile of the revision in effect permits no intervention",
        "guard_not_requested" => "The revision in effect does not request this guard",
        "acceptance_mismatch" => {
            "The action classes do not agree with the revision in effect. Read the state again"
        }
        "disable_refused" | "rearm_refused" => "The request was refused",
        "invalid_duration" => "The pause duration is not usable",
        "journal_busy" => "A different process holds the journal. Try again",
        "journal_full" => "The operation journal has no space for new work",
        "journal_conflict" => "The journal has a different request with this identity",
        "identity_unavailable" => "An identity of the request cannot be made",
        "plan_not_buildable" => "The plan cannot be made",
        "rule_mode_not_validated" => {
            "This rule is in the lifecycle state proposed. No validation is recorded for a manual plan under it, so this build makes no plan, and the agent admits none"
        }
        "clear_not_included" => {
            "This plan clears cache data of the producer, also data that a project uses now. Check the consent to plan it"
        }
        "unknown_rule" => "This build has no rule with this identity",
        "owner_operation_not_available" => "The rule has no owner command in this build",
        "rule_registry_unavailable" => "The rule registry of this build is not usable",
        "owner_scope_unavailable" => {
            "The rule has no scope root that a plan can bind. The inspection shows why"
        }
        "no_search_roots" => {
            "The rule has no search root. Set `[cleanup.projects].search_roots`, or let mise record a project"
        }
        "home_directory_unavailable" => "The home directory of this user is not known",
        "discovery_not_complete" => {
            "The discovery of the rule did not end, so no plan was made from a part of it"
        }
        "journal_unavailable" => "The operation journal cannot be opened",
        JOURNAL_VERSION_NOT_SUPPORTED => {
            "The operation journal is of a different version of Svalnir, which this build does not read or change. Run `svalnir state set-aside` to set the state directory aside"
        }
        "process_reading_unavailable" => "The processes of this user cannot be read",
        "process_not_found" => "The reading has no process with this process ID now",
        "session_not_closed" => {
            "The session is open or its state is not known. Only the leftovers of a closed session are stopped"
        }
        "no_leftover" => {
            "The new reading has no leftover of the selection. Read the sessions again"
        }
        "session_not_open" => "The session is not open",
        "session_not_found" => {
            "The new reading has no open session of this identity: its agent exited. Read the sessions again"
        }
        "session_busy" => {
            "The session can have work in progress, and the end was not confirmed for it"
        }
        "session_agent_not_target" => {
            "The agent of the session is not a target, so no plan ends the session"
        }
        "session_too_large" => {
            "The selection has more processes than one plan binds in the lifetime of a manual plan"
        }
        UNEXPECTED_COMPLETION => {
            "The agent answered with a result of a different kind, so its effect is not known here. See History"
        }
        "authority_record_not_readable" => "The authority record cannot be read",
        "state_directory_not_writable" => "The state directory cannot be created",
        "state_directory_not_private" => {
            "The state directory is a symbolic link, has a different owner, or permits access to the group or to other users. Make it a directory of this user with mode 0700"
        }
        _ => "The agent refused the request",
    }
}

/// The time after the expiry of a stop plan for which the window follows
/// its request: the agent then refuses the plan, and its answer can need a
/// step of the agent to arrive.
pub const ADMISSION_GRACE: Duration = Duration::from_secs(30);

/// The path from the client to the agent. Each method can block; the
/// model calls them only from a background thread.
pub trait ActionPort: Send + Sync + Debug {
    /// Sends `action` and waits for the answer.
    fn submit(&self, action: &Action) -> ActionState;

    /// Reads the processes of the instance `instance` and makes its quit
    /// and force-quit plans with the members of `membership`, as
    /// `processes stop --group` does with or without
    /// `--include-attributed`. Nothing is recorded.
    ///
    /// # Errors
    ///
    /// Returns the state of a refusal or of an unavailable agent.
    fn prepare_stop(
        &self,
        instance: &str,
        name: &str,
        membership: GroupMembership,
    ) -> Result<StopProposal, ActionState>;

    /// Makes the two stop plans of a stop of coding-agent session processes
    /// from one process reading and one session report, with the functions
    /// that `processes stop` uses: the leftovers of closed sessions, or the
    /// agent and the attached processes of one open session. Nothing is
    /// recorded.
    ///
    /// # Errors
    ///
    /// Returns the state of a refusal or of an unavailable agent.
    fn prepare_session_stop(&self, stop: &SessionStop) -> Result<StopProposal, ActionState> {
        let _ = stop;
        Err(ActionState::refused("plan_not_buildable"))
    }

    /// Reads the detail of one process or of one group on request: its
    /// executables, their hard protection, and the configured protections
    /// that cover them (`GUI-01`). Nothing is written.
    ///
    /// # Errors
    ///
    /// Returns the state when no detail can be read.
    fn process_detail(
        &self,
        subject: &detail::DetailSubject,
    ) -> Result<detail::ProcessDetail, ActionState> {
        let _ = subject;
        Err(ActionState::refused("process_reading_unavailable"))
    }

    /// Reads the command line of the process generation `pid` with the
    /// start time `start_time` now (`GUI-09`). The value is shown only.
    fn command_line(&self, pid: i32, start_time: u64) -> detail::CommandLineState {
        let _ = (pid, start_time);
        detail::CommandLineState::Unavailable("This source reads no command line.".to_owned())
    }

    /// The phase and the operation-state name of the operation
    /// `operation`, when the journal has it.
    fn operation_state(&self, operation: &str) -> Option<(OperationPhase, String)>;

    /// The path exclusions of the configuration in effect, with their
    /// measured sizes. Read-only; `cancel` stops the measurement.
    ///
    /// # Errors
    ///
    /// Returns the reason when no configuration can be read.
    fn exclusions(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Vec<svalnir_agent::client::cleanup::exclusions::ExclusionRow>, String>;

    /// The removal that the executor verified and the observed capacity
    /// change of the cleanup operation `operation`, when the journal has
    /// its final record.
    fn cleanup_outcome(&self, operation: &str) -> Option<cleanup::CleanupOutcome>;

    /// The targets with a verified removal and the targets of the cleanup
    /// operation `operation` from the target results that the journal has
    /// now, also while it runs. `None` when it cannot be read.
    fn cleanup_progress(&self, operation: &str) -> Option<(usize, usize)> {
        let _ = operation;
        None
    }

    /// The state of a stop whose request `request` waits for admission:
    /// `WaitingForExit` when the agent admitted the plan, or the refusal.
    /// `None` while the request has no completion or cannot be read now.
    fn admission_state(&self, request: &str) -> Option<ActionState>;

    /// Inspects each cleanup rule of this build. Read-only: it makes no plan
    /// and removes nothing. The inspection stops at its next check when
    /// `cancel` is set, and then gives an error, not a partial snapshot.
    ///
    /// # Errors
    ///
    /// Returns the reason when no rule can be inspected or when `cancel`
    /// stopped the inspection.
    fn inspect_rules(&self, cancel: &CancellationToken) -> Result<CleanupSnapshot, String>;

    /// Makes the sealed plan of `request`. Nothing is recorded.
    ///
    /// # Errors
    ///
    /// Returns the state of a refusal or of an unavailable agent.
    fn prepare_cleanup(&self, request: &CleanupRequest) -> Result<CleanupProposal, ActionState>;

    /// Counts what a deletion of the history before `before` removes, as
    /// `history prune` does first. Nothing is deleted.
    ///
    /// # Errors
    ///
    /// Returns the state of a refusal or of an unavailable state directory.
    fn prune_count(
        &self,
        before: svalnir_core::time::WallTime,
    ) -> Result<svalnir_agent::client::history::HistoryPrune, ActionState>;
}

/// The question of the deletion of the history, the same as the question
/// of `history prune`.
pub const PRUNE_QUESTION: &str = "Delete these records? They cannot be restored.";

/// The lines of the count of a deletion of the history, for the
/// confirmation: each kind of record that goes, and what stays.
#[must_use]
pub fn prune_lines(count: &svalnir_agent::client::history::HistoryPrune) -> Vec<String> {
    vec![
        format!("Settled operations: {}", count.operations),
        format!("Plans of rejections: {}", count.rejected_plans),
        format!("Plans that were not applied: {}", count.unused_plans),
        format!("Completed requests: {}", count.requests),
        format!("Usage rows of closed incidents: {}", count.incident_usage),
        format!("Metric samples: {}", count.metric_samples),
        format!(
            "Kept: each operation that is not settled, and the usage rows of {} open {}.",
            count.open_incidents,
            if count.open_incidents == 1 {
                "incident"
            } else {
                "incidents"
            }
        ),
    ]
}

/// The state line of a deletion of the history.
#[must_use]
pub fn prune_detail(deleted: &svalnir_agent::client::history::HistoryPrune) -> String {
    let plans: u64 = deleted.rejected_plans.saturating_add(deleted.unused_plans);
    format!(
        "Deleted {} settled {}, {} {}, {} {}, and {} metric {}.",
        deleted.operations,
        if deleted.operations == 1 {
            "operation"
        } else {
            "operations"
        },
        plans,
        if plans == 1 { "plan" } else { "plans" },
        deleted.requests,
        if deleted.requests == 1 {
            "request"
        } else {
            "requests"
        },
        deleted.metric_samples,
        if deleted.metric_samples == 1 {
            "sample"
        } else {
            "samples"
        },
    )
}

/// The states of the controls, and the stop plans of the open dialog.
#[derive(Debug, Default)]
pub struct ActionBook {
    states: HashMap<Slot, ActionState>,
    /// The name of the last action of each slot ([`Action::verb`]). Two
    /// actions can share one slot, for example a pause and a resume.
    verbs: HashMap<Slot, &'static str>,
    /// The stop dialog: the instance and its plans.
    pub stop: Option<(String, Proposal)>,
    /// The number of the latest preparation of stop plans. A result of an
    /// earlier preparation is not kept.
    stop_request: u64,
    /// The explicit consent of the user to end a session that can have
    /// work in progress (`SES-09`). Each new stop dialog starts with no
    /// consent.
    pub busy_consent: bool,
    /// The membership of the plans of the open stop dialog of a group.
    /// Each new stop dialog starts with [`GroupMembership::Bundle`]; only
    /// the toggle of the dialog includes the attributed members.
    pub stop_membership: GroupMembership,
}

impl ActionBook {
    /// The state of the last action of `slot`.
    #[must_use]
    pub fn state(&self, slot: &Slot) -> Option<&ActionState> {
        self.states.get(slot)
    }

    /// Records the state of `slot`.
    pub fn set(&mut self, slot: Slot, state: ActionState) {
        self.states.insert(slot, state);
    }

    /// Records that `action` is the last action of its slot, with the state
    /// `state`.
    pub fn start(&mut self, action: &Action, state: ActionState) {
        let slot: Slot = action.slot();
        self.verbs.insert(slot.clone(), action.verb());
        self.states.insert(slot, state);
    }

    /// The name of the last action of `slot`, for example "Resume".
    #[must_use]
    pub fn verb(&self, slot: &Slot) -> Option<&'static str> {
        self.verbs.get(slot).copied()
    }

    /// Opens the stop dialog of `instance` with plans that are being made,
    /// and gives the number of this preparation. Gives `None` and changes
    /// nothing while a stop dialog is open: the window has at most one stop
    /// confirmation, so a second press of a stop control opens no second
    /// dialog.
    pub fn open_stop(&mut self, instance: &str) -> Option<u64> {
        if self.stop.is_some() {
            return None;
        }
        self.stop_request = self.stop_request.wrapping_add(1);
        self.stop = Some((instance.to_owned(), Proposal::Preparing));
        self.busy_consent = false;
        self.stop_membership = GroupMembership::Bundle;
        Some(self.stop_request)
    }

    /// Changes the membership of the open stop dialog of `instance` and
    /// gives the number of the preparation of its new plans: the plans that
    /// the dialog showed are not kept, so the plans that the dialog sends
    /// are the plans that it shows. Gives `None` and changes nothing when
    /// no stop dialog of `instance` is open, or when its membership is
    /// already `membership`.
    pub fn set_stop_membership(
        &mut self,
        instance: &str,
        membership: GroupMembership,
    ) -> Option<u64> {
        if self.stop_membership == membership || self.stop_open() != Some(instance) {
            return None;
        }
        let request: u64 = self.renew_stop(instance)?;
        self.stop_membership = membership;
        Some(request)
    }

    /// Makes new plans in the open stop dialog of `instance`, and gives the
    /// number of this preparation. Gives `None` when no stop dialog of
    /// `instance` is open.
    pub fn renew_stop(&mut self, instance: &str) -> Option<u64> {
        match &mut self.stop {
            Some((open, proposal)) if open == instance => {
                *proposal = Proposal::Preparing;
                self.busy_consent = false;
                self.stop_request = self.stop_request.wrapping_add(1);
                Some(self.stop_request)
            }
            _ => None,
        }
    }

    /// The group whose stop dialog is open.
    #[must_use]
    pub fn stop_open(&self) -> Option<&str> {
        self.stop.as_ref().map(|(instance, _)| instance.as_str())
    }

    /// Records the plans of the preparation `request`. Returns `false` and
    /// keeps nothing when the dialog closed or a later preparation started.
    pub fn finish_stop(&mut self, request: u64, proposal: Proposal) -> bool {
        if request != self.stop_request {
            return false;
        }
        match &mut self.stop {
            Some((_, open)) => {
                *open = proposal;
                true
            }
            None => false,
        }
    }

    /// Closes the stop dialog. A preparation that runs keeps no result.
    pub fn close_stop(&mut self) {
        self.stop_request = self.stop_request.wrapping_add(1);
        self.stop = None;
    }

    /// Ends each wait for an exit that started more than `limit` before
    /// `now` as [`ActionState::ExitNotConfirmed`], and each wait for an
    /// admission after its `until` as [`ActionState::NotAdmitted`]. Both
    /// times are on the monotonic clock. Returns `true` when a state
    /// changed.
    pub fn end_long_waits(&mut self, now: Instant, limit: Duration) -> bool {
        let mut changed: bool = false;
        for state in self.states.values_mut() {
            match state {
                ActionState::WaitingForExit { operation, since }
                    if now.saturating_duration_since(*since) > limit =>
                {
                    *state = ActionState::ExitNotConfirmed {
                        operation: operation.clone(),
                    };
                    changed = true;
                }
                ActionState::Running { operation, since }
                    if now.saturating_duration_since(*since) > limit =>
                {
                    *state = ActionState::ResultNotRead {
                        operation: operation.clone(),
                    };
                    changed = true;
                }
                ActionState::AwaitingAdmission { request, until, .. } if now > *until => {
                    *state = ActionState::NotAdmitted {
                        request: request.clone(),
                    };
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    /// The stops that wait for admission: the slot and the request.
    #[must_use]
    pub fn admissions(&self) -> Vec<(Slot, String)> {
        self.states
            .iter()
            .filter_map(|(slot, state)| match state {
                ActionState::AwaitingAdmission { request, .. } => {
                    Some((slot.clone(), request.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Records the answer to the request `request` of a stop that waits for
    /// admission. A slot that no longer waits for this request keeps its
    /// state, and a state that is still a wait for admission changes
    /// nothing. A slot whose wait for this request ended as
    /// [`ActionState::NotAdmitted`] takes the answer: the read can start
    /// before the end of the wait and arrive after it.
    pub fn admit(&mut self, slot: &Slot, request: &str, state: ActionState) {
        if matches!(state, ActionState::AwaitingAdmission { .. }) {
            return;
        }
        // The admission of a cleanup plan starts its operation; no process
        // exits.
        let state: ActionState = match (slot, state) {
            (Slot::Cleanup(_), ActionState::WaitingForExit { operation, since }) => {
                ActionState::Running { operation, since }
            }
            (_, state) => state,
        };
        if let Some(current) = self.states.get_mut(slot)
            && matches!(current, ActionState::AwaitingAdmission { request: waiting, .. }
                | ActionState::NotAdmitted { request: waiting } if waiting == request)
        {
            *current = state;
        }
    }

    /// Each control with the state of its last action.
    pub fn entries(&self) -> impl Iterator<Item = (&Slot, &ActionState)> {
        self.states.iter()
    }

    /// Whether `slot` waits for an answer.
    #[must_use]
    pub fn is_busy(&self, slot: &Slot) -> bool {
        self.states.get(slot).is_some_and(ActionState::is_busy)
    }

    /// The stops that wait for the exit: the slot and the operation.
    #[must_use]
    pub fn waiting(&self) -> Vec<(Slot, String)> {
        self.states
            .iter()
            .filter_map(|(slot, state)| match state {
                ActionState::WaitingForExit { operation, .. }
                | ActionState::Running { operation, .. } => Some((slot.clone(), operation.clone())),
                _ => None,
            })
            .collect()
    }

    /// The cleanup operations with a final record whose outcome the window
    /// did not read yet: the slot and the operation.
    #[must_use]
    pub fn outcomes_to_read(&self) -> Vec<(Slot, String)> {
        self.states
            .iter()
            .filter_map(|(slot, state)| match state {
                ActionState::Finished {
                    operation,
                    outcome,
                    reads,
                    ..
                } if outcome.as_deref().map_or(*reads < OUTCOME_READS, |value| {
                    value.awaiting_capacity() && *reads < 8
                }) =>
                {
                    Some((slot.clone(), operation.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Records the outcome of the cleanup operation `operation`, whose
    /// final record the slot has. Another state changes nothing.
    pub fn record_outcome(&mut self, slot: &Slot, operation: &str, read: cleanup::CleanupOutcome) {
        if let Some(ActionState::Finished {
            operation: finished,
            outcome,
            reads,
            ..
        }) = self.states.get_mut(slot)
            && finished == operation
        {
            *reads = reads.saturating_add(1);
            *outcome = Some(Box::new(read));
        }
    }

    /// Records that a read of the outcome of `operation` gave nothing, so
    /// the window reads it at most [`OUTCOME_READS`] times.
    pub fn outcome_not_read(&mut self, slot: &Slot, operation: &str) {
        if let Some(ActionState::Finished {
            operation: finished,
            reads,
            ..
        }) = self.states.get_mut(slot)
            && finished == operation
        {
            *reads = reads.saturating_add(1);
        }
    }

    /// Records the phase and the operation-state name `state` of a stop
    /// operation that waits for the exit. A phase that is not final changes
    /// nothing.
    pub fn settle(&mut self, slot: &Slot, operation: &str, phase: OperationPhase, state: &str) {
        if matches!(phase, OperationPhase::Pending | OperationPhase::Running) {
            return;
        }
        let Some(current) = self.states.get_mut(slot) else {
            return;
        };
        match current {
            ActionState::WaitingForExit {
                operation: waiting, ..
            } if waiting == operation => {
                *current = ActionState::Settled {
                    operation: operation.to_owned(),
                    phase,
                    state: state.to_owned(),
                };
            }
            ActionState::Running {
                operation: waiting, ..
            } if waiting == operation => {
                *current = ActionState::Finished {
                    operation: operation.to_owned(),
                    phase,
                    state: state.to_owned(),
                    outcome: None,
                    reads: 0,
                };
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(expires_at: SystemTime) -> Arc<StopProposal> {
        Arc::new(StopProposal {
            scope: StopScope::Group,
            notes: Vec::new(),
            membership: GroupMembership::Bundle,
            outside: 0,
            instance: "app-1".to_owned(),
            name: "Editor".to_owned(),
            targets: vec![StopTarget {
                pid: 10,
                name: "Editor".to_owned(),
                start_time: 1_794_830_400_250_000,
                uid: 501,
                executable: None,
                file: None,
                signature: None,
            }],
            expires_at,
            quit: None,
            force: None,
        })
    }

    #[test]
    fn each_action_has_its_control() {
        assert_eq!(Action::Resume.slot(), Slot::Pause);
        assert_eq!(Action::Pause { duration: None }.slot(), Slot::Pause);
        assert_eq!(
            Action::Disable {
                policy: PolicyId::DiskGuard
            }
            .slot(),
            Slot::Guard(PolicyId::DiskGuard)
        );
        assert_eq!(
            Action::Acknowledge {
                operation: "op".to_owned()
            }
            .slot(),
            Slot::Operation("op".to_owned())
        );
        let stop = Action::Stop {
            proposal: proposal(SystemTime::UNIX_EPOCH),
            force: true,
        };
        assert_eq!(stop.slot(), Slot::Stop("app-1".to_owned()));
        assert_eq!(stop.verb(), "Force quit");
    }

    #[test]
    fn a_refusal_names_its_code_and_says_that_nothing_changed() {
        let state = ActionState::refused("plan_expired");
        let (text, tone, _) = state.pill();
        assert_eq!((text, tone), ("Refused", Tone::Negative));
        let sentence = state.sentence(Instant::now());
        assert!(sentence.contains("(plan_expired)"), "{sentence}");
        assert!(sentence.ends_with("Nothing changed."), "{sentence}");
        assert_eq!(
            reason_of("an_unknown_code"),
            "The agent refused the request"
        );
    }

    #[test]
    fn no_agent_names_the_cause_and_is_not_a_refusal() {
        let state = ActionState::Unavailable(Unavailable::NoAgent);
        assert_eq!(state.pill().0, "Unavailable");
        assert!(
            state
                .sentence(Instant::now())
                .contains("No agent holds the coordinator lock")
        );
        assert!(!state.is_busy());
    }

    #[test]
    fn a_stop_is_done_only_after_the_exit() {
        let since = Instant::now();
        let mut book = ActionBook::default();
        let slot = Slot::Stop("app-1".to_owned());
        book.set(
            slot.clone(),
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since,
            },
        );
        assert!(book.is_busy(&slot));
        let text = book
            .state(&slot)
            .map(|state| state.sentence(since + Duration::from_secs(4)));
        assert_eq!(
            text.as_deref(),
            Some("The agent admitted operation op-1. Waiting for exit: 4 s.")
        );
        assert_eq!(book.waiting(), vec![(slot.clone(), "op-1".to_owned())]);
        // A phase that is not final changes nothing.
        book.settle(&slot, "op-1", OperationPhase::Running, "Running");
        assert!(book.is_busy(&slot));
        // A different operation changes nothing.
        book.settle(&slot, "op-2", OperationPhase::Completed, "Completed");
        assert!(book.is_busy(&slot));
        book.settle(&slot, "op-1", OperationPhase::Completed, "Completed");
        assert_eq!(
            book.state(&slot).map(|state| state.pill().0),
            Some("Exited")
        );
        assert_eq!(book.waiting(), Vec::new());
    }

    #[test]
    fn only_the_latest_preparation_of_an_open_dialog_is_kept() {
        let mut book = ActionBook::default();
        let first = book.open_stop("app-1").unwrap_or_else(|| panic!("open"));
        // The user asks for new plans while the first preparation runs.
        let second = book.renew_stop("app-1").unwrap_or_else(|| panic!("renew"));
        let late = Proposal::Ready(proposal(SystemTime::UNIX_EPOCH));
        assert!(!book.finish_stop(first, late));
        assert!(matches!(book.stop, Some((_, Proposal::Preparing))));
        assert!(book.finish_stop(
            second,
            Proposal::Failed(ActionState::refused("group_not_found"))
        ));
        // A dialog that closed and opened again keeps no earlier result.
        let third = book.renew_stop("app-1").unwrap_or_else(|| panic!("renew"));
        book.close_stop();
        let fourth = book.open_stop("app-1").unwrap_or_else(|| panic!("open"));
        assert!(!book.finish_stop(third, Proposal::Preparing));
        assert!(book.finish_stop(fourth, Proposal::Preparing));
        book.close_stop();
        assert!(!book.finish_stop(fourth, Proposal::Preparing));
        assert!(book.stop.is_none());
    }

    #[test]
    fn a_long_wait_for_the_exit_ends_and_frees_the_control() {
        let since = Instant::now();
        let mut book = ActionBook::default();
        let slot = Slot::Stop("app-1".to_owned());
        book.set(
            slot.clone(),
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since,
            },
        );
        let limit = Duration::from_secs(300);
        assert!(!book.end_long_waits(since + limit, limit));
        assert!(book.is_busy(&slot));
        assert!(book.end_long_waits(since + limit + Duration::from_secs(1), limit));
        assert!(!book.is_busy(&slot));
        let state = book.state(&slot).cloned();
        assert_eq!(
            state.as_ref().map(|state| state.pill().0),
            Some("Exit not confirmed")
        );
        assert_eq!(book.waiting(), Vec::new());
    }

    #[test]
    fn a_stop_that_waits_for_admission_is_followed_until_its_bound() {
        let since: Instant = Instant::now();
        let until: Instant = since + Duration::from_secs(330);
        let slot = Slot::Stop("app-1".to_owned());
        let mut book = ActionBook::default();
        let waiting = ActionState::AwaitingAdmission {
            request: "req-1".to_owned(),
            since,
            until,
        };
        book.set(slot.clone(), waiting.clone());
        assert!(book.is_busy(&slot));
        assert_eq!(waiting.pill().0, "Waiting for admission");
        assert_eq!(book.admissions(), vec![(slot.clone(), "req-1".to_owned())]);
        // An answer to a different request changes nothing.
        book.admit(&slot, "req-0", ActionState::refused("plan_expired"));
        assert_eq!(book.state(&slot), Some(&waiting));
        // The bound has not passed: the wait goes on.
        assert!(!book.end_long_waits(until, Duration::from_secs(300)));
        // The admission gives the wait for the exit.
        book.admit(
            &slot,
            "req-1",
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since: until,
            },
        );
        assert_eq!(book.admissions(), Vec::new());
        assert_eq!(book.waiting(), vec![(slot.clone(), "op-1".to_owned())]);
        // With no answer, the wait ends after the bound as "not answered",
        // and the control takes a new request.
        book.set(slot.clone(), waiting);
        assert!(book.end_long_waits(until + Duration::from_secs(1), Duration::from_secs(300)));
        let not_admitted = ActionState::NotAdmitted {
            request: "req-1".to_owned(),
        };
        assert_eq!(book.state(&slot), Some(&not_admitted));
        assert_eq!(not_admitted.pill().0, "Not answered");
        assert!(!book.is_busy(&slot));
    }

    /// The last read of a request can start before the end of the wait and
    /// arrive after it. Its answer replaces "not answered"; an answer to a
    /// different request does not.
    #[test]
    fn a_late_admission_replaces_not_admitted() {
        let since: Instant = Instant::now();
        let until: Instant = since + Duration::from_secs(330);
        let slot = Slot::Stop("app-1".to_owned());
        let mut book = ActionBook::default();
        book.set(
            slot.clone(),
            ActionState::AwaitingAdmission {
                request: "req-1".to_owned(),
                since,
                until,
            },
        );
        assert!(book.end_long_waits(until + Duration::from_secs(1), Duration::from_secs(300)));
        book.admit(&slot, "req-0", ActionState::refused("plan_expired"));
        assert!(matches!(
            book.state(&slot),
            Some(ActionState::NotAdmitted { .. })
        ));
        book.admit(
            &slot,
            "req-1",
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since: until,
            },
        );
        assert_eq!(book.waiting(), vec![(slot.clone(), "op-1".to_owned())]);
    }

    #[test]
    fn an_unexpected_completion_does_not_say_that_nothing_changed() {
        let sentence = ActionState::refused(UNEXPECTED_COMPLETION).sentence(Instant::now());
        assert!(!sentence.contains("Nothing changed"), "{sentence}");
        assert!(sentence.ends_with("(unexpected_completion)."), "{sentence}");
    }

    /// D-15 of host run 4: a second press of "Stop…" while the confirmation
    /// was open opened a second confirmation of the same group.
    #[test]
    fn the_window_has_at_most_one_stop_confirmation() {
        let mut book = ActionBook::default();
        let first = book.open_stop("app-1").unwrap_or_else(|| panic!("open"));
        assert_eq!(book.open_stop("app-1"), None);
        assert_eq!(book.open_stop("app-2"), None);
        assert_eq!(book.stop_open(), Some("app-1"));
        // New plans in the open dialog replace the earlier preparation.
        assert_eq!(book.renew_stop("app-2"), None);
        let second = book.renew_stop("app-1").unwrap_or_else(|| panic!("renew"));
        assert!(!book.finish_stop(first, Proposal::Preparing));
        assert!(book.finish_stop(second, Proposal::Preparing));
        book.close_stop();
        assert_eq!(book.stop_open(), None);
        assert!(book.open_stop("app-2").is_some());
    }

    /// A stop of a group binds the bundle of the application by default.
    /// The toggle of the dialog makes new plans with the attributed
    /// members, and the plans that the dialog showed before are not kept.
    #[test]
    fn the_membership_toggle_makes_new_plans_and_each_dialog_starts_with_the_bundle() {
        let mut book = ActionBook::default();
        let first = book.open_stop("app-1").unwrap_or_else(|| panic!("open"));
        assert_eq!(book.stop_membership, GroupMembership::Bundle);
        assert!(book.finish_stop(first, Proposal::Ready(proposal(SystemTime::UNIX_EPOCH))));
        // The same choice, or the dialog of another group, changes nothing.
        assert_eq!(
            book.set_stop_membership("app-1", GroupMembership::Bundle),
            None
        );
        assert_eq!(
            book.set_stop_membership("app-2", GroupMembership::Attributed),
            None
        );
        assert_eq!(book.stop_membership, GroupMembership::Bundle);
        let wider = book
            .set_stop_membership("app-1", GroupMembership::Attributed)
            .unwrap_or_else(|| panic!("toggle"));
        assert_eq!(book.stop_membership, GroupMembership::Attributed);
        // The ready plans are gone until the new plans are made, and a late
        // result of the first preparation is not kept.
        assert!(matches!(
            book.stop.as_ref().map(|(_, proposal)| proposal),
            Some(Proposal::Preparing)
        ));
        assert!(!book.finish_stop(first, Proposal::Preparing));
        // "Make new plans" keeps the choice of the dialog.
        let renewed = book.renew_stop("app-1").unwrap_or_else(|| panic!("renew"));
        assert_eq!(book.stop_membership, GroupMembership::Attributed);
        assert!(!book.finish_stop(wider, Proposal::Preparing));
        assert!(book.finish_stop(renewed, Proposal::Preparing));
        // The toggle back makes new plans again.
        assert!(
            book.set_stop_membership("app-1", GroupMembership::Bundle)
                .is_some()
        );
        book.set_stop_membership("app-1", GroupMembership::Attributed);
        // A new dialog starts with the bundle.
        book.close_stop();
        assert_eq!(
            book.set_stop_membership("app-1", GroupMembership::Bundle),
            None
        );
        assert!(book.open_stop("app-1").is_some());
        assert_eq!(book.stop_membership, GroupMembership::Bundle);
    }

    /// D-16 of host run 4: the Applications row said "ended in the state
    /// Partial" for an operation whose journal state is `Incomplete`.
    #[test]
    fn a_settled_stop_names_the_state_of_the_journal() {
        let mut book = ActionBook::default();
        let slot = Slot::Stop("app-1".to_owned());
        book.set(
            slot.clone(),
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since: Instant::now(),
            },
        );
        book.settle(&slot, "op-1", OperationPhase::Partial, "Incomplete");
        let state = book.state(&slot).unwrap_or_else(|| panic!("state"));
        assert_eq!(
            state.sentence(Instant::now()),
            "Operation op-1 ended in the state Incomplete. See History."
        );
        assert_eq!(state.pill().0, "Incomplete");
        let partial = ActionState::Settled {
            operation: "op-2".to_owned(),
            phase: OperationPhase::Partial,
            state: "Partial".to_owned(),
        };
        assert_eq!(partial.pill().0, "Partial");
        assert!(partial.sentence(Instant::now()).contains("state Partial."));
    }

    #[test]
    fn an_unknown_outcome_is_not_a_failure() {
        let unknown = ActionState::Settled {
            operation: "op".to_owned(),
            phase: OperationPhase::Unknown,
            state: "UnknownOutcome".to_owned(),
        };
        let failed = ActionState::Settled {
            operation: "op".to_owned(),
            phase: OperationPhase::Failed,
            state: "Failed".to_owned(),
        };
        assert_ne!(unknown.pill().1, failed.pill().1);
        assert!(unknown.sentence(Instant::now()).contains("UnknownOutcome"));
    }

    #[test]
    fn the_evidence_names_what_the_plan_binds() {
        let plans = proposal(SystemTime::UNIX_EPOCH);
        let mut target = plans
            .targets
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("target"));
        assert_eq!(
            target.evidence(),
            "start 1794830400.250000 · user 501 · no executable evidence"
        );
        target.executable = Some("/Applications/Editor.app/Contents/MacOS/Editor".to_owned());
        target.file = Some("device 1, inode 2".to_owned());
        target.signature = Some("com.example.editor (TEAM1)".to_owned());
        assert_eq!(
            target.evidence(),
            "start 1794830400.250000 · user 501 · /Applications/Editor.app/Contents/MacOS/Editor · device 1, inode 2 · signed com.example.editor (TEAM1)"
        );
    }

    #[test]
    fn a_plan_expires_at_its_time() {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let plans = proposal(at);
        assert!(!plans.expired(at - Duration::from_secs(1)));
        assert!(plans.expired(at));
    }

    #[test]
    fn an_admitted_cleanup_runs_and_then_finishes_with_the_state_of_the_journal() {
        let mut book = ActionBook::default();
        let slot = Slot::Cleanup("project.dependency-directory".to_owned());
        let now = Instant::now();
        book.set(
            slot.clone(),
            ActionState::AwaitingAdmission {
                request: "r-1".to_owned(),
                since: now,
                until: now + Duration::from_secs(60),
            },
        );
        // The port reads the completion of an apply as a wait for an exit;
        // for a cleanup the window shows that its operation runs.
        book.admit(
            &slot,
            "r-1",
            ActionState::WaitingForExit {
                operation: "op-1".to_owned(),
                since: now,
            },
        );
        assert!(
            matches!(book.state(&slot), Some(ActionState::Running { operation, .. }) if operation == "op-1")
        );
        assert!(book.is_busy(&slot));
        assert_eq!(book.waiting(), vec![(slot.clone(), "op-1".to_owned())]);
        book.settle(&slot, "op-1", OperationPhase::Partial, "Incomplete");
        let state = book.state(&slot).cloned().expect("state");
        assert_eq!(state.pill().0, "Incomplete");
        assert_eq!(
            state.sentence(now),
            "Operation op-1 ended in the state Incomplete. See History."
        );
        assert!(!book.is_busy(&slot));
    }

    #[test]
    fn a_completed_cleanup_is_not_an_exit_and_a_long_wait_ends() {
        let mut book = ActionBook::default();
        let slot = Slot::Cleanup("go.build-cache".to_owned());
        let start = Instant::now();
        book.set(
            slot.clone(),
            ActionState::Running {
                operation: "op-2".to_owned(),
                since: start,
            },
        );
        book.settle(&slot, "op-2", OperationPhase::Completed, "Completed");
        assert_eq!(
            book.state(&slot).map(|state| state.pill().0),
            Some("Completed")
        );
        book.set(
            slot.clone(),
            ActionState::Running {
                operation: "op-3".to_owned(),
                since: start,
            },
        );
        assert!(book.end_long_waits(start + Duration::from_secs(301), Duration::from_secs(300)));
        assert!(
            matches!(book.state(&slot), Some(ActionState::ResultNotRead { operation }) if operation == "op-3")
        );
    }

    #[test]
    fn a_finished_cleanup_gets_its_outcome_once() {
        let mut book = ActionBook::default();
        let slot = Slot::Cleanup("project.dependency-directory".to_owned());
        book.states.insert(
            slot.clone(),
            ActionState::Running {
                operation: "op-1".to_owned(),
                since: Instant::now(),
            },
        );
        assert_eq!(book.outcomes_to_read().len(), 0);
        book.settle(&slot, "op-1", OperationPhase::Completed, "Completed");
        assert_eq!(
            book.outcomes_to_read(),
            vec![(slot.clone(), "op-1".to_owned())]
        );
        let outcome = cleanup::CleanupOutcome {
            targets: 1,
            verified_targets: 1,
            removed_bytes: Some(1024),
            scope: None,
            capacity: Vec::new(),
            to_trash: false,
            work_exact: true,
        };
        // An outcome of a different operation changes nothing.
        book.record_outcome(&slot, "op-2", outcome.clone());
        assert_eq!(book.outcomes_to_read().len(), 1);
        let mut pending = outcome.clone();
        let mut capacity = fixture_cleanup::capacity(0, 1024);
        capacity.sample = svalnir_core::action::AfterSample::FIRST;
        pending.capacity.push(capacity);
        book.record_outcome(&slot, "op-1", pending);
        assert_eq!(
            book.outcomes_to_read(),
            vec![(slot.clone(), "op-1".to_owned())]
        );
        book.record_outcome(&slot, "op-1", outcome);
        assert_eq!(book.outcomes_to_read().len(), 0);
        let sentence: String = book.state(&slot).unwrap().sentence(Instant::now());
        assert!(
            sentence.contains("Removed, 1 of 1 targets verified. Allocated size estimate: 1.0 KiB"),
            "{sentence}"
        );
    }

    #[test]
    fn an_outcome_that_cannot_be_read_is_read_a_bounded_number_of_times() {
        let mut book = ActionBook::default();
        let slot = Slot::Cleanup("cargo.registry-cache".to_owned());
        book.states.insert(
            slot.clone(),
            ActionState::Running {
                operation: "op-1".to_owned(),
                since: Instant::now(),
            },
        );
        book.settle(&slot, "op-1", OperationPhase::Unknown, "UnknownOutcome");
        for _ in 0..OUTCOME_READS {
            assert_eq!(book.outcomes_to_read().len(), 1);
            book.outcome_not_read(&slot, "op-1");
        }
        assert_eq!(book.outcomes_to_read().len(), 0);
        // The state line stays the one of the final record.
        assert_eq!(book.state(&slot).unwrap().pill().0, "Unknown outcome");
    }
}
