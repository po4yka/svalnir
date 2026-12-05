//! The live path of an action: the operation journal of the state
//! directory, through `svalnir_agent::client`.
//!
//! Each action first checks that `HOME` is the home directory of the
//! account record. A request of the queue also needs the agent that holds
//! the coordinator lock; a change of the authority record is written with
//! no agent too, as the CLI does. A request of the queue opens the existing
//! journal for writes and never makes the state directory or the journal.
//! A pause, a resume, and a disable make them when they do not exist,
//! through `client::create_state_directory`, as the CLI does. No action
//! takes the coordinator lock.

use super::{
    ADMISSION_GRACE, Action, ActionPort, ActionState, AuthorityPath, JOURNAL_VERSION_NOT_SUPPORTED,
    StopProposal, StopTarget, UNEXPECTED_COMPLETION, Unavailable,
    cleanup::{CleanupOutcome, CleanupProposal, CleanupRequest, CleanupSnapshot},
    live_cleanup,
};
use crate::data::{
    live_records::{collect_processes, observed_bytes},
    model::{Measured, OperationPhase},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use svalnir_agent::{
    client::{
        self, ActiveConfig, ActiveConfigError, AgentPresence, GroupMembership, ManualStopError,
        ManualStopPlan, StateDirectoryError, StopMode, WaitError,
        cancel::{self, CancelError, CancelOutcome},
        cleanup::exclusions::{ExclusionRow, exclusion_rows},
        setup::{ActivationError, RevisionProposal, activate_revision},
    },
    journal::{
        JournalOptions, OperationJournal, OperationJournalError, QueuedRequest, RequestBody,
        RequestCompletion, RequestStatus,
    },
    observe::{self, AuthorityReadError, Host, StoredAuthority},
    platform::{
        account::verify_process_home,
        process::{ProcessRecord, ProcessSnapshot, control_plane_of_this_process},
    },
    rules::ReviewedRules,
    runtime::journal_path,
    scan::CancellationToken,
};
use svalnir_core::{
    action::{ClientRole, Plan, PlanApproval, ResourceEffect, StopFence, TargetBinding},
    authority::Generation,
    config::{
        ExclusionScope, GuardedFolder, ValidatedConfig, add_exclusion, add_protected_executable,
        remove_exclusion, remove_protected_executable, set_guarded_folders,
    },
    file::LosslessPath,
    grant::{
        Acknowledged, ActivationRefusal, Change, ControlClock, ControlRefusal, DisableRequest,
        EnableRefusal, EnableRequest, InstanceInhibition, PauseRefusal, PauseRequest,
        ResumeRequest, disable, enable, pause, resume,
    },
    id::{
        ActionGrantId, ApplicationInstanceId, IncidentId, OperationId, PolicyRevisionId, RequestId,
    },
    plan::check_expiry,
    policy::{ApplicationCandidate, EvaluationClock, PolicyId, ProtectionContext, ProtectionFact},
    process::ProcessIdentity,
    quantity::Nanoseconds,
    time::WallTime,
};

/// The longest wait for the agent to decide a queued request.
const DECISION_WAIT: Duration = Duration::from_secs(30);

/// The wait for the agent to admit a stop plan before the window follows
/// the request at each poll.
const ADMISSION_WAIT: Duration = Duration::from_secs(10);

/// The journal of the state directory.
#[derive(Debug)]
pub struct LivePort {
    state_directory: Option<PathBuf>,
    /// The home directory and the process evidence of the cleanup rules.
    environment: live_cleanup::LiveEnvironment,
    admission_wait: Duration,
    /// The wait for the agent to serve a cancel before the window writes
    /// the stop fence itself.
    cancel_wait: Duration,
    /// How far a test sets the wall clock of the window back.
    #[cfg(test)]
    wall_back: Duration,
    /// The rule registry of a test. `None`: the registry of this build, in
    /// which each layout has the lifecycle state of its declaration.
    registry: Option<ReviewedRules>,
}

impl LivePort {
    /// Creates the port for the journal of `state_directory`.
    #[must_use]
    pub fn new(state_directory: Option<PathBuf>) -> Self {
        Self {
            state_directory,
            environment: live_cleanup::LiveEnvironment::host(),
            admission_wait: ADMISSION_WAIT,
            cancel_wait: cancel::CANCEL_WAIT,
            #[cfg(test)]
            wall_back: Duration::ZERO,
            registry: None,
        }
    }

    /// The port with the rule registry `registry`, for a test that gives a
    /// rule a fixture lifecycle state.
    #[cfg(test)]
    fn with_registry(mut self, registry: ReviewedRules) -> Self {
        self.registry = Some(registry);
        self
    }

    /// The rule registry: the registry of the test, else the registry of
    /// this build.
    fn registry(&self) -> Result<ReviewedRules, ActionState> {
        match &self.registry {
            Some(registry) => Ok(registry.clone()),
            None => {
                ReviewedRules::new().map_err(|_| ActionState::refused("rule_registry_unavailable"))
            }
        }
    }

    /// Records the confirmed cleanup plan and sends it to the agent, as a
    /// stop is sent.
    fn clean(&self, proposal: &CleanupProposal) -> Result<ActionState, ActionState> {
        let plan: &Plan = proposal
            .plan
            .as_deref()
            .ok_or_else(|| ActionState::refused("plan_not_buildable"))?;
        let path: PathBuf = self.gate()?;
        let (clock, _) = self.clocks()?;
        if check_expiry(plan, &clock).is_err() {
            return Err(ActionState::refused("plan_expired"));
        }
        let remaining: Duration = Duration::from_nanos(
            plan.validity
                .expires_at
                .get()
                .saturating_sub(clock.now.get()),
        );
        let mut journal: OperationJournal = open_for_writes(&path)?;
        journal
            .try_record_plan(plan)
            .map_err(|error| journal_refusal(&error))?;
        let approval = PlanApproval {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
        };
        let request_id: RequestId = enqueue(&mut journal, RequestBody::Apply { approval })?;
        let since: Instant = Instant::now();
        match client::wait_for_completion(&journal, &path, &request_id, self.admission_wait) {
            Ok(completion) => Ok(match admission_of(completion, Instant::now()) {
                ActionState::WaitingForExit { operation, since } => {
                    ActionState::Running { operation, since }
                }
                other => other,
            }),
            Err(WaitError::Pending | WaitError::CoordinatorStopped | WaitError::Journal(_)) => {
                Ok(ActionState::AwaitingAdmission {
                    request: request_id.to_string(),
                    since,
                    until: since
                        .checked_add(remaining.saturating_add(ADMISSION_GRACE))
                        .unwrap_or(since),
                })
            }
        }
    }

    /// The port with a wall clock that is `back` behind the host, for the
    /// tests.
    #[cfg(test)]
    const fn with_wall_clock_back(mut self, back: Duration) -> Self {
        self.wall_back = back;
        self
    }

    /// The clocks of a stop or a cleanup: the evaluation clock of the plan,
    /// which is monotonic, and the wall clock of the records. The waits of
    /// the window use only the monotonic clocks, so a change of the wall
    /// clock does not make a wait longer or shorter.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "only a test build has a wall clock of its own in the port"
        )
    )]
    fn clocks(&self) -> Result<(EvaluationClock, WallTime), ActionState> {
        let (clock, wall) = clocks()?;
        #[cfg(test)]
        let wall: WallTime = {
            let back: i64 = i64::try_from(self.wall_back.as_secs()).unwrap_or(i64::MAX);
            WallTime::from_unix(wall.unix_seconds().saturating_sub(back), 0).unwrap_or(wall)
        };
        Ok((clock, wall))
    }

    /// The port with a different wait for a cancel, for the tests.
    #[cfg(test)]
    const fn with_cancel_wait(mut self, wait: Duration) -> Self {
        self.cancel_wait = wait;
        self
    }

    /// The port with a different wait for the admission of a stop, for the
    /// tests.
    #[cfg(test)]
    const fn with_admission_wait(mut self, wait: Duration) -> Self {
        self.admission_wait = wait;
        self
    }

    /// The journal path, when the agent holds the lock of its journal and
    /// `HOME` is the home directory of the account record.
    fn gate(&self) -> Result<PathBuf, ActionState> {
        let directory: &Path = self
            .state_directory
            .as_deref()
            .ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
        let path: PathBuf = journal_path(directory);
        gate_presence(client::agent_presence(&path))?;
        verify_process_home().map_err(|error| {
            ActionState::Unavailable(Unavailable::Home(capitalized(&error.to_string())))
        })?;
        Ok(path)
    }

    /// The journal path and the path of an authority change, when `HOME` is
    /// the home directory of the account record. The CLI writes the
    /// authority record with no agent too, so the presence of the agent
    /// does not gate the write; it only names the path.
    fn authority_gate(&self) -> Result<(PathBuf, AuthorityPath), ActionState> {
        let directory: &Path = self
            .state_directory
            .as_deref()
            .ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
        let path: PathBuf = journal_path(directory);
        verify_process_home().map_err(|error| {
            ActionState::Unavailable(Unavailable::Home(capitalized(&error.to_string())))
        })?;
        let route: AuthorityPath = match client::agent_presence(&path) {
            AgentPresence::Agent => AuthorityPath::Agent,
            AgentPresence::Absent => AuthorityPath::NoAgent,
            AgentPresence::OtherCoordinator => AuthorityPath::OtherCoordinator,
            AgentPresence::Unknown => AuthorityPath::Unknown,
        };
        Ok((path, route))
    }

    /// Writes a pause, a resume, or an enable or disable of a guard to the
    /// authority record, as `svalnir agent pause`, `agent resume`,
    /// `policy enable`, and `policy disable` do: the change of the pure
    /// grant logic, then the compare-and-set write of
    /// `client::write_authority`. Neither client takes a lock for it; the
    /// compare-and-set refuses a record that a different process changed
    /// after the read.
    ///
    /// As the CLI does, a pause, a resume, and a disable make the state
    /// directory (`client::create_state_directory`) and the journal when
    /// they do not exist. An enable needs a revision in effect, which only a
    /// journal records, so with no journal it is refused and makes nothing.
    fn authority_action(path: &Path, action: &Action) -> Result<(ActionState, bool), ActionState> {
        let mut journal: OperationJournal = open_for_authority(path, action)?;
        let stored: StoredAuthority = read_authority(&journal)?;
        let (clock, wall) = clocks()?;
        let control = ControlClock {
            clock: &clock,
            wall,
        };
        let principal = observe::current_uid();
        match action {
            Action::Pause { duration } => {
                let duration: Option<Nanoseconds> = duration
                    .map(Nanoseconds::try_from)
                    .transpose()
                    .map_err(|_| ActionState::refused("invalid_duration"))?;
                let change = pause(
                    &stored.state,
                    &PauseRequest {
                        principal,
                        duration,
                    },
                    &control,
                )
                .map_err(|refusal| match refusal {
                    PauseRefusal::WrongPrincipal => ActionState::refused("wrong_principal"),
                    _ => ActionState::refused("invalid_duration"),
                })?;
                let detail: String = pause_detail(duration.is_some());
                write(&mut journal, &stored, change, wall)
                    .map(|(_, written)| (accepted(detail), written))
            }
            Action::Resume => {
                let change = resume(
                    &stored.state,
                    &InstanceInhibition::default(),
                    &ResumeRequest { principal },
                    &control,
                )
                .map_err(|_| ActionState::refused("wrong_principal"))?;
                write(&mut journal, &stored, change, wall).map(|(_, written)| {
                    (accepted("The pause ended. The agent makes new measurements before an automatic intervention.".to_owned()), written)
                })
            }
            Action::Enable {
                policy,
                revision,
                classes,
            } => {
                let revision: PolicyRevisionId = PolicyRevisionId::new(revision.as_str())
                    .map_err(|_| ActionState::refused("revision_conflict"))?;
                let request = EnableRequest {
                    principal,
                    policy: *policy,
                    accepted: classes.clone(),
                    reviewed_revision: Some(revision),
                    grant_id: ActionGrantId::new(client::new_id("grant"))
                        .map_err(|_| ActionState::refused("identity_unavailable"))?,
                    now: wall,
                };
                let change = enable(&stored.state, &InstanceInhibition::default(), &request)
                    .map_err(|refusal| ActionState::refused(enable_code(&refusal)))?;
                let (acknowledged, written) = write(&mut journal, &stored, change, wall)?;
                let mut detail: String = format!(
                    "The {} is enabled for its revision. An eligible incident then proceeds with no further question.",
                    policy_label(*policy)
                );
                // The grant generation is also in the revision store, for
                // history.
                if written
                    && let Some(grant) = acknowledged
                        .state
                        .guard(*policy)
                        .and_then(|guard| guard.grant.as_ref())
                    && journal.record_action_grant(grant).is_err()
                {
                    detail.push_str(" The history record of the grant was not written.");
                }
                Ok((accepted(detail), written))
            }
            Action::Disable { policy } => {
                let change = disable(
                    &stored.state,
                    &DisableRequest {
                        principal,
                        policy: *policy,
                    },
                )
                .map_err(|refusal| match refusal {
                    ControlRefusal::WrongPrincipal => ActionState::refused("wrong_principal"),
                    ControlRefusal::UnknownGrant { .. } => ActionState::refused("disable_refused"),
                })?;
                write(&mut journal, &stored, change, wall).map(|(_, written)| {
                    (
                        accepted(format!(
                            "The {} is disabled. It starts no new automatic intervention.",
                            policy_label(*policy)
                        )),
                        written,
                    )
                })
            }
            _ => Err(ActionState::refused(UNEXPECTED_COMPLETION)),
        }
    }

    fn queued_action(&self, action: &Action) -> Result<ActionState, ActionState> {
        match action {
            Action::Rearm {
                policy,
                incident,
                generation,
            } => {
                let incident_id: IncidentId = IncidentId::new(incident.as_str())
                    .map_err(|_| ActionState::refused("operation_not_found"))?;
                let body = RequestBody::Rearm {
                    policy: *policy,
                    incident_id,
                    generation: Generation::new(*generation),
                };
                let completion: RequestCompletion = self.send(body, DECISION_WAIT)?;
                Ok(match completion {
                    RequestCompletion::Rearmed { new_generation, .. } => accepted(format!(
                        "The agent recorded budget generation {new_generation} for incident {incident}. The usage of the earlier generation stays in the history."
                    )),
                    _ => ActionState::refused(UNEXPECTED_COMPLETION),
                })
            }
            Action::Cancel { operation } => self.cancel(&operation_id(operation)?),
            Action::Acknowledge { operation } => {
                let body = RequestBody::Acknowledge {
                    operation_id: operation_id(operation)?,
                };
                let completion: RequestCompletion = self.send(body, DECISION_WAIT)?;
                Ok(match completion {
                    RequestCompletion::Acknowledged { repeated, .. } => accepted(if repeated {
                        "The acknowledgment was recorded before. This request changed nothing."
                            .to_owned()
                    } else {
                        "The acknowledgment is recorded, and the leases of the operation are released. The outcome stays unknown."
                            .to_owned()
                    }),
                    _ => ActionState::refused(UNEXPECTED_COMPLETION),
                })
            }
            Action::Stop { proposal, force } => self.stop(proposal, *force),
            Action::Clean { proposal } => self.clean(proposal),
            _ => Err(ActionState::refused(UNEXPECTED_COMPLETION)),
        }
    }

    /// Records the confirmed plan and sends it to the agent.
    fn stop(&self, proposal: &StopProposal, force: bool) -> Result<ActionState, ActionState> {
        let plan: &Plan = if force {
            proposal.force.as_deref()
        } else {
            proposal.quit.as_deref()
        }
        .ok_or_else(|| ActionState::refused("plan_not_buildable"))?;
        let path: PathBuf = self.gate()?;
        // A plan that expired while the confirmation was open is not sent.
        let (clock, _) = self.clocks()?;
        if check_expiry(plan, &clock).is_err() {
            return Err(ActionState::refused("plan_expired"));
        }
        // The rest of the plan lifetime on the clock of the plan, read now,
        // so that the bound of the wait does not depend on the wall clock.
        let remaining: Duration = Duration::from_nanos(
            plan.validity
                .expires_at
                .get()
                .saturating_sub(clock.now.get()),
        );
        let mut journal: OperationJournal = open_for_writes(&path)?;
        journal
            .try_record_plan(plan)
            .map_err(|error| journal_refusal(&error))?;
        let approval = PlanApproval {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
        };
        let request_id: RequestId = enqueue(&mut journal, RequestBody::Apply { approval })?;
        let since: Instant = Instant::now();
        match client::wait_for_completion(&journal, &path, &request_id, self.admission_wait) {
            Ok(completion) => Ok(admission_of(completion, Instant::now())),
            // The agent can admit the plan later, until it expires, so the
            // window follows the request at each poll until then.
            // A read of the queue that failed after the write does not show
            // that nothing changed: the request is in the queue.
            Err(WaitError::Pending | WaitError::CoordinatorStopped | WaitError::Journal(_)) => {
                Ok(ActionState::AwaitingAdmission {
                    request: request_id.to_string(),
                    since,
                    until: since
                        .checked_add(remaining.saturating_add(ADMISSION_GRACE))
                        .unwrap_or(since),
                })
            }
        }
    }

    /// Writes the cancel request of `operation_id` to the queue and waits
    /// for the agent, as the CLI does: when the agent does not answer in
    /// the wait, the window writes the stop fence itself
    /// (`client::cancel`).
    fn cancel(&self, operation_id: &OperationId) -> Result<ActionState, ActionState> {
        let path: PathBuf = self.gate()?;
        let mut journal: OperationJournal = open_for_writes(&path)?;
        let request: QueuedRequest = queued_request(RequestBody::Cancel {
            operation_id: operation_id.clone(),
        })?;
        match cancel::cancel_through_queue(
            &mut journal,
            &path,
            operation_id,
            &request,
            self.cancel_wait,
        ) {
            Ok(CancelOutcome::Served(StopFence::Durable)) => {
                Ok(accepted(super::CANCEL_ACCEPTED.to_owned()))
            }
            Ok(CancelOutcome::Served(StopFence::CurrentInstance)) => {
                Ok(accepted(super::CANCEL_CURRENT_INSTANCE.to_owned()))
            }
            Ok(CancelOutcome::FenceWritten(cause)) => {
                Ok(accepted(super::cancel_fence_sentence(cause)))
            }
            Err(CancelError::Rejected(error)) => Err(ActionState::refused(error.code.as_str())),
            // The request is in the queue, and the agent can still decide
            // it; the window could not write the fence.
            Err(CancelError::FenceNotWritten { cause, .. }) if cause.request_queued() => {
                Err(ActionState::refused(super::FENCE_NOT_WRITTEN))
            }
            // Nothing was written: the cancel is not in effect.
            Err(CancelError::FenceNotWritten { error, .. }) => Err(journal_refusal(&error)),
        }
    }

    /// Writes `body` to the queue and waits for its completion.
    fn send(&self, body: RequestBody, wait: Duration) -> Result<RequestCompletion, ActionState> {
        let path: PathBuf = self.gate()?;
        let mut journal: OperationJournal = open_for_writes(&path)?;
        send_on(&mut journal, &path, body, wait)
    }
}

impl LivePort {
    /// Deletes the settled history before `before` with the function of
    /// `history prune`, after the HOME check of each write. The deletion
    /// needs no agent: it writes the journal and the catalog store
    /// directly, as the CLI does. It makes no file.
    fn prune_history(&self, before: WallTime) -> Result<ActionState, ActionState> {
        let directory: &Path = self
            .state_directory
            .as_deref()
            .ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
        verify_process_home().map_err(|error| {
            ActionState::Unavailable(Unavailable::Home(capitalized(&error.to_string())))
        })?;
        let (_, now) = clocks()?;
        let deleted = client::history::prune(directory, before, now)
            .map_err(|error| prune_refusal(&error))?;
        Ok(ActionState::Accepted {
            detail: super::prune_detail(&deleted),
        })
    }
}

/// The state of a count or a deletion of the history that failed. Nothing
/// was deleted, except the journal part of a deletion whose store part
/// failed.
fn prune_refusal(error: &client::history::HistoryPruneError) -> ActionState {
    use client::history::HistoryPruneError;
    let (code, reason): (&str, String) = match error {
        HistoryPruneError::TooRecent => (
            "invalid_arguments",
            "The time is less than one day before the present time. Nothing was deleted."
                .to_owned(),
        ),
        HistoryPruneError::ControllerUnreadable(detail) => (
            "controller_record_unreadable",
            format!(
                "The controller record of the agent cannot be read, so the open incidents are not known. Nothing was deleted ({detail})."
            ),
        ),
        HistoryPruneError::Journal(error) => (
            "journal_error",
            format!("The journal gave an error: {error}. Nothing was deleted."),
        ),
        HistoryPruneError::Store { error, journal } => (
            "catalog_store_error",
            format!(
                "The catalog store gave an error: {error}. No metric sample was deleted; before it, the journal part deleted {} settled operations.",
                journal.operations
            ),
        ),
    };
    ActionState::Refused {
        code: code.to_owned(),
        reason,
    }
}

impl ActionPort for LivePort {
    fn submit(&self, action: &Action) -> ActionState {
        let result = match action {
            Action::Pause { .. }
            | Action::Resume
            | Action::Enable { .. }
            | Action::Disable { .. } => self.authority_gate().and_then(|(path, route)| {
                Self::authority_action(&path, action)
                    .map(|(state, written)| route.annotate(state, written))
            }),
            Action::GuardedFolders { include } => {
                self.authority_gate().and_then(|(journal_file, route)| {
                    let mut journal: OperationJournal = open_or_create(&journal_file)?;
                    let stored: StoredAuthority = read_authority(&journal)?;
                    let (_, wall) = clocks()?;
                    choose_folders(&mut journal, &stored, include, observe::current_uid(), wall)
                        .map(|(state, written)| route.annotate(state, written))
                })
            }
            Action::Exclude { path, scope, add } => {
                self.authority_gate().and_then(|(journal_file, route)| {
                    let mut journal: OperationJournal = open_or_create(&journal_file)?;
                    let stored: StoredAuthority = read_authority(&journal)?;
                    let (_, wall) = clocks()?;
                    let change = ExclusionChange {
                        path,
                        scope: *scope,
                        add: *add,
                        principal: observe::current_uid(),
                        home: self.environment.home.as_deref(),
                        wall,
                    };
                    exclude(&mut journal, &stored, &change)
                        .map(|(state, written)| route.annotate(state, written))
                })
            }
            Action::Protect { path, add } => {
                self.authority_gate().and_then(|(journal_file, route)| {
                    let mut journal: OperationJournal = open_or_create(&journal_file)?;
                    let stored: StoredAuthority = read_authority(&journal)?;
                    let (_, wall) = clocks()?;
                    protect(
                        &mut journal,
                        &stored,
                        (path, *add),
                        (observe::current_uid(), wall),
                    )
                    .map(|(state, written)| route.annotate(state, written))
                })
            }
            Action::PruneHistory { before } => self.prune_history(*before),
            _ => self.queued_action(action),
        };
        result.unwrap_or_else(|state| state)
    }

    fn prepare_stop(
        &self,
        instance: &str,
        name: &str,
        membership: GroupMembership,
    ) -> Result<StopProposal, ActionState> {
        let path: PathBuf = self.gate()?;
        let journal: OperationJournal = match observe::open_existing_journal_read_only(&path) {
            Ok(Some(journal)) => journal,
            Ok(None) => return Err(ActionState::Unavailable(Unavailable::NoJournal)),
            Err(error) => return Err(existing_journal_refusal(&error)),
        };
        let stored: StoredAuthority = read_authority(&journal)?;
        let ActiveConfig { active, config, .. } = client::active_config(&journal, &stored.state)
            .map_err(|error| match error {
                ActiveConfigError::NoActiveRevision => {
                    ActionState::refused("no_active_policy_revision")
                }
                ActiveConfigError::Journal(error) => journal_refusal(&error),
                ActiveConfigError::SourceNotUsable => {
                    ActionState::refused("policy_revision_source_not_usable")
                }
            })?;
        drop(journal);
        let host: Host = Host::open().map_err(|_| ActionState::Unavailable(Unavailable::Clock))?;
        let (clock, wall) = clocks_of(&host)?;
        let snapshot: ProcessSnapshot = collect_processes(&host)
            .map_err(|_| ActionState::refused("process_reading_unavailable"))?;
        let control_plane = control_plane_of_this_process(&snapshot);
        let protection = ProtectionContext {
            principal: observe::current_uid(),
            control_plane: control_plane.as_deref(),
        };
        // The candidate and the plan come from the functions that the CLI
        // uses, so both clients bind the same processes in the same way.
        let instance_id: ApplicationInstanceId = ApplicationInstanceId::new(instance)
            .map_err(|_| ActionState::refused("group_not_found"))?;
        let candidate: ApplicationCandidate =
            client::group_candidate(&snapshot, &protection, &instance_id, membership)
                .ok_or_else(|| ActionState::refused("group_not_found"))?;
        // The attributed members outside the bundle, from the same reading:
        // the count of the toggle of the dialog, and with the default
        // membership one note for each member that the plans leave out.
        let outside: Vec<&ProcessRecord> =
            client::members_outside_bundle(&snapshot, &protection, &instance_id);
        let notes: Vec<String> = match membership {
            GroupMembership::Bundle => outside
                .iter()
                .map(|record| outside_note(record, name))
                .collect(),
            GroupMembership::Attributed => Vec::new(),
        };
        match candidate.hard_protection {
            ProtectionFact::NotProtected => {}
            ProtectionFact::Protected => return Err(ActionState::refused("target_protected")),
            ProtectionFact::Unknown => {
                return Err(ActionState::refused("target_protection_unknown"));
            }
        }
        let home = std::env::var_os("HOME")
            .and_then(|home| std::fs::canonicalize(home).ok())
            .and_then(|home| LosslessPath::from_path(&home).ok());
        let principal = client::principal(ClientRole::Gui);
        let grace: Nanoseconds = Nanoseconds::try_from(client::DEFAULT_STOP_GRACE)
            .map_err(|_| ActionState::refused("plan_not_buildable"))?;
        let build = |mode: StopMode| -> Result<Arc<Plan>, ActionState> {
            let plan_text: String = client::new_id("plan");
            let (strategy, limits) = client::manual_stop(mode, grace);
            client::build_manual_stop(&ManualStopPlan {
                plan_id: &plan_text,
                principal: &principal,
                active: &active,
                config: &config,
                clock: &clock,
                created_wall: wall,
                home_directory: home.as_ref(),
                candidate: &candidate,
                protection: &protection,
                strategy,
                limits,
            })
            .map_err(|error| match error {
                ManualStopError::Identity => ActionState::refused("identity_unavailable"),
                ManualStopError::Build(_) => ActionState::refused("plan_not_buildable"),
            })?
            .plan
            .map(Arc::new)
            .ok_or_else(|| ActionState::refused("target_not_eligible"))
        };
        let quit: Arc<Plan> = build(StopMode::Graceful)?;
        let force: Arc<Plan> = build(StopMode::ImmediateForce)?;
        // The dialog lists exactly the processes that the sealed plans
        // bind. The two plans come from one reading, so they bind the same
        // processes; plans that do not are not offered.
        let targets: Vec<StopTarget> = plan_targets(&quit, &snapshot);
        if targets.is_empty() || targets != plan_targets(&force, &snapshot) {
            return Err(ActionState::refused("plan_not_buildable"));
        }
        Ok(StopProposal {
            membership,
            outside: outside.len(),
            scope: crate::actions::StopScope::Group,
            notes,
            instance: instance.to_owned(),
            name: name.to_owned(),
            targets,
            expires_at: expiry_wall(&quit),
            quit: Some(quit),
            force: Some(force),
        })
    }

    fn prepare_session_stop(&self, stop: &super::SessionStop) -> Result<StopProposal, ActionState> {
        let path: PathBuf = self.gate()?;
        super::live_sessions::prepare(&path, stop)
    }

    fn process_detail(
        &self,
        subject: &super::detail::DetailSubject,
    ) -> Result<super::detail::ProcessDetail, ActionState> {
        // The configuration in effect, when a journal has one: the detail
        // is read-only and needs no agent.
        let config: Option<ValidatedConfig> = self
            .state_directory
            .as_deref()
            .map(journal_path)
            .and_then(|path| {
                observe::open_existing_journal_read_only(&path)
                    .ok()
                    .flatten()
            })
            .and_then(|journal| {
                let stored: StoredAuthority = read_authority(&journal).ok()?;
                client::active_config(&journal, &stored.state)
                    .ok()
                    .map(|active| active.config)
            });
        let host: Host = Host::open().map_err(|_| ActionState::Unavailable(Unavailable::Clock))?;
        let snapshot: ProcessSnapshot = collect_processes(&host)
            .map_err(|_| ActionState::refused("process_reading_unavailable"))?;
        Ok(super::live_detail::detail(
            &snapshot,
            subject,
            config.as_ref(),
        ))
    }

    fn command_line(&self, pid: i32, start_time: u64) -> super::detail::CommandLineState {
        super::live_detail::command_line(pid, start_time)
    }

    fn admission_state(&self, request: &str) -> Option<ActionState> {
        let directory: &Path = self.state_directory.as_deref()?;
        let journal = observe::open_existing_journal_read_only(&journal_path(directory)).ok()??;
        match journal
            .request_status(&RequestId::new(request).ok()?)
            .ok()??
        {
            RequestStatus::Completed { completion } => {
                Some(admission_of(completion, Instant::now()))
            }
            _ => None,
        }
    }

    fn operation_state(&self, operation: &str) -> Option<(OperationPhase, String)> {
        let directory: &Path = self.state_directory.as_deref()?;
        let journal = observe::open_existing_journal_read_only(&journal_path(directory)).ok()??;
        let operation = journal
            .try_operation(&OperationId::new(operation).ok()?)
            .ok()??;
        Some(OperationPhase::of(operation.state()))
    }

    fn exclusions(&self, cancel: &CancellationToken) -> Result<Vec<ExclusionRow>, String> {
        let journal: Option<OperationJournal> = match self.state_directory.as_deref() {
            Some(directory) => observe::open_existing_journal_read_only(&journal_path(directory))
                .map_err(|_| "The operation journal cannot be read.".to_owned())?,
            None => None,
        };
        let (text, _) = match &journal {
            Some(journal) => {
                let stored: StoredAuthority = read_authority(journal)
                    .map_err(|_| "The authority record cannot be read.".to_owned())?;
                exclusion_base(journal, &stored)
                    .map_err(|_| "The configuration in effect cannot be read.".to_owned())?
            }
            None => (TEMPLATE_DOCUMENT.to_owned(), None),
        };
        let config: ValidatedConfig = svalnir_core::config::parse_and_validate(&text)
            .result
            .map_err(|_| "The configuration in effect is not valid.".to_owned())?;
        Ok(exclusion_rows(
            &config,
            self.environment.home.as_deref(),
            crate::data::live::consent_gate(None).as_ref(),
            true,
            &svalnir_agent::scan::WallScanClock,
            cancel,
        ))
    }

    fn cleanup_outcome(&self, operation: &str) -> Option<CleanupOutcome> {
        let directory: &Path = self.state_directory.as_deref()?;
        let journal = observe::open_existing_journal_read_only(&journal_path(directory)).ok()??;
        let operation = journal
            .try_operation(&OperationId::new(operation).ok()?)
            .ok()??;
        let (phase, _) = OperationPhase::of(operation.state());
        if matches!(phase, OperationPhase::Pending | OperationPhase::Running) {
            return None;
        }
        let plan: Plan = journal.try_plan(operation.plan_id()).ok()??;
        let effects = journal
            .resource_effects(operation.operation_id())
            .unwrap_or_default();
        Some(outcome_of(&plan, &operation.target_results(), &effects))
    }

    fn cleanup_progress(&self, operation: &str) -> Option<(usize, usize)> {
        let directory: &Path = self.state_directory.as_deref()?;
        let journal = observe::open_existing_journal_read_only(&journal_path(directory)).ok()??;
        let operation = journal
            .try_operation(&OperationId::new(operation).ok()?)
            .ok()??;
        let plan: Plan = journal.try_plan(operation.plan_id()).ok()??;
        // A command of the producer can leave most of its cache, so its
        // tile shows no removal.
        if plan
            .targets
            .iter()
            .any(|target| !matches!(target.binding, TargetBinding::File(_)))
        {
            return None;
        }
        let outcome: CleanupOutcome = outcome_of(&plan, &operation.target_results(), &[]);
        Some((outcome.verified_targets, outcome.targets))
    }

    fn inspect_rules(&self, cancel: &CancellationToken) -> Result<CleanupSnapshot, String> {
        let registry: ReviewedRules = self
            .registry()
            .map_err(|_| "The rule registry of this build is not usable.".to_owned())?;
        live_cleanup::inspect_rules(
            &registry,
            self.state_directory.as_deref(),
            &self.environment,
            cancel,
        )
    }

    fn prune_count(&self, before: WallTime) -> Result<client::history::HistoryPrune, ActionState> {
        let directory: &Path = self
            .state_directory
            .as_deref()
            .ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
        // The count opens the journal and the catalog store, which can
        // write their settings: the HOME check of each write applies.
        verify_process_home().map_err(|error| {
            ActionState::Unavailable(Unavailable::Home(capitalized(&error.to_string())))
        })?;
        let (_, now) = clocks()?;
        client::history::count(directory, before, now).map_err(|error| prune_refusal(&error))
    }

    fn prepare_cleanup(&self, request: &CleanupRequest) -> Result<CleanupProposal, ActionState> {
        // The checks that read nothing come first, as in the CLI: a
        // `proposed` rule is refused before a directory is read.
        let registry: ReviewedRules = self.registry()?;
        live_cleanup::check_request(&registry, request)?;
        let path: PathBuf = self.gate()?;
        let journal: OperationJournal = match observe::open_existing_journal_read_only(&path) {
            Ok(Some(journal)) => journal,
            Ok(None) => return Err(ActionState::Unavailable(Unavailable::NoJournal)),
            Err(error) => return Err(existing_journal_refusal(&error)),
        };
        let stored: StoredAuthority = read_authority(&journal)?;
        let ActiveConfig { active, config, .. } = client::active_config(&journal, &stored.state)
            .map_err(|error| match error {
                ActiveConfigError::NoActiveRevision => {
                    ActionState::refused("no_active_policy_revision")
                }
                ActiveConfigError::Journal(error) => journal_refusal(&error),
                ActiveConfigError::SourceNotUsable => {
                    ActionState::refused("policy_revision_source_not_usable")
                }
            })?;
        drop(journal);
        let (clock, wall) = clocks()?;
        live_cleanup::build(
            &registry,
            request,
            &live_cleanup::PlanInputs {
                policy_revision: active.revision.revision_id.clone(),
                config,
                clock: &clock,
                wall,
                state_directory: self.state_directory.as_deref(),
                environment: &self.environment,
                cancel: &request.cancel,
            },
        )
    }
}

/// The refusal for an agent that does not hold the lock.
fn gate_presence(presence: AgentPresence) -> Result<(), ActionState> {
    match presence {
        AgentPresence::Agent => Ok(()),
        AgentPresence::Absent => Err(ActionState::Unavailable(Unavailable::NoAgent)),
        AgentPresence::OtherCoordinator => {
            Err(ActionState::Unavailable(Unavailable::OtherCoordinator))
        }
        AgentPresence::Unknown => Err(ActionState::Unavailable(Unavailable::AgentUnknown)),
    }
}

/// The state line of a pause that the authority record has.
fn pause_detail(timed: bool) -> String {
    if timed {
        "The pause is in the authority record. The agent starts no new automatic intervention until the pause ends.".to_owned()
    } else {
        "The pause is in the authority record. The agent starts no new automatic intervention until a resume.".to_owned()
    }
}

fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

fn accepted(detail: String) -> ActionState {
    ActionState::Accepted { detail }
}

fn open_for_writes(path: &Path) -> Result<OperationJournal, ActionState> {
    match observe::open_existing_journal(path, &JournalOptions::default()) {
        Ok(Some(journal)) => Ok(journal),
        Ok(None) => Err(ActionState::Unavailable(Unavailable::NoJournal)),
        Err(error) => Err(existing_journal_refusal(&error)),
    }
}

/// Opens the journal at `path` for the authority change `action`. An enable
/// with no journal is refused as `no_active_policy_revision`, as the CLI
/// refuses it; a different change makes the journal ([`open_or_create`]).
fn open_for_authority(path: &Path, action: &Action) -> Result<OperationJournal, ActionState> {
    if matches!(action, Action::Enable { .. }) {
        match open_for_writes(path) {
            Err(ActionState::Unavailable(Unavailable::NoJournal)) => {
                Err(ActionState::refused("no_active_policy_revision"))
            }
            other => other,
        }
    } else {
        open_or_create(path)
    }
}

/// Opens the journal at `path` for a write of the authority record. Makes
/// the state directory, the parent of `path`, and the journal when they do
/// not exist, through the function that the CLI also calls.
fn open_or_create(path: &Path) -> Result<OperationJournal, ActionState> {
    let directory: &Path = path
        .parent()
        .ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
    client::create_state_directory(directory).map_err(|error| match error {
        StateDirectoryError::NotWritable(_) => ActionState::refused("state_directory_not_writable"),
        StateDirectoryError::NotPrivate => ActionState::refused("state_directory_not_private"),
    })?;
    OperationJournal::open(path, &JournalOptions::default())
        .map_err(|error| journal_refusal(&error))
}

pub(super) fn read_authority(journal: &OperationJournal) -> Result<StoredAuthority, ActionState> {
    observe::read_authority(journal, observe::current_uid()).map_err(|error| match error {
        AuthorityReadError::DifferentUser => ActionState::refused("wrong_principal"),
        AuthorityReadError::Journal(OperationJournalError::Decode { .. }) => {
            ActionState::refused("authority_record_not_readable")
        }
        AuthorityReadError::Journal(error) => journal_refusal(&error),
    })
}

fn clocks() -> Result<(EvaluationClock, WallTime), ActionState> {
    let host: Host = Host::open().map_err(|_| ActionState::Unavailable(Unavailable::Clock))?;
    clocks_of(&host)
}

pub(super) fn clocks_of(host: &Host) -> Result<(EvaluationClock, WallTime), ActionState> {
    client::control_time(host.context()).map_err(|_| ActionState::Unavailable(Unavailable::Clock))
}

fn write<R>(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    change: Change<R>,
    wall: WallTime,
) -> Result<(Acknowledged<R>, bool), ActionState> {
    client::write_authority(journal, stored, change, wall).map_err(|error| match error {
        OperationJournalError::Conflict => ActionState::refused("authority_record_changed"),
        other => journal_refusal(&other),
    })
}

/// A request of the window with `body`, a new identity, and the time now.
fn queued_request(body: RequestBody) -> Result<QueuedRequest, ActionState> {
    Ok(QueuedRequest {
        request_id: RequestId::new(client::new_id("gui-request"))
            .map_err(|_| ActionState::refused("identity_unavailable"))?,
        principal: client::principal(ClientRole::Gui),
        body,
        enqueued_at: WallTime::try_from(SystemTime::now())
            .map_err(|_| ActionState::Unavailable(Unavailable::Clock))?,
    })
}

/// Writes `body` to the queue of `journal` and gives the identity of the
/// request.
fn enqueue(journal: &mut OperationJournal, body: RequestBody) -> Result<RequestId, ActionState> {
    let request: QueuedRequest = queued_request(body)?;
    journal
        .enqueue_request(&request)
        .map_err(|error| journal_refusal(&error))?;
    Ok(request.request_id)
}

/// Writes `body` to the queue of `journal` and waits for its completion.
/// A rejection is a refusal with the code of the coordinator. After the
/// write, a wait with no answer is [`ActionState::Queued`] and never a
/// refusal: the request is in the queue, and the agent can still decide it.
fn send_on(
    journal: &mut OperationJournal,
    path: &Path,
    body: RequestBody,
    wait: Duration,
) -> Result<RequestCompletion, ActionState> {
    let request_id: RequestId = enqueue(journal, body)?;
    answer_of(client::wait_for_completion(
        journal,
        path,
        &request_id,
        wait,
    ))
}

/// The answer to a request that is in the queue: a rejection is a refusal,
/// and a wait that read no completion is [`ActionState::Queued`].
fn answer_of(wait: Result<RequestCompletion, WaitError>) -> Result<RequestCompletion, ActionState> {
    match wait {
        Ok(RequestCompletion::Rejected { error }) => Err(ActionState::refused(error.code.as_str())),
        Ok(completion) => Ok(completion),
        Err(WaitError::Pending | WaitError::CoordinatorStopped | WaitError::Journal(_)) => {
            Err(ActionState::Queued)
        }
    }
}

/// The state of a stop after the completion of its apply request at `now`.
fn admission_of(completion: RequestCompletion, now: Instant) -> ActionState {
    match completion {
        RequestCompletion::Operation { operation_id } => ActionState::WaitingForExit {
            operation: operation_id.to_string(),
            since: now,
        },
        RequestCompletion::Rejected { error } => ActionState::refused(error.code.as_str()),
        _ => ActionState::refused(UNEXPECTED_COMPLETION),
    }
}

/// The refusal of a failed open of an existing journal.
pub(super) fn existing_journal_refusal(error: &observe::ExistingJournalError) -> ActionState {
    match error {
        observe::ExistingJournalError::Open(error) => journal_refusal(error),
        _ => ActionState::refused("journal_unavailable"),
    }
}

/// The refusal of a journal failure.
pub(super) fn journal_refusal(error: &OperationJournalError) -> ActionState {
    ActionState::refused(match error {
        OperationJournalError::Busy(_) => "journal_busy",
        OperationJournalError::QueueFull { .. } => "queue_full",
        OperationJournalError::AdmissionStopped(_) | OperationJournalError::Full(_) => {
            "journal_full"
        }
        OperationJournalError::Conflict => "journal_conflict",
        OperationJournalError::NotFound => "operation_not_found",
        OperationJournalError::NewerVersion { .. } | OperationJournalError::OlderVersion { .. } => {
            JOURNAL_VERSION_NOT_SUPPORTED
        }
        _ => "journal_unavailable",
    })
}

const fn enable_code(refusal: &EnableRefusal) -> &'static str {
    match refusal {
        EnableRefusal::WrongPrincipal => "wrong_principal",
        EnableRefusal::NoActiveRevision => "no_active_policy_revision",
        EnableRefusal::ReviewedRevisionRequired => "reviewed_revision_required",
        EnableRefusal::RevisionConflict { .. } => "revision_conflict",
        EnableRefusal::ObserveProfile => "observe_profile",
        EnableRefusal::GuardNotRequested => "guard_not_requested",
        EnableRefusal::AcceptanceMismatch { .. } => "acceptance_mismatch",
        EnableRefusal::GrantIdInUse => "identity_unavailable",
    }
}

/// The name of a guard in a sentence.
#[must_use]
pub fn policy_label(policy: PolicyId) -> String {
    policy.as_str().replace('_', " ")
}

fn operation_id(text: &str) -> Result<OperationId, ActionState> {
    OperationId::new(text).map_err(|_| ActionState::refused("operation_not_found"))
}

/// The processes that `plan` binds, with the identity evidence of the plan
/// and the names of the snapshot.
pub(super) fn plan_targets(plan: &Plan, snapshot: &ProcessSnapshot) -> Vec<StopTarget> {
    plan.targets
        .iter()
        .filter_map(|target| target.binding.processes())
        .flatten()
        .map(|process| stop_target(process, snapshot))
        .collect()
}

/// The note of an attributed member outside the bundle of the application
/// `name` that the plans of the default membership leave out: its PID and
/// its name.
fn outside_note(record: &ProcessRecord, name: &str) -> String {
    let label: String = record
        .display_label()
        .unwrap_or_else(|| "no name".to_owned());
    format!(
        "PID {} ({label}) is not in the plans: macOS attributes it to {name}, and it runs from outside the bundle of the application.",
        record.identity.pid.get()
    )
}

/// One bound process as the dialog shows it.
fn stop_target(process: &ProcessIdentity, snapshot: &ProcessSnapshot) -> StopTarget {
    let executable = process.executable.as_ref();
    StopTarget {
        pid: process.pid.get(),
        name: snapshot
            .find_pid(process.pid)
            .and_then(ProcessRecord::display_label)
            .unwrap_or_else(|| format!("PID {}", process.pid.get())),
        start_time: process.start_time.get(),
        uid: process.uid.get(),
        executable: executable.map(|executable| executable.path.display_label()),
        file: executable
            .and_then(|executable| executable.file.as_ref())
            .map(|file| format!("device {}, inode {}", file.device.get(), file.inode.get())),
        signature: executable
            .and_then(|executable| executable.code_signature.as_ref())
            .map(|signature| match &signature.team_identifier {
                Some(team) => format!("{} ({team})", signature.signing_identifier),
                None => signature.signing_identifier.clone(),
            }),
    }
}

/// The wall-clock time at which `plan` expires: its creation time plus its
/// monotonic lifetime.
pub(super) fn expiry_wall(plan: &Plan) -> SystemTime {
    let validity = &plan.validity;
    let lifetime: u64 = validity
        .expires_at
        .get()
        .saturating_sub(validity.created_at.get());
    let created: SystemTime = crate::data::live_records::system_time(validity.created_wall);
    // A lifetime out of range shows the plans as expired; the expiry check
    // before the record of the plan decides.
    created
        .checked_add(Duration::from_nanos(lifetime))
        .unwrap_or(created)
}

/// The outcome of a cleanup operation from its sealed plan, its target
/// results, and its resource observations. The removed bytes are the sealed
/// sizes of the file targets whose removal the executor verified: a target
/// result has no byte count.
pub(super) fn outcome_of(
    plan: &Plan,
    results: &[svalnir_core::action::TargetResult],
    effects: &[ResourceEffect],
) -> CleanupOutcome {
    let verified = |target: &svalnir_core::id::TargetId| {
        results
            .iter()
            .any(|result| &result.target_id == target && result.effect.is_verified())
    };
    let mut removed: Option<u64> = None;
    for target in &plan.targets {
        if let TargetBinding::File(file) = &target.binding {
            let sum: u64 = removed.unwrap_or(0);
            removed = Some(if verified(&target.target_id) {
                sum.saturating_add(file.charge.work_bytes.get())
            } else {
                sum
            });
        }
    }
    let mut outcome = CleanupOutcome {
        to_trash: matches!(
            svalnir_core::plan::mode_of(plan),
            Some(svalnir_core::plan::PlanMode::Cleanup(
                svalnir_core::plan::CleanupMode::Trash
            ))
        ),
        targets: plan.targets.len(),
        verified_targets: plan
            .targets
            .iter()
            .filter(|target| verified(&target.target_id))
            .count(),
        removed_bytes: removed,
        scope: None,
        capacity: None,
        capacity_settled: true,
    };
    for effect in effects {
        match effect {
            ResourceEffect::Capacity(capacity) => {
                outcome.capacity = Some((
                    observed_bytes(capacity.before()),
                    observed_bytes(capacity.after()),
                ));
                outcome.capacity_settled = capacity.after_sample().state
                    == svalnir_core::action::AfterSampleState::Settled;
            }
            ResourceEffect::ScopeAllocation(scope) => {
                let private = |measurement: &svalnir_core::action::ScopeMeasurement| {
                    measurement.private_allocated_bytes.map_or_else(
                        || Measured::Unavailable("private size not measured".to_owned()),
                        |bytes| Measured::Value(bytes.get()),
                    )
                };
                outcome.scope = Some((
                    private(scope.before()),
                    scope.after().map_or_else(
                        || Measured::Unavailable("no measurement after the command".to_owned()),
                        private,
                    ),
                ));
            }
            _ => {}
        }
    }
    outcome
}

/// The text of the built-in template.
const TEMPLATE_DOCUMENT: &str = "schema_version = 1\n";

/// The document that an exclusion change starts from, and the revision that
/// the change expects: the text of the revision in effect, or the template
/// with no revision.
fn exclusion_base(
    journal: &OperationJournal,
    stored: &StoredAuthority,
) -> Result<(String, Option<PolicyRevisionId>), ActionState> {
    if stored.state.active.is_none() {
        return Ok((TEMPLATE_DOCUMENT.to_owned(), None));
    }
    let active: ActiveConfig =
        client::active_config(journal, &stored.state).map_err(|error| match error {
            ActiveConfigError::NoActiveRevision => {
                ActionState::refused("no_active_policy_revision")
            }
            ActiveConfigError::Journal(error) => journal_refusal(&error),
            ActiveConfigError::SourceNotUsable => {
                ActionState::refused("policy_revision_source_not_usable")
            }
        })?;
    Ok((active.text, Some(active.active.revision.revision_id)))
}

/// One change of a path exclusion.
struct ExclusionChange<'a> {
    path: &'a str,
    scope: ExclusionScope,
    add: bool,
    principal: svalnir_core::process::Uid,
    home: Option<&'a Path>,
    wall: WallTime,
}

/// Adds or removes one path exclusion: a new document of the revision in
/// effect, validated and activated with the shared activation of the agent
/// library, as `svalnir config exclusions add` and `remove` do. Each
/// refusal has the code of the CLI.
fn exclude(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    change: &ExclusionChange<'_>,
) -> Result<(ActionState, bool), ActionState> {
    let (base, expected) = exclusion_base(journal, stored)?;
    let edited = if change.add {
        add_exclusion(&base, change.scope, change.path)
    } else {
        remove_exclusion(&base, change.scope, change.path, change.home)
    };
    let text: String = edited.map_err(|error| ActionState::Refused {
        code: error.code().to_owned(),
        reason: capitalized(&error.to_string()),
    })?;
    let sentence: String = format!(
        "{} {}",
        if change.add {
            "Excluded"
        } else {
            "The exclusion is removed for"
        },
        change.path
    );
    activate_document(
        journal,
        stored,
        (&text, expected),
        (change.principal, change.wall),
        |revision| {
            format!("{sentence}: revision {revision} is in effect with the new exclusion list.")
        },
    )
}

/// Adds or removes one entry of `[protections].protected_executable_paths`
/// (`GUI-01`): a new document of the revision in effect that differs in that
/// one entry, validated and activated with the shared activation of the
/// agent library, as an exclusion is. Each refusal has the code of the CLI.
fn protect(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    (path, add): (&str, bool),
    (principal, wall): (svalnir_core::process::Uid, WallTime),
) -> Result<(ActionState, bool), ActionState> {
    let (base, expected) = exclusion_base(journal, stored)?;
    let edited = if add {
        add_protected_executable(&base, path)
    } else {
        remove_protected_executable(&base, path)
    };
    let text: String = edited.map_err(|error| ActionState::Refused {
        code: error.code().to_owned(),
        reason: capitalized(&error.to_string()),
    })?;
    let sentence: String = if add {
        format!("Protected {path}")
    } else {
        format!("The protection is removed for {path}")
    };
    activate_document(
        journal,
        stored,
        (&text, expected),
        (principal, wall),
        |revision| {
            format!(
                "{sentence}: revision {revision} is in effect with the new list of protected executables."
            )
        },
    )
}

/// Writes the choice of `[scan].guarded_folders` (`ACC-04`): a new document
/// of the revision in effect, validated and activated as an exclusion is.
fn choose_folders(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    include: &[GuardedFolder],
    principal: svalnir_core::process::Uid,
    wall: WallTime,
) -> Result<(ActionState, bool), ActionState> {
    let (base, expected) = exclusion_base(journal, stored)?;
    let text: String =
        set_guarded_folders(&base, include).map_err(|error| ActionState::Refused {
            code: error.code().to_owned(),
            reason: capitalized(&error.to_string()),
        })?;
    let names: Vec<&str> = include.iter().map(|folder| folder.folder_name()).collect();
    let opened: String = if names.is_empty() {
        "A scan opens no guarded folder".to_owned()
    } else {
        format!("A scan opens {}", names.join(", "))
    };
    activate_document(
        journal,
        stored,
        (&text, expected),
        (principal, wall),
        |revision| format!("{opened}: revision {revision} is in effect with the new choice."),
    )
}

/// Validates `text` and activates it as a new revision with the shared
/// activation of the agent library. Each refusal has the code of the CLI.
fn activate_document(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    (text, expected): (&str, Option<PolicyRevisionId>),
    (principal, now): (svalnir_core::process::Uid, WallTime),
    sentence: impl FnOnce(&PolicyRevisionId) -> String,
) -> Result<(ActionState, bool), ActionState> {
    let config: ValidatedConfig = svalnir_core::config::parse_and_validate(text)
        .result
        .map_err(|_| ActionState::refused("invalid_configuration"))?;
    let registry: ReviewedRules =
        ReviewedRules::new().map_err(|_| ActionState::refused("rule_registry_unavailable"))?;
    let revision_id: PolicyRevisionId = PolicyRevisionId::new(client::new_id("rev"))
        .map_err(|_| ActionState::refused("identity_unavailable"))?;
    let proposal = RevisionProposal {
        text,
        config: &config,
        expected,
        revision_id: revision_id.clone(),
        principal,
        now,
    };
    match activate_revision(journal, stored, &proposal, &registry) {
        Ok((_, written)) => Ok((accepted(sentence(&revision_id)), written)),
        Err(ActivationError::Refused(refusal)) => Err(ActionState::refused(match refusal {
            ActivationRefusal::RevisionConflict { .. } => "revision_conflict",
            ActivationRefusal::WrongPrincipal => "wrong_principal",
            ActivationRefusal::RevisionIdInUse => "identity_unavailable",
            ActivationRefusal::Scope(_) => "invalid_configuration",
        })),
        Err(ActivationError::Record(error) | ActivationError::Write { error, .. }) => {
            Err(journal_refusal(&error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_support::{Child, stop_plan};
    use svalnir_agent::journal::{CoordinatorLock, CoordinatorRole};
    use svalnir_core::{
        action::{ActionError, ActionStage, DispatchState, ErrorCode, ErrorFamily},
        id::{ExecutorEpochId, OperationId},
    };

    /// A request that is in the queue is never reported as refused when
    /// the wait reads no answer: the agent can still decide it.
    #[test]
    fn a_queued_request_with_no_answer_is_not_a_refusal() {
        for wait in [
            WaitError::Pending,
            WaitError::CoordinatorStopped,
            WaitError::Journal(OperationJournalError::Conflict),
        ] {
            let answer = answer_of(Err(wait));
            assert!(matches!(answer, Err(ActionState::Queued)), "{answer:?}");
        }
        let queued: String = ActionState::Queued.sentence(Instant::now());
        assert!(!queued.contains("Nothing changed"), "{queued}");
    }
    /// A temporary directory that is private, as a state directory must be.
    /// The `tempfile` crate makes it with the mode of the umask.
    fn private_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|error| panic!("{error}"));
        }
        directory
    }

    /// A temporary state directory with a journal.
    fn state_directory() -> (tempfile::TempDir, PathBuf) {
        let directory = private_tempdir();
        let path: PathBuf = journal_path(directory.path());
        OperationJournal::open(&path, &JournalOptions::default())
            .unwrap_or_else(|error| panic!("journal: {error}"));
        (directory, path)
    }

    /// The authority record of the journal at `path`.
    fn stored_authority(path: &Path) -> StoredAuthority {
        let journal = observe::open_existing_journal_read_only(path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        observe::read_authority(&journal, observe::current_uid())
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn accepted_detail(state: &ActionState) -> &str {
        match state {
            ActionState::Accepted { detail } => detail,
            other => panic!("not accepted: {other:?}"),
        }
    }

    /// `ACC-04`: the window writes the choice of the guarded folders as a
    /// new revision through the activation of `config apply`, and a scan
    /// reads it from the revision in effect.
    /// The entries of `[protections].protected_executable_paths` of the
    /// revision in effect of the journal at `path`.
    fn protected_executables(path: &Path) -> Vec<String> {
        let journal = observe::open_existing_journal_read_only(path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        let stored: StoredAuthority =
            read_authority(&journal).unwrap_or_else(|state| panic!("{state:?}"));
        client::active_config(&journal, &stored.state)
            .unwrap_or_else(|error| panic!("{error}"))
            .config
            .protections()
            .protected_executable_paths
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// `GUI-01`: an add and a remove of a protected executable each give a
    /// new validated revision in effect that differs in that one entry.
    #[test]
    fn a_protection_of_an_executable_is_a_new_validated_revision() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let added = port.submit(&Action::Protect {
            path: "/Users/fixture/.local/bin/devserver".to_owned(),
            add: true,
        });
        assert!(
            accepted_detail(&added)
                .starts_with("Protected /Users/fixture/.local/bin/devserver: revision "),
            "{added:?}"
        );
        let first = stored_authority(&path).state.active.map_or_else(
            || panic!("no revision"),
            |active| active.revision.revision_id,
        );
        assert_eq!(
            protected_executables(&path),
            ["/Users/fixture/.local/bin/devserver"]
        );
        // The same entry again is refused with the code of the CLI, and no
        // revision is made.
        let again = port.submit(&Action::Protect {
            path: "/Users/fixture/.local/bin/devserver".to_owned(),
            add: true,
        });
        assert!(matches!(again, ActionState::Refused { .. }), "{again:?}");
        let removed = port.submit(&Action::Protect {
            path: "/Users/fixture/.local/bin/devserver".to_owned(),
            add: false,
        });
        assert!(
            accepted_detail(&removed).starts_with("The protection is removed for "),
            "{removed:?}"
        );
        let second = stored_authority(&path).state.active.map_or_else(
            || panic!("no revision"),
            |active| active.revision.revision_id,
        );
        assert_ne!(first, second);
        assert_eq!(protected_executables(&path), Vec::<String>::new());
    }

    #[test]
    fn a_choice_of_the_guarded_folders_is_a_new_revision_in_effect() {
        use svalnir_agent::client::storage::{FolderChoice, folder_choice_in_effect};
        let (directory, path) = state_directory();
        assert_eq!(
            folder_choice_in_effect(directory.path()),
            Ok(FolderChoice::NotChosen)
        );
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::GuardedFolders {
            include: vec![GuardedFolder::Documents],
        });
        assert!(
            accepted_detail(&state).starts_with("A scan opens Documents: revision "),
            "{state:?}"
        );
        assert!(stored_authority(&path).state.active.is_some());
        assert_eq!(
            folder_choice_in_effect(directory.path()),
            Ok(FolderChoice::Chosen(vec![GuardedFolder::Documents]))
        );
        // A second choice replaces the first, from the revision in effect.
        let state = port.submit(&Action::GuardedFolders {
            include: Vec::new(),
        });
        assert!(
            accepted_detail(&state).starts_with("A scan opens no guarded folder"),
            "{state:?}"
        );
        assert_eq!(
            folder_choice_in_effect(directory.path()),
            Ok(FolderChoice::Chosen(Vec::new()))
        );
    }

    #[test]
    fn a_deletion_of_the_history_needs_no_agent_and_uses_the_shared_count() {
        // A journal with no operation: the count is empty, and the deletion
        // deletes nothing and makes no catalog store.
        let (directory, _path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let (_, now) = clocks().unwrap();
        let before = WallTime::from_unix(now.unix_seconds() - 2 * 86_400, 0).unwrap();
        let count = port.prune_count(before).unwrap();
        assert!(count.is_empty());
        let state = port.submit(&Action::PruneHistory { before });
        assert_eq!(
            accepted_detail(&state),
            "Deleted 0 settled operations, 0 plans, 0 requests, and 0 metric samples."
        );
        assert!(!directory.path().join("catalog.sqlite").exists());
        // A time of less than one day before the present time is refused.
        assert!(matches!(
            port.prune_count(now),
            Err(ActionState::Refused { code, .. }) if code == "invalid_arguments"
        ));
        // No state directory: unavailable.
        assert!(matches!(
            LivePort::new(None).prune_count(before),
            Err(ActionState::Unavailable(Unavailable::NoStateDirectory))
        ));
    }

    #[test]
    fn no_agent_refuses_a_queued_request_and_writes_nothing() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let cancel = port.submit(&Action::Cancel {
            operation: "op-1".to_owned(),
        });
        assert_eq!(cancel, ActionState::Unavailable(Unavailable::NoAgent));
        let rearm = port.submit(&Action::Rearm {
            policy: PolicyId::MemoryGuard,
            incident: "incident-1".to_owned(),
            generation: 1,
        });
        assert_eq!(rearm, ActionState::Unavailable(Unavailable::NoAgent));
        assert_eq!(stored_authority(&path).revision, 0, "no record was written");
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
    }

    /// `SES-08` and `SES-09`: with no agent, the stop of leftovers and the
    /// end of a session make no plan, record nothing, and send nothing.
    #[test]
    fn no_agent_refuses_a_session_stop_and_writes_nothing() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        for stop in [
            super::super::SessionStop::Leftovers { session: None },
            super::super::SessionStop::Leftovers {
                session: Some("ses-claude_code-closed".to_owned()),
            },
            super::super::SessionStop::End {
                session: "ses-claude_code-4242-1".to_owned(),
                title: "alpha".to_owned(),
            },
        ] {
            let prepared = port.prepare_session_stop(&stop);
            assert!(
                matches!(
                    prepared,
                    Err(ActionState::Unavailable(Unavailable::NoAgent))
                ),
                "{prepared:?}"
            );
        }
        // A plan of a session stop that a dialog showed earlier is not sent
        // either. The child gets no signal.
        let mut child: Child = Child::start();
        let plan: Plan = stop_plan(&mut child, "plan-leftovers-1", Duration::ZERO);
        let proposal = Arc::new(StopProposal {
            membership: GroupMembership::Bundle,
            outside: 0,
            instance: "leftovers:all".to_owned(),
            name: "all leftovers".to_owned(),
            targets: Vec::new(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
            quit: Some(Arc::new(plan)),
            force: None,
            scope: crate::actions::StopScope::Leftovers,
            notes: Vec::new(),
        });
        let state = port.submit(&Action::Stop {
            proposal,
            force: false,
        });
        assert_eq!(state, ActionState::Unavailable(Unavailable::NoAgent));
        assert!(
            child.0.try_wait().ok().flatten().is_none(),
            "the child got a signal"
        );
        assert_eq!(stored_authority(&path).revision, 0, "no record was written");
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
    }

    #[test]
    fn no_agent_writes_the_pause_and_the_resume_directly_as_the_cli_does() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let paused = port.submit(&Action::Pause {
            duration: Some(Duration::from_secs(3600)),
        });
        assert!(
            accepted_detail(&paused).ends_with(AuthorityPath::NoAgent.sentence()),
            "{paused:?}"
        );
        let stored = stored_authority(&path);
        assert!(stored.state.pause.is_some());
        assert_eq!(stored.revision, 1);
        let resumed = port.submit(&Action::Resume);
        assert!(
            accepted_detail(&resumed).ends_with(AuthorityPath::NoAgent.sentence()),
            "{resumed:?}"
        );
        assert!(stored_authority(&path).state.pause.is_none());
        // A second resume needs no change and writes nothing.
        let again = port.submit(&Action::Resume);
        assert!(
            accepted_detail(&again).ends_with(super::super::NOTHING_WRITTEN),
            "{again:?}"
        );
        assert_eq!(stored_authority(&path).revision, 2);
    }

    /// REL-13: a journal of an earlier or a later version is refused with
    /// a reason that names the set-aside command, and the window changes
    /// no byte of it. The test writes the version into the `user_version`
    /// field of the database header (offset 60, big-endian).
    #[test]
    fn a_journal_of_a_different_version_is_refused_and_not_changed() {
        use svalnir_agent::journal::JOURNAL_VERSION;
        for version in [JOURNAL_VERSION - 1, JOURNAL_VERSION + 1] {
            let (directory, path) = state_directory();
            let mut bytes: Vec<u8> = std::fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
            bytes[60..64].copy_from_slice(&version.to_be_bytes());
            std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));
            let port = LivePort::new(Some(directory.path().to_owned()));
            for action in [
                Action::Pause { duration: None },
                Action::Resume,
                Action::Disable {
                    policy: PolicyId::MemoryGuard,
                },
            ] {
                match port.submit(&action) {
                    ActionState::Refused { code, reason } => {
                        assert_eq!(code, JOURNAL_VERSION_NOT_SUPPORTED, "{action:?}");
                        assert!(reason.contains("svalnir state set-aside"), "{reason}");
                    }
                    other => panic!("{action:?}: {other:?}"),
                }
                assert_eq!(
                    std::fs::read(&path).unwrap_or_else(|e| panic!("{e}")),
                    bytes,
                    "{action:?}"
                );
            }
        }
    }

    #[test]
    fn no_agent_refuses_an_enable_with_no_revision_and_writes_nothing() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Enable {
            policy: PolicyId::DiskGuard,
            revision: "rev-1".to_owned(),
            classes: Vec::new(),
        });
        assert_eq!(state, ActionState::refused("no_active_policy_revision"));
        let disabled = port.submit(&Action::Disable {
            policy: PolicyId::DiskGuard,
        });
        assert!(
            accepted_detail(&disabled).ends_with(super::super::NOTHING_WRITTEN),
            "{disabled:?}"
        );
        assert_eq!(stored_authority(&path).revision, 0, "no record was written");
    }

    #[test]
    fn a_changed_record_is_refused_and_not_replaced() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let mut journal = OperationJournal::open(&path, &JournalOptions::default())
            .unwrap_or_else(|error| panic!("{error}"));
        let stored = observe::read_authority(&journal, observe::current_uid())
            .unwrap_or_else(|error| panic!("{error}"));
        let (clock, wall) = clocks().unwrap_or_else(|state| panic!("{state:?}"));
        let change = pause(
            &stored.state,
            &PauseRequest {
                principal: observe::current_uid(),
                duration: None,
            },
            &ControlClock {
                clock: &clock,
                wall,
            },
        )
        .unwrap_or_else(|refusal| panic!("{refusal:?}"));
        // A different process writes a record after the read of `stored`.
        drop(port.submit(&Action::Pause { duration: None }));
        let state = write(&mut journal, &stored, change, wall).map(|_| ());
        assert_eq!(state, Err(ActionState::refused("authority_record_changed")));
        assert_eq!(stored_authority(&path).revision, 1);
    }

    #[test]
    fn a_client_coordinator_is_not_the_agent() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Client)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        assert_eq!(
            port.submit(&Action::Cancel {
                operation: "op-1".to_owned()
            }),
            ActionState::Unavailable(Unavailable::OtherCoordinator)
        );
        let paused = port.submit(&Action::Pause { duration: None });
        assert!(
            accepted_detail(&paused).ends_with(AuthorityPath::OtherCoordinator.sentence()),
            "{paused:?}"
        );
    }

    #[test]
    fn no_state_directory_is_unavailable() {
        let port = LivePort::new(None);
        assert_eq!(
            port.submit(&Action::Resume),
            ActionState::Unavailable(Unavailable::NoStateDirectory)
        );
        assert!(port.operation_state("op-1").is_none());
    }

    #[test]
    fn a_pause_with_no_state_directory_makes_it_and_the_journal_as_the_cli_does() {
        let parent = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        // The state directory of `SVALNIR_STATE_DIR` and its parent do not
        // exist yet.
        let directory: PathBuf = parent.path().join("missing").join("state");
        let path: PathBuf = journal_path(&directory);
        let port = LivePort::new(Some(directory.clone()));
        let paused = port.submit(&Action::Pause { duration: None });
        assert!(
            accepted_detail(&paused).ends_with(AuthorityPath::NoAgent.sentence()),
            "{paused:?}"
        );
        assert!(client::is_private_directory(&directory));
        let stored = stored_authority(&path);
        assert!(stored.state.pause.is_some(), "the pause reads back");
        assert_eq!(stored.revision, 1);
        // The window took no coordinator lock.
        assert_eq!(client::agent_presence(&path), AgentPresence::Absent);
    }

    #[test]
    fn a_resume_and_a_disable_with_no_journal_make_it_and_write_nothing_else() {
        let directory = private_tempdir();
        let path: PathBuf = journal_path(directory.path());
        let port = LivePort::new(Some(directory.path().to_owned()));
        let resumed = port.submit(&Action::Resume);
        assert!(
            accepted_detail(&resumed).ends_with(super::super::NOTHING_WRITTEN),
            "{resumed:?}"
        );
        assert!(path.exists());
        let disabled = port.submit(&Action::Disable {
            policy: PolicyId::DiskGuard,
        });
        assert!(
            accepted_detail(&disabled).ends_with(super::super::NOTHING_WRITTEN),
            "{disabled:?}"
        );
        assert_eq!(stored_authority(&path).revision, 0, "no record was written");
    }

    #[test]
    fn no_journal_still_refuses_an_enable_and_each_queued_request_and_makes_nothing() {
        let parent = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let directory: PathBuf = parent.path().join("state");
        let port = LivePort::new(Some(directory.clone()));
        assert_eq!(
            port.submit(&Action::Enable {
                policy: PolicyId::DiskGuard,
                revision: "rev-1".to_owned(),
                classes: Vec::new(),
            }),
            ActionState::refused("no_active_policy_revision")
        );
        assert_eq!(
            port.submit(&Action::Cancel {
                operation: "op-1".to_owned(),
            }),
            ActionState::Unavailable(Unavailable::NoAgent)
        );
        assert_eq!(
            port.submit(&Action::Acknowledge {
                operation: "op-1".to_owned(),
            }),
            ActionState::Unavailable(Unavailable::NoAgent)
        );
        assert_eq!(
            port.submit(&Action::Rearm {
                policy: PolicyId::MemoryGuard,
                incident: "incident-1".to_owned(),
                generation: 1,
            }),
            ActionState::Unavailable(Unavailable::NoAgent)
        );
        assert!(!directory.exists(), "no state directory was made");
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_that_is_not_private_is_refused_and_no_journal_is_made() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        assert_eq!(
            port.submit(&Action::Pause { duration: None }),
            ActionState::refused("state_directory_not_private")
        );
        assert!(!journal_path(directory.path()).exists());
    }

    #[test]
    fn a_pause_with_the_agent_is_in_the_authority_record() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Pause {
            duration: Some(Duration::from_secs(3600)),
        });
        assert!(
            accepted_detail(&state).ends_with(AuthorityPath::Agent.sentence()),
            "{state:?}"
        );
        let journal = observe::open_existing_journal_read_only(&path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        let stored = observe::read_authority(&journal, observe::current_uid())
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(stored.state.pause.is_some());
        drop(journal);
        let resumed = port.submit(&Action::Resume);
        assert!(
            matches!(resumed, ActionState::Accepted { .. }),
            "{resumed:?}"
        );
    }

    #[test]
    fn an_enable_with_no_revision_is_refused_with_its_code() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Enable {
            policy: PolicyId::DiskGuard,
            revision: "rev-1".to_owned(),
            classes: Vec::new(),
        });
        assert_eq!(state, ActionState::refused("no_active_policy_revision"));
        let prepared = port.prepare_stop("app-1", "Editor", GroupMembership::Bundle);
        assert!(
            matches!(&prepared, Err(ActionState::Refused { code, .. }) if code == "no_active_policy_revision"),
            "{prepared:?}"
        );
    }

    /// Plays the agent on the journal at `path`: it claims the next request
    /// and completes it with `completion`.
    fn serve_one(path: &Path, completion: RequestCompletion) -> std::thread::JoinHandle<()> {
        let path: PathBuf = path.to_owned();
        std::thread::spawn(move || {
            let mut journal = OperationJournal::open(&path, &JournalOptions::default())
                .unwrap_or_else(|error| panic!("{error}"));
            let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
                .unwrap_or_else(|error| panic!("{error}"));
            let epoch =
                ExecutorEpochId::new("agent-test").unwrap_or_else(|error| panic!("{error}"));
            journal
                .begin_coordination(&lock, &epoch, WallTime::UNIX_EPOCH)
                .unwrap_or_else(|error| panic!("{error}"));
            for _ in 0..200 {
                if let Some(claimed) = journal
                    .claim_next_request(&epoch)
                    .unwrap_or_else(|error| panic!("{error}"))
                {
                    journal
                        .complete_request(&claimed.request.request_id, &epoch, &completion)
                        .unwrap_or_else(|error| panic!("{error}"));
                    // The lock stays held while the client reads.
                    std::thread::sleep(Duration::from_millis(300));
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("no request came");
        })
    }

    fn rejection(code: &str) -> RequestCompletion {
        RequestCompletion::Rejected {
            error: ActionError {
                code: ErrorCode::new(code).unwrap_or_else(|error| panic!("{error}")),
                family: ErrorFamily::Request,
                stage: ActionStage::Admission,
                dispatch: DispatchState::NotSubmitted,
                plan_id: None,
                operation_id: None,
                step_id: None,
            },
        }
    }

    /// Waits until the test agent holds the lock.
    fn wait_for_agent(path: &Path) {
        for _ in 0..200 {
            if client::agent_presence(path) == AgentPresence::Agent {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the test agent did not take the lock");
    }

    #[test]
    fn a_rejected_request_is_refused_with_the_code_of_the_coordinator() {
        let (directory, path) = state_directory();
        let agent = serve_one(&path, rejection("operation_not_found"));
        wait_for_agent(&path);
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Acknowledge {
            operation: "op-1".to_owned(),
        });
        assert_eq!(state, ActionState::refused("operation_not_found"));
        agent
            .join()
            .unwrap_or_else(|_| panic!("the test agent failed"));
    }

    #[test]
    fn a_served_cancel_is_accepted() {
        let (directory, path) = state_directory();
        let agent = serve_one(
            &path,
            RequestCompletion::Stopped {
                fence: StopFence::Durable,
            },
        );
        wait_for_agent(&path);
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Cancel {
            operation: "op-1".to_owned(),
        });
        assert!(matches!(state, ActionState::Accepted { .. }), "{state:?}");
        agent
            .join()
            .unwrap_or_else(|_| panic!("the test agent failed"));
    }

    /// A journal at `path` with one admitted stop operation of a child of
    /// the test that no executor runs. The child gets no signal.
    fn admitted_operation(path: &Path) -> (OperationId, Child) {
        let mut journal = OperationJournal::open(path, &JournalOptions::default())
            .unwrap_or_else(|error| panic!("{error}"));
        let mut child = Child::start();
        let plan = stop_plan(&mut child, "plan-cancel-1", Duration::from_secs(60));
        let lock = CoordinatorLock::try_acquire(path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let epoch = ExecutorEpochId::new("epoch-test").unwrap_or_else(|error| panic!("{error}"));
        journal
            .begin_coordination(&lock, &epoch, WallTime::UNIX_EPOCH)
            .unwrap_or_else(|error| panic!("{error}"));
        journal
            .complete_reconciliation(&epoch)
            .unwrap_or_else(|error| panic!("{error}"));
        journal
            .try_record_plan(&plan)
            .unwrap_or_else(|error| panic!("{error}"));
        let operation = svalnir_core::action::Operation::admit(
            &plan,
            OperationId::new("op-cancel-1").unwrap_or_else(|error| panic!("{error}")),
            epoch,
            svalnir_core::action::Durability::Durable,
            WallTime::UNIX_EPOCH,
        )
        .unwrap_or_else(|error| panic!("{error:?}"));
        let approval = PlanApproval {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
        };
        journal
            .try_admit(&approval, &client::principal(ClientRole::Gui), &operation)
            .unwrap_or_else(|error| panic!("{error}"));
        (operation.operation_id().clone(), child)
    }

    #[test]
    fn the_window_waits_ten_seconds_for_the_agent_to_serve_a_cancel() {
        let port = LivePort::new(None);
        assert_eq!(port.cancel_wait, Duration::from_secs(10));
        assert_eq!(port.cancel_wait, cancel::CANCEL_WAIT);
    }

    #[test]
    fn a_cancel_that_the_agent_does_not_answer_writes_the_stop_fence() {
        let (directory, path) = state_directory();
        let (operation, _child) = admitted_operation(&path);
        // A holder of the lock that serves no request, in place of an
        // agent that does not answer.
        let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()))
            .with_cancel_wait(Duration::from_millis(200));
        let state = port.submit(&Action::Cancel {
            operation: operation.to_string(),
        });
        let detail: &str = accepted_detail(&state);
        assert!(
            detail.contains("did not answer the cancel in 10 s"),
            "{detail}"
        );
        assert!(detail.contains("wrote the stop fence"), "{detail}");
        drop(lock);
        let journal = observe::open_existing_journal_read_only(&path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        assert_eq!(journal.try_has_stop_fence(&operation).ok(), Some(true));
    }

    #[test]
    fn a_cancel_that_the_agent_refuses_writes_no_fence() {
        let (directory, path) = state_directory();
        let (operation, _child) = admitted_operation(&path);
        let agent = serve_one(&path, rejection("wrong_principal"));
        wait_for_agent(&path);
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Cancel {
            operation: operation.to_string(),
        });
        assert_eq!(state, ActionState::refused("wrong_principal"));
        agent
            .join()
            .unwrap_or_else(|_| panic!("the test agent failed"));
        let journal = observe::open_existing_journal_read_only(&path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        assert_eq!(journal.try_has_stop_fence(&operation).ok(), Some(false));
    }

    #[test]
    fn a_wall_clock_that_goes_back_does_not_make_the_admission_wait_longer() {
        let (directory, path) = state_directory();
        let mut child = Child::start();
        let plan = stop_plan(&mut child, "plan-test-wall", Duration::from_secs(1));
        let lifetime: Duration = Duration::from_nanos(
            plan.validity
                .expires_at
                .get()
                .saturating_sub(plan.validity.created_at.get()),
        );
        // A holder of the lock that admits nothing, in place of an agent.
        let lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let proposal = Arc::new(StopProposal {
            membership: GroupMembership::Bundle,
            outside: 0,
            scope: crate::actions::StopScope::Group,
            notes: Vec::new(),
            instance: "test".to_owned(),
            name: "sleep".to_owned(),
            targets: Vec::new(),
            expires_at: expiry_wall(&plan),
            quit: Some(Arc::new(plan)),
            force: None,
        });
        // The wall clock of the window is one year behind the host.
        let port = LivePort::new(Some(directory.path().to_owned()))
            .with_admission_wait(Duration::from_millis(100))
            .with_wall_clock_back(Duration::from_hours(365 * 24));
        let state = port.submit(&Action::Stop {
            proposal,
            force: false,
        });
        let ActionState::AwaitingAdmission { since, until, .. } = state else {
            panic!("the stop is not followed: {state:?}");
        };
        // The bound is the rest of the plan lifetime on its monotonic
        // clock plus the grace, from a monotonic start: the year does not
        // add to it.
        assert!(
            until <= since + lifetime + ADMISSION_GRACE,
            "{since:?} {until:?} {lifetime:?}"
        );
        assert!(
            until + Duration::from_secs(5) >= since + lifetime + ADMISSION_GRACE,
            "{since:?} {until:?} {lifetime:?}"
        );
        // The wait ends at its monotonic bound, also with the wall clock
        // set back.
        let limit: Duration = crate::data::store::STOP_WAIT_LIMIT;
        let mut actions = super::super::ActionBook::default();
        actions.set(
            super::super::Slot::Stop("test".to_owned()),
            ActionState::AwaitingAdmission {
                request: "request".to_owned(),
                since,
                until,
            },
        );
        assert!(!actions.end_long_waits(until, limit));
        assert!(actions.end_long_waits(until + Duration::from_millis(1), limit));
        drop(lock);
        drop(child);
    }

    #[test]
    fn a_proposal_with_no_plan_is_refused() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        // A proposal with no plan cannot be sent.
        let proposal = Arc::new(StopProposal {
            membership: GroupMembership::Bundle,
            outside: 0,
            scope: crate::actions::StopScope::Group,
            notes: Vec::new(),
            instance: "app-1".to_owned(),
            name: "Editor".to_owned(),
            targets: Vec::new(),
            expires_at: SystemTime::UNIX_EPOCH,
            quit: None,
            force: None,
        });
        let state = port.submit(&Action::Stop {
            proposal,
            force: false,
        });
        assert_eq!(state, ActionState::refused("plan_not_buildable"));
    }

    #[test]
    fn the_listed_targets_are_exactly_the_members_of_the_sealed_plan() {
        let mut child = Child::start();
        let plan = stop_plan(&mut child, "plan-test-targets", Duration::from_secs(0));
        let members: Vec<(i32, u64, u32)> = plan
            .targets
            .iter()
            .filter_map(|target| target.binding.processes())
            .flatten()
            .map(|process| {
                (
                    process.pid.get(),
                    process.start_time.get(),
                    process.uid.get(),
                )
            })
            .collect();
        let host: Host = Host::open().unwrap_or_else(|error| panic!("{error}"));
        let snapshot = collect_processes(&host).unwrap_or_else(|error| panic!("{error}"));
        let listed: Vec<StopTarget> = plan_targets(&plan, &snapshot);
        assert_eq!(
            listed
                .iter()
                .map(|target| (target.pid, target.start_time, target.uid))
                .collect::<Vec<_>>(),
            members
        );
        let pid: i32 = i32::try_from(child.0.id()).unwrap_or_else(|error| panic!("{error}"));
        let target = listed
            .iter()
            .find(|target| target.pid == pid)
            .unwrap_or_else(|| panic!("the child is not listed: {listed:?}"));
        // The child is this test binary, started again.
        let program = std::env::current_exe().unwrap_or_else(|error| panic!("{error}"));
        let name: &str = program
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_else(|| panic!("the test binary has no name"));
        let name: String = format!("/{name}");
        assert!(
            target
                .executable
                .as_deref()
                .is_some_and(|path| path.ends_with(&name)),
            "{target:?}"
        );
        assert!(target.evidence().contains("user "), "{}", target.evidence());
    }

    #[test]
    fn a_stale_plan_is_refused_and_nothing_is_recorded() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let mut child = Child::start();
        let plan = stop_plan(&mut child, "plan-test-stale", Duration::from_secs(600));
        let plan_id = plan.plan_id.clone();
        let proposal = Arc::new(StopProposal {
            membership: GroupMembership::Bundle,
            outside: 0,
            scope: crate::actions::StopScope::Group,
            notes: Vec::new(),
            instance: "test".to_owned(),
            name: "sleep".to_owned(),
            targets: Vec::new(),
            expires_at: expiry_wall(&plan),
            quit: Some(Arc::new(plan)),
            force: None,
        });
        assert!(proposal.expired(SystemTime::now()));
        let port = LivePort::new(Some(directory.path().to_owned()));
        let state = port.submit(&Action::Stop {
            proposal,
            force: false,
        });
        assert_eq!(state, ActionState::refused("plan_expired"));
        let journal = observe::open_existing_journal_read_only(&path)
            .unwrap_or_else(|error| panic!("{error}"))
            .unwrap_or_else(|| panic!("no journal"));
        assert!(
            journal
                .operation_of_plan(&plan_id)
                .unwrap_or_else(|error| panic!("{error}"))
                .is_none()
        );
        drop(child);
    }

    #[test]
    fn a_stop_that_is_not_admitted_in_the_wait_is_followed_until_its_admission() {
        let (directory, path) = state_directory();
        let mut child = Child::start();
        let plan = stop_plan(&mut child, "plan-test-late", Duration::from_secs(1));
        let (admit, admitted) = std::sync::mpsc::channel::<()>();
        // The test agent claims the request only after the wait of the
        // client ended, and admits it as `op-late`.
        let agent_path: PathBuf = path.clone();
        let agent = std::thread::spawn(move || {
            let mut journal = OperationJournal::open(&agent_path, &JournalOptions::default())
                .unwrap_or_else(|error| panic!("{error}"));
            let lock = CoordinatorLock::try_acquire(&agent_path, CoordinatorRole::Agent)
                .unwrap_or_else(|error| panic!("{error}"));
            let epoch =
                ExecutorEpochId::new("agent-test").unwrap_or_else(|error| panic!("{error}"));
            journal
                .begin_coordination(&lock, &epoch, WallTime::UNIX_EPOCH)
                .unwrap_or_else(|error| panic!("{error}"));
            admitted
                .recv_timeout(Duration::from_secs(20))
                .unwrap_or_else(|error| panic!("{error}"));
            let claimed = journal
                .claim_next_request(&epoch)
                .unwrap_or_else(|error| panic!("{error}"))
                .unwrap_or_else(|| panic!("no request is in the queue"));
            journal
                .complete_request(
                    &claimed.request.request_id,
                    &epoch,
                    &RequestCompletion::Operation {
                        operation_id: OperationId::new("op-late")
                            .unwrap_or_else(|error| panic!("{error}")),
                    },
                )
                .unwrap_or_else(|error| panic!("{error}"));
            // The lock stays held while the client reads.
            std::thread::sleep(Duration::from_millis(300));
        });
        wait_for_agent(&path);
        let port = LivePort::new(Some(directory.path().to_owned()))
            .with_admission_wait(Duration::from_millis(200));
        let lifetime: Duration = Duration::from_nanos(
            plan.validity
                .expires_at
                .get()
                .saturating_sub(plan.validity.created_at.get()),
        );
        let proposal = Arc::new(StopProposal {
            membership: GroupMembership::Bundle,
            outside: 0,
            scope: crate::actions::StopScope::Group,
            notes: Vec::new(),
            instance: "test".to_owned(),
            name: "sleep".to_owned(),
            targets: Vec::new(),
            expires_at: expiry_wall(&plan),
            quit: Some(Arc::new(plan)),
            force: None,
        });
        let state = port.submit(&Action::Stop {
            proposal: Arc::clone(&proposal),
            force: false,
        });
        let ActionState::AwaitingAdmission { request, until, .. } = state else {
            panic!("the stop is not followed: {state:?}");
        };
        // The window follows the request until a short time after the plan
        // expires, on the monotonic clock: the rest of the plan lifetime
        // plus the grace. The plan did not expire before the submission.
        let now: Instant = Instant::now();
        assert!(
            until <= now + ADMISSION_GRACE + lifetime,
            "{until:?} {now:?} {lifetime:?}"
        );
        assert!(
            until + Duration::from_secs(1) >= now + ADMISSION_GRACE,
            "{until:?} {now:?}"
        );
        assert_eq!(port.admission_state(&request), None);
        admit.send(()).unwrap_or_else(|error| panic!("{error}"));
        let answer: Option<ActionState> = (0..100).find_map(|_| {
            let answer = port.admission_state(&request);
            if answer.is_none() {
                std::thread::sleep(Duration::from_millis(20));
            }
            answer
        });
        assert!(
            matches!(&answer, Some(ActionState::WaitingForExit { operation, .. }) if operation == "op-late"),
            "{answer:?}"
        );
        agent
            .join()
            .unwrap_or_else(|_| panic!("the test agent failed"));
        drop(child);
    }

    #[test]
    fn the_presence_maps_to_the_cause() {
        assert!(gate_presence(AgentPresence::Agent).is_ok());
        assert_eq!(
            gate_presence(AgentPresence::Unknown),
            Err(ActionState::Unavailable(Unavailable::AgentUnknown))
        );
        assert_eq!(capitalized("`HOME` is not set"), "`HOME` is not set");
        assert_eq!(capitalized("home"), "Home");
    }

    use crate::actions::cleanup::{CleanupOptions, PlanKind};

    fn cleanup_request(rule: &str, kind: PlanKind, include_clear: bool) -> CleanupRequest {
        CleanupRequest {
            rule: rule.to_owned(),
            kind,
            cancel: CancellationToken::new(),
            selection: None,
            worktree: None,
            options: CleanupOptions {
                include_clear,
                ..CleanupOptions::default()
            },
        }
    }

    fn fixture_registry() -> ReviewedRules {
        ReviewedRules::with_fixture_lifecycle(
            &svalnir_agent::rules::fixture::manual_action_validated(),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn a_proposed_rule_is_refused_before_anything_is_read_or_written() {
        // No state directory exists: the lifecycle check comes first, so the
        // refusal does not depend on the agent or the journal.
        let directory = private_tempdir();
        let state: PathBuf = directory.path().join("state");
        let port = LivePort::new(Some(state.clone()));
        for (rule, kind) in [
            ("project.dependency-directory", PlanKind::Evict),
            ("xcode.inactive-derived-data", PlanKind::Evict),
            ("go.build-cache", PlanKind::Owner),
            ("homebrew.cleanup", PlanKind::Owner),
        ] {
            let result = port.prepare_cleanup(&cleanup_request(rule, kind, true));
            assert!(
                matches!(&result, Err(ActionState::Refused { code, .. }) if code == "rule_mode_not_validated"),
                "{rule}: {result:?}"
            );
        }
        assert!(!state.exists(), "nothing was made");
    }

    #[test]
    fn a_clear_command_needs_the_consent_before_anything_is_read() {
        let directory = private_tempdir();
        let state: PathBuf = directory.path().join("state");
        let port = LivePort::new(Some(state.clone())).with_registry(fixture_registry());
        // A clear rule of the `evict` mode needs the same consent.
        let evict = port.prepare_cleanup(&cleanup_request(
            "cargo.registry-cache",
            PlanKind::Evict,
            false,
        ));
        assert!(
            matches!(&evict, Err(ActionState::Refused { code, .. }) if code == "clear_not_included"),
            "{evict:?}"
        );
        let result =
            port.prepare_cleanup(&cleanup_request("go.build-cache", PlanKind::Owner, false));
        assert!(
            matches!(&result, Err(ActionState::Refused { code, .. }) if code == "clear_not_included"),
            "{result:?}"
        );
        assert!(!state.exists(), "nothing was made");
    }

    #[test]
    fn with_no_agent_a_validated_rule_makes_no_plan_and_writes_nothing() {
        let (directory, path) = state_directory();
        let port =
            LivePort::new(Some(directory.path().to_owned())).with_registry(fixture_registry());
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let evict = port.prepare_cleanup(&cleanup_request(
            "project.dependency-directory",
            PlanKind::Evict,
            false,
        ));
        assert_eq!(
            evict.err(),
            Some(ActionState::Unavailable(Unavailable::NoAgent))
        );
        let owner = port.prepare_cleanup(&cleanup_request("go.build-cache", PlanKind::Owner, true));
        assert_eq!(
            owner.err(),
            Some(ActionState::Unavailable(Unavailable::NoAgent))
        );
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
    }

    #[test]
    fn an_owner_plan_of_a_rule_with_no_owner_command_is_refused() {
        let port = LivePort::new(None).with_registry(fixture_registry());
        let result = port.prepare_cleanup(&cleanup_request(
            "project.dependency-directory",
            PlanKind::Owner,
            false,
        ));
        assert!(
            matches!(&result, Err(ActionState::Refused { code, .. }) if code == "owner_operation_not_available"),
            "{result:?}"
        );
        let unknown =
            port.prepare_cleanup(&cleanup_request("no.such-rule", PlanKind::Evict, false));
        assert!(
            matches!(&unknown, Err(ActionState::Refused { code, .. }) if code == "unknown_rule"),
            "{unknown:?}"
        );
    }

    #[test]
    fn a_clean_with_no_sealed_plan_sends_nothing() {
        let (directory, path) = state_directory();
        let port = LivePort::new(Some(directory.path().to_owned()));
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let proposal = crate::actions::fixture_cleanup::proposal(
            &cleanup_request("project.dependency-directory", PlanKind::Evict, false),
            true,
        )
        .unwrap_or_else(|state| panic!("{state:?}"));
        let state = port.submit(&Action::Clean {
            proposal: Arc::new(proposal),
        });
        assert_eq!(state, ActionState::refused("plan_not_buildable"));
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
    }

    #[test]
    fn with_the_agent_a_plan_reads_the_revision_in_effect_and_records_nothing() {
        let (directory, path) = state_directory();
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port =
            LivePort::new(Some(directory.path().to_owned())).with_registry(fixture_registry());
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        // The agent holds the lock, so the gate passes; the journal has no
        // revision in effect, so no plan is made.
        let result = port.prepare_cleanup(&cleanup_request(
            "cargo.registry-cache",
            PlanKind::Evict,
            true,
        ));
        assert!(
            matches!(&result, Err(ActionState::Refused { code, .. }) if code == "no_active_policy_revision"),
            "{result:?}"
        );
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
    }
    /// A tree of three entries and a nested Git repository, scanned and
    /// saved in the catalog store of `state`; the scan identity.
    fn saved_trash_scan(state: &Path, tree: &Path) -> String {
        use svalnir_agent::scan::{
            CancellationToken, NoObserver, ScanLimits, ScanRequest, WallScanClock, run_scan,
        };
        for (relative, length) in [
            ("one.bin", 40_000_usize),
            ("two.bin", 30_000),
            ("three.bin", 20_000),
            ("repo/.git/HEAD", 30),
            ("repo/src.txt", 25_000),
        ] {
            let path: PathBuf = tree.join(relative);
            std::fs::create_dir_all(path.parent().unwrap_or(tree))
                .unwrap_or_else(|error| panic!("{error}"));
            std::fs::write(&path, vec![7_u8; length]).unwrap_or_else(|error| panic!("{error}"));
        }
        let request = ScanRequest {
            scan_id: svalnir_core::id::ScanId::new("scan_trash_test")
                .unwrap_or_else(|error| panic!("{error}")),
            root: LosslessPath::from_path(tree).unwrap_or_else(|error| panic!("{error}")),
            limits: ScanLimits::default(),
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        };
        let result = run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let (options, _) = client::storage::catalog_limits();
        let mut store = svalnir_agent::store::Store::open(&state.join("catalog.sqlite"), &options)
            .unwrap_or_else(|error| panic!("{error}"));
        let now: WallTime =
            WallTime::try_from(SystemTime::now()).unwrap_or_else(|error| panic!("{error}"));
        let record =
            client::storage::scan_record(&result, now).unwrap_or_else(|error| panic!("{error}"));
        store
            .insert_scan(&record)
            .unwrap_or_else(|error| panic!("{error}"));
        result.scan_id.to_string()
    }

    fn trash_request(scan_id: &str, entries: Vec<PathBuf>) -> CleanupRequest {
        CleanupRequest {
            rule: crate::actions::cleanup::TRASH_PLAN.to_owned(),
            kind: PlanKind::Trash,
            options: CleanupOptions::default(),
            cancel: CancellationToken::new(),
            selection: Some(crate::actions::cleanup::TrashSelection {
                source: crate::actions::cleanup::TrashSource::Scan(scan_id.to_owned()),
                entries,
            }),
            worktree: None,
        }
    }

    /// `STOR-13`: with the agent, a selection gives a Trash plan of exactly
    /// the selected entries of the saved scan, with no reclaim estimate, and
    /// a selected directory with a repository has a warning. Nothing is
    /// recorded until the apply.
    #[test]
    fn a_trash_plan_binds_exactly_the_selected_entries_and_warns_of_a_repository() {
        let (directory, path) = state_directory();
        let tree_directory = private_tempdir();
        let tree: PathBuf =
            std::fs::canonicalize(tree_directory.path()).unwrap_or_else(|error| panic!("{error}"));
        let scan_id: String = saved_trash_scan(directory.path(), &tree);
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let port = LivePort::new(Some(directory.path().to_owned()));
        // A revision in effect, with the template values.
        let revision = port.submit(&Action::GuardedFolders {
            include: Vec::new(),
        });
        assert!(
            matches!(revision, ActionState::Accepted { .. }),
            "{revision:?}"
        );
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let selected: Vec<PathBuf> = vec![tree.join("one.bin"), tree.join("repo")];
        let proposal = port
            .prepare_cleanup(&trash_request(&scan_id, selected.clone()))
            .unwrap_or_else(|state| panic!("{state:?}"));
        assert_eq!(proposal.kind, PlanKind::Trash);
        assert!(!proposal.permanent);
        assert_eq!(proposal.estimate, None);
        assert_eq!(proposal.target_count, 2, "{proposal:?}");
        let mut paths: Vec<String> = proposal
            .targets
            .iter()
            .map(|target| target.path.clone())
            .collect();
        paths.sort();
        let mut expected: Vec<String> = selected
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        expected.sort();
        assert_eq!(paths, expected);
        assert!(proposal.plan.is_some());
        assert_eq!(proposal.warnings.len(), 1, "{:?}", proposal.warnings);
        assert!(
            proposal.warnings[0].contains("holds a Git repository"),
            "{:?}",
            proposal.warnings
        );
        // The outcome of the plan is a move to the Trash, not a removal.
        let plan = proposal.plan.as_deref().unwrap_or_else(|| panic!("a plan"));
        assert!(outcome_of(plan, &[], &[]).to_trash);
        // The plan is not recorded before the apply.
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
        // An entry that is not in the scan record is refused.
        let refused = port.prepare_cleanup(&trash_request(&scan_id, vec![tree.join("absent")]));
        assert_eq!(
            refused.err(),
            Some(ActionState::refused("entry_not_in_scan"))
        );
    }

    /// `STOR-13`: with no agent, the Trash plan is refused before anything
    /// is read, and an apply of a plan writes nothing: the window is never a
    /// transient coordinator.
    #[test]
    fn with_no_agent_a_trash_plan_and_its_apply_write_nothing() {
        let (directory, path) = state_directory();
        let tree_directory = private_tempdir();
        let tree: PathBuf =
            std::fs::canonicalize(tree_directory.path()).unwrap_or_else(|error| panic!("{error}"));
        let scan_id: String = saved_trash_scan(directory.path(), &tree);
        let port = LivePort::new(Some(directory.path().to_owned()));
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let result = port.prepare_cleanup(&trash_request(&scan_id, vec![tree.join("one.bin")]));
        assert_eq!(
            result.err(),
            Some(ActionState::Unavailable(Unavailable::NoAgent))
        );
        // A plan that an agent made earlier is not sent with no agent.
        let made = {
            let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
                .unwrap_or_else(|error| panic!("{error}"));
            let revision = port.submit(&Action::GuardedFolders {
                include: Vec::new(),
            });
            assert!(
                matches!(revision, ActionState::Accepted { .. }),
                "{revision:?}"
            );
            port.prepare_cleanup(&trash_request(&scan_id, vec![tree.join("one.bin")]))
                .unwrap_or_else(|state| panic!("{state:?}"))
        };
        let written = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let state = port.submit(&Action::Clean {
            proposal: Arc::new(made),
        });
        assert_eq!(state, ActionState::Unavailable(Unavailable::NoAgent));
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            written
        );
        assert!(before.is_some());
        assert!(tree.join("one.bin").exists());
    }

    fn saved_duplicates(state: &Path, tree: &Path) -> String {
        use svalnir_agent::duplicates::{
            DetectionRequest, DetectionSource, NoDetectionObserver, find_duplicates, store,
        };
        use svalnir_agent::scan::{CancellationToken, WallScanClock};
        use svalnir_core::duplicate::{
            DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_GROUPS, DEFAULT_MAX_MEMBERS, DEFAULT_MIN_SIZE,
            DuplicateLimits,
        };
        for name in ["a.bin", "b.bin"] {
            std::fs::write(tree.join(name), vec![5_u8; 2 * 1024 * 1024])
                .unwrap_or_else(|error| panic!("{error}"));
        }
        let root: LosslessPath =
            LosslessPath::from_path(tree).unwrap_or_else(|error| panic!("{error}"));
        let id = svalnir_core::id::DuplicateResultId::new("dup_gui_test")
            .unwrap_or_else(|error| panic!("{error}"));
        let home = private_tempdir();
        let locations =
            svalnir_agent::protection::ProtectedLocations::resolve(Some(home.path()), Some(state));
        let excluded = svalnir_core::plan::ExcludedPaths::default();
        let result = find_duplicates(
            &DetectionRequest {
                result_id: &id,
                source: DetectionSource::Root {
                    root: &root,
                    consent: None,
                },
                limits: DuplicateLimits {
                    min_size: DEFAULT_MIN_SIZE,
                    max_entries: svalnir_core::quantity::EntryCount::new(1_000),
                    max_candidates: DEFAULT_MAX_CANDIDATES,
                    max_duration: None,
                    max_groups: DEFAULT_MAX_GROUPS,
                    max_members: DEFAULT_MAX_MEMBERS,
                },
                locations: &locations,
                excluded: &excluded,
            },
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoDetectionObserver,
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(result.groups.len(), 1, "{result:?}");
        store::save(state, &result).unwrap_or_else(|error| panic!("{error}"));
        result.result_id.to_string()
    }

    fn duplicates_request(result_id: &str, entries: Vec<PathBuf>) -> CleanupRequest {
        CleanupRequest {
            rule: crate::actions::cleanup::DUPLICATES_PLAN.to_owned(),
            kind: PlanKind::Trash,
            options: CleanupOptions::default(),
            cancel: CancellationToken::new(),
            selection: Some(crate::actions::cleanup::TrashSelection {
                source: crate::actions::cleanup::TrashSource::Duplicates(result_id.to_owned()),
                entries,
            }),
            worktree: None,
        }
    }

    #[test]
    fn a_duplicate_plan_binds_the_marked_copy_with_its_kept_copy() {
        let (directory, path) = state_directory();
        let tree_directory = private_tempdir();
        let tree: PathBuf =
            std::fs::canonicalize(tree_directory.path()).unwrap_or_else(|error| panic!("{error}"));
        let result_id: String = saved_duplicates(directory.path(), &tree);
        let port = LivePort::new(Some(directory.path().to_owned()));
        assert_eq!(
            port.prepare_cleanup(&duplicates_request(&result_id, vec![tree.join("a.bin")]))
                .err(),
            Some(ActionState::Unavailable(Unavailable::NoAgent))
        );
        let _lock = CoordinatorLock::try_acquire(&path, CoordinatorRole::Agent)
            .unwrap_or_else(|error| panic!("{error}"));
        let revision = port.submit(&Action::GuardedFolders {
            include: Vec::new(),
        });
        assert!(
            matches!(revision, ActionState::Accepted { .. }),
            "{revision:?}"
        );
        let before = std::fs::metadata(&path).map(|metadata| metadata.len()).ok();
        let proposal = port
            .prepare_cleanup(&duplicates_request(&result_id, vec![tree.join("a.bin")]))
            .unwrap_or_else(|state| panic!("{state:?}"));
        assert_eq!(proposal.rule, crate::actions::cleanup::DUPLICATES_PLAN);
        assert_eq!(proposal.kind, PlanKind::Trash);
        assert!(!proposal.permanent);
        assert_eq!(proposal.estimate, None);
        assert_eq!(proposal.target_count, 1, "{proposal:?}");
        assert_eq!(
            proposal.targets[0].path,
            format!(
                "{}, kept copy: {}",
                tree.join("a.bin").display(),
                tree.join("b.bin").display()
            )
        );
        let plan = proposal.plan.as_deref().unwrap_or_else(|| panic!("a plan"));
        assert!(outcome_of(plan, &[], &[]).to_trash);
        assert_eq!(
            std::fs::metadata(&path).map(|metadata| metadata.len()).ok(),
            before
        );
        assert_eq!(
            port.prepare_cleanup(&duplicates_request(
                &result_id,
                vec![tree.join("a.bin"), tree.join("b.bin")]
            ))
            .err(),
            Some(ActionState::refused("duplicate_selection_all_copies"))
        );
        assert_eq!(
            port.prepare_cleanup(&duplicates_request(&result_id, vec![tree.join("c.bin")]))
                .err(),
            Some(ActionState::refused("entry_not_in_result"))
        );
        assert_eq!(
            port.prepare_cleanup(&duplicates_request("dup_absent", vec![tree.join("a.bin")]))
                .err(),
            Some(ActionState::refused("duplicate_result_not_found"))
        );
        assert!(tree.join("a.bin").exists() && tree.join("b.bin").exists());
    }
}
