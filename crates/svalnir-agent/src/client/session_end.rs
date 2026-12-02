//! The hand end of one open coding-agent session (`SES-09`,
//! `docs/INTERFACES.md` section 4, `processes stop --end-session`): the
//! selection of the agent process generation and of its attached processes,
//! and the plan that stops them under one approval.
//!
//! The end is manual only: no timer and no schedule calls these functions.
//! A session whose record does not say `idle` can have work in progress, so
//! its end needs an explicit consent of the person ([`BusyConsent`]).

use svalnir_core::id::{PlanId, StepId, TargetId};
use svalnir_core::plan::{
    PlanBuildError, PlanContext, PlanOutcome, SessionEndRequest, SessionEndTarget, StopLimits,
    StopStepIds, StopStrategy, build_session_end_plan, manual_plan_lifetime,
};
use svalnir_core::policy::ProtectionContext;
use svalnir_core::process::ProcessAssociation;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::session::{
    ProcessKey, RecordReading, SessionId, SessionReport, SessionState, SessionStatus,
};

use super::{
    ActiveRevision, AttributedLeftover, AuthorityBinding, LosslessPath, ManualStopError, Principal,
    ValidatedConfig, WallTime,
};
use crate::platform::process::{ProcessRecord, ProcessSnapshot};
use svalnir_core::policy::EvaluationClock;

/// Whether the person consented to the end of a session that can have work
/// in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusyConsent {
    /// No consent: only a session whose record says `idle` is ended.
    No,
    /// The person accepted that work in progress is lost
    /// (`--allow-busy`, or the consent of the window).
    Given,
}

/// Why a session cannot be ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionEndError {
    /// The session identity is not that of an open session.
    #[error("the session is not open")]
    NotOpen,
    /// The reading has no open session of the identity.
    #[error("the reading has no open session of this identity")]
    NotFound,
    /// The session record does not say `idle`, and no consent was given.
    #[error("the session can have work in progress (status: {status})")]
    MayBeBusy {
        /// The status of the record, or why it is not known.
        status: String,
    },
    /// The agent process generation is not a target of a plan, so a plan
    /// cannot end the session: macOS attributes it to an application, or the
    /// inventory does not have it.
    #[error("the agent of the session is not a target: {reason}")]
    AgentNotTarget {
        /// Why the agent is not a target.
        reason: String,
    },
}

impl SessionEndError {
    /// The stable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotOpen => "session_not_open",
            Self::NotFound => "session_not_found",
            Self::MayBeBusy { .. } => "session_busy",
            Self::AgentNotTarget { .. } => "session_agent_not_target",
        }
    }
}

/// The status text of a record reading for a person: the status of a
/// record, or why the status is not known.
#[must_use]
pub fn status_text(record: &RecordReading) -> String {
    match record {
        RecordReading::Present { record } => record.status.text().to_owned(),
        RecordReading::Absent => "no session record".to_owned(),
        RecordReading::NoSource => "no session record source".to_owned(),
        RecordReading::Unavailable { reason } => format!("record not available: {reason}"),
    }
}

/// The record says that the agent waits for the user.
#[must_use]
pub fn is_idle(record: &RecordReading) -> bool {
    matches!(record, RecordReading::Present { record } if record.status == SessionStatus::Idle)
}

/// The processes of one open session that a hand end stops.
#[derive(Debug, Clone)]
pub struct SessionEndSelection<'a> {
    /// The processes that the plan can bind, the agent first, then the
    /// attached processes by process ID.
    pub processes: Vec<&'a ProcessRecord>,
    /// The processes of the session that macOS attributes to an
    /// application, for example the agent that an editor started: such a
    /// process is a target only through its application instance, so no
    /// plan binds it.
    pub attributed: Vec<AttributedLeftover<'a>>,
    /// The processes of the report that the inventory does not have with
    /// the same start time.
    pub not_in_inventory: Vec<ProcessKey>,
    /// The record of the agent, as the selection read it.
    pub record: RecordReading,
}

/// The processes of the open session `id` of `report`, each matched to its
/// record in `snapshot` by the process ID and the start time, never by a
/// name. `record` is the session record of the agent
/// ([`crate::platform::process::read_session_record`]).
///
/// # Errors
///
/// Returns [`SessionEndError::NotOpen`] for an identity that is not that of
/// an open session, [`SessionEndError::NotFound`] when the report has no
/// such open session, and [`SessionEndError::MayBeBusy`] when the record
/// does not say `idle` and `consent` is [`BusyConsent::No`], and
/// [`SessionEndError::AgentNotTarget`] when the agent process generation
/// itself is not a target (attributed to an application, or not in the
/// inventory).
pub fn select_session_end<'a>(
    snapshot: &'a ProcessSnapshot,
    report: &SessionReport,
    id: SessionId,
    record: RecordReading,
    consent: BusyConsent,
) -> Result<SessionEndSelection<'a>, SessionEndError> {
    let SessionId::Open { agent, .. } = id else {
        return Err(SessionEndError::NotOpen);
    };
    let session = report
        .session(&id)
        .filter(|session| session.state == SessionState::Open)
        .ok_or(SessionEndError::NotFound)?;
    if consent == BusyConsent::No && !is_idle(&record) {
        return Err(SessionEndError::MayBeBusy {
            status: status_text(&record),
        });
    }
    let mut attached: Vec<ProcessKey> = session
        .processes
        .iter()
        .copied()
        .filter(|key| *key != agent)
        .collect();
    attached.sort();
    let mut processes: Vec<&'a ProcessRecord> = Vec::new();
    let mut attributed: Vec<AttributedLeftover<'a>> = Vec::new();
    let mut not_in_inventory: Vec<ProcessKey> = Vec::new();
    for key in std::iter::once(agent).chain(attached) {
        match snapshot
            .find_pid(key.pid)
            .filter(|found| found.identity.start_time == key.start_time)
        {
            Some(found) => match &found.identity.association {
                ProcessAssociation::Application {
                    bundle_identifier, ..
                } => attributed.push(AttributedLeftover {
                    record: found,
                    bundle_identifier,
                }),
                _ => processes.push(found),
            },
            None => not_in_inventory.push(key),
        }
    }
    // A plan that does not bind the agent does not end the session: it only
    // stops processes of a session that stays open.
    if processes.first().is_none_or(|first| {
        first.identity.pid != agent.pid || first.identity.start_time != agent.start_time
    }) {
        let reason: String = attributed
            .iter()
            .find(|process| {
                process.record.identity.pid == agent.pid
                    && process.record.identity.start_time == agent.start_time
            })
            .map_or_else(
                || "it is not in the process inventory of this reading".to_owned(),
                |process| {
                    format!(
                        "it is attributed to application {}",
                        process.bundle_identifier
                    )
                },
            );
        return Err(SessionEndError::AgentNotTarget { reason });
    }
    Ok(SessionEndSelection {
        processes,
        attributed,
        not_in_inventory,
        record,
    })
}

/// Whether the plan of `outcome` binds the agent process generation
/// `agent`. A protection can leave the agent out; such a plan does not end
/// the session, and no client offers it.
#[must_use]
pub fn agent_bound(outcome: &PlanOutcome, agent: &svalnir_core::process::ProcessIdentity) -> bool {
    outcome.plan.as_ref().is_some_and(|plan| {
        plan.targets.iter().any(|target| {
            matches!(&target.binding, svalnir_core::action::TargetBinding::Process(binding)
                if binding.process.pid == agent.pid && binding.process.start_time == agent.start_time)
        })
    })
}

/// The inputs of the plan of a hand end of one session.
#[derive(Debug, Clone)]
pub struct SessionEndPlan<'a> {
    /// The identity text of the plan, from [`super::new_id`].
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
    /// The processes, from [`select_session_end`].
    pub processes: &'a [&'a ProcessRecord],
    /// The protection context of the client.
    pub protection: &'a ProtectionContext<'a>,
    /// The strategy, from [`super::leftover_stop`].
    pub strategy: StopStrategy,
    /// The durations, from [`super::leftover_stop`].
    pub limits: StopLimits,
}

/// Builds the plan of a hand end of one open session with
/// [`build_session_end_plan`], as each client does: one plan with one
/// process target for each process that no protection leaves out, with no
/// sealed session facts, the revision in effect, no grant, and the lifetime
/// of a manual plan of the configuration.
///
/// # Errors
///
/// Returns [`ManualStopError::Identity`] for an identity that is not valid,
/// and [`ManualStopError::Build`] when the builder refuses the request.
pub fn build_session_end(input: &SessionEndPlan<'_>) -> Result<PlanOutcome, ManualStopError> {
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
    let mut targets: Vec<SessionEndTarget<'_>> = Vec::new();
    for (index, process) in input.processes.iter().enumerate() {
        let id = |suffix: &str| identity(&format!("p{index}{suffix}"));
        targets.push(SessionEndTarget {
            target_id: TargetId::new(id("")).map_err(|_| ManualStopError::Identity)?,
            process: &process.identity,
            steps: StopStepIds {
                graceful: StepId::new(id("-graceful")).map_err(|_| ManualStopError::Identity)?,
                force: StepId::new(id("-force")).map_err(|_| ManualStopError::Identity)?,
            },
        });
    }
    build_session_end_plan(
        &context,
        &SessionEndRequest {
            targets,
            protection: input.protection,
            strategy: input.strategy,
            limits: input.limits,
        },
    )
    .map_err(ManualStopError::Build)
}
