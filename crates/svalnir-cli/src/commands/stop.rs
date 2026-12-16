//! `processes stop`: prepare, authorize, and apply the stop of one process
//! generation or of one group through the same plan builder and coordinator
//! as each other intervention (`docs/INTERFACES.md` section 5).
//!
//! `--target` names one process generation, and the plan has that one
//! process and no other. A process with a verified membership in an
//! application or a managed job is the only member of an application
//! target. A process with no application or job evidence, for example a
//! process that a shell started, is a target of one process
//! (`docs/ACTION_CONTRACTS.md` section 3), which the executor signals
//! directly after it checks the identity evidence again.
//!
//! `--group` names one application or managed-job instance. The plan has
//! the processes with a verified membership in that instance, as the stop
//! of the GPUI client has: both clients get the candidate from
//! [`svalnir_agent::client::group_candidate`] and build the plan with
//! [`svalnir_agent::client::build_manual_stop`]. For an application, the
//! plan binds by default the application process and its bundle helpers,
//! the membership of an automatic plan; `--include-attributed` also binds
//! each process that macOS attributes to the application from outside its
//! bundle. With no option, the question and a warning
//! `attributed_member_not_in_plan` name each such process that the plan
//! leaves out. The command never selects the processes of an application
//! by name. The executor checks the identity of each member again before
//! its signal.
//!
//! The command keeps its plan identity in a stop record of the process
//! generation or of the group. A repeated request, for example after a lost
//! response, finds that plan and its operation and makes no second plan.
//! After the operation of a group is settled, a repeated group request
//! makes a new plan from a new reading, because the members of an instance
//! can change; a member of the earlier plan that exited is not in it. The
//! stop record of a group keeps its membership choice: a request with the
//! other choice is a different request, which makes a new plan only after
//! the operation of the earlier plan is settled.

use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;

use svalnir_agent::client::session_end::{
    BusyConsent, SessionEndError, SessionEndPlan, SessionEndSelection, build_session_end,
    select_session_end,
};
use svalnir_agent::client::{
    self, AttributedLeftover, GroupMembership, LeftoverSelection, LeftoverSelectionError,
    LeftoverSelectionResult, LeftoverStopPlan, ManualStopError, ManualStopPlan, SelectedLeftover,
};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::platform::process::{
    ForegroundState, ProcessRecord, ProcessSnapshot, control_plane_of_this_process,
};
use svalnir_core::action::{Plan, TargetBinding};
use svalnir_core::id::{ApplicationInstanceId, MembershipSnapshotId, PlanId, RequestId};
use svalnir_core::plan::{
    MAX_LEFTOVER_TARGETS, PlanBuildError, PlanOutcome, StopKind, StopLimits, StopStrategy,
    check_expiry, explain, manual_plan_lifetime,
};
use svalnir_core::policy::{
    ApplicationCandidate, ControlPlaneProcess, ForegroundStatus, ProtectionContext, ProtectionFact,
    hard_protection,
};
use svalnir_core::process::ProcessIdentity;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::session::{ProcessKey, SessionId, SessionReport};

use super::apply::{self, ApplyFlow, Delivery, Response};
use super::clean::{StoredPlan, load_plan, outcome_of};
use super::plan_store::{self, PlanDocument, StopKey, StopRecord};
use super::plan_view;
use super::session::{self, ActiveConfig, Now, journal_error};
use super::{CommandFailure, Invocation, processes};
use crate::cli::{ProcessesStopArgs, StopSubject};
use crate::environment::Environment;
use crate::host::Host;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction, Warning};

/// The wait for the lock file of a stop request when `--timeout` is absent.
const LOCK_WAIT: Duration = Duration::from_secs(10);

// The grace period when `--grace` is not given, the longest one, and the
// stop modes, which each client shares.
use svalnir_agent::client::{
    DEFAULT_STOP_GRACE as DEFAULT_GRACE, MAX_STOP_GRACE as MAX_GRACE, StopMode,
};

/// The argument that names the subject of a request.
const fn fields(key: &StopKey) -> &'static [&'static str] {
    match key {
        StopKey::Process(_) => &["target"],
        StopKey::Group(_) => &["group"],
        StopKey::Sessions(_) => &["session", "closed_sessions"],
        StopKey::EndSession(_) => &["end_session"],
    }
}

fn stop_error(key: &StopKey, code: &'static str, family: ErrorFamily, message: &str) -> ErrorBody {
    ErrorBody::new(
        code,
        family,
        ErrorStage::Admission,
        format!("{message}; the command sent no signal"),
    )
    .with_fields(fields(key))
}

/// Parses `--target` or `--group`. The parser of the arguments permits
/// exactly one of them.
fn key_of(subject: &StopSubject) -> Result<StopKey, ErrorBody> {
    if let Some(text) = &subject.end_session {
        let others: bool = subject.target.is_some()
            || subject.group.is_some()
            || subject.session.is_some()
            || subject.closed_sessions;
        if others {
            return Err(one_subject());
        }
        return match SessionId::from_str(text) {
            Ok(id @ SessionId::Open { .. }) => Ok(StopKey::EndSession(id.to_string())),
            Ok(_) => Err(ErrorBody::new(
                "session_not_open",
                ErrorFamily::Eligibility,
                ErrorStage::Arguments,
                "`--end-session` ends an open session, `ses-KIND-PID-START`; use `--session` or `--closed-sessions` for the leftovers of closed sessions; the command made no change",
            )
            .with_fields(&["end_session"])
            .with_next_action(NextAction::CorrectRequest)),
            Err(_) => Err(ErrorBody::new(
                "invalid_session",
                ErrorFamily::Request,
                ErrorStage::Arguments,
                "the session ID is not valid; use a `session_id` value of `svalnir processes sessions`; the command made no change",
            )
            .with_fields(&["end_session"])
            .with_next_action(NextAction::CorrectRequest)),
        };
    }
    let sessions: bool = subject.session.is_some() || subject.closed_sessions;
    match (&subject.target, &subject.group) {
        (None, None) if subject.closed_sessions && subject.session.is_none() => {
            Ok(StopKey::Sessions(ALL_CLOSED.to_owned()))
        }
        (None, None) if !subject.closed_sessions => match &subject.session {
            Some(text) => SessionId::from_str(text)
                .map(|id| StopKey::Sessions(id.to_string()))
                .map_err(|_| {
                    ErrorBody::new(
                        "invalid_session",
                        ErrorFamily::Request,
                        ErrorStage::Arguments,
                        "the session ID is not valid; use a `session_id` value of `svalnir processes sessions`; the command made no change",
                    )
                    .with_fields(&["session"])
                    .with_next_action(NextAction::CorrectRequest)
                }),
            None => Err(one_subject()),
        },
        (Some(target), None) if !sessions => Ok(StopKey::Process(processes::parse_target(target)?)),
        (None, Some(group)) if !sessions => ApplicationInstanceId::new(group.as_str())
            .map(StopKey::Group)
            .map_err(|_| {
                ErrorBody::new(
                    "invalid_group",
                    ErrorFamily::Request,
                    ErrorStage::Arguments,
                    "the group ID is not valid; use the `Instance` value of `svalnir processes show`; the command made no change",
                )
                .with_fields(&["group"])
                .with_next_action(NextAction::CorrectRequest)
            }),
        _ => Err(one_subject()),
    }
}

/// The selection text of `--closed-sessions` in a stop key.
const ALL_CLOSED: &str = "closed";

/// The refusal of a request with no subject or with more than one.
fn one_subject() -> ErrorBody {
    ErrorBody::new(
        "invalid_target",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        "give exactly one of `--target`, `--group`, `--session`, and `--closed-sessions`; the command made no change",
    )
    .with_fields(&["target", "group", "session", "closed_sessions"])
    .with_next_action(NextAction::CorrectRequest)
}

/// The leftovers that a stop key of sessions selects.
fn selection_of(selection: &str) -> Result<LeftoverSelection, ErrorBody> {
    if selection == ALL_CLOSED {
        return Ok(LeftoverSelection::AllClosed);
    }
    SessionId::from_str(selection)
        .map(LeftoverSelection::Session)
        .map_err(|_| session::identity_error())
}

/// The refusal of a group that the reading has no candidate for.
/// `outside` is the number of attributed members outside the bundle that
/// the request did not include.
fn group_not_found(outside: usize) -> ErrorBody {
    let hint: String = if outside == 0 {
        String::new()
    } else {
        format!(
            "; the reading has {outside} processes that macOS attributes to the application from outside its bundle, which only `--include-attributed` binds"
        )
    };
    ErrorBody::new(
        "group_not_found",
        ErrorFamily::Evidence,
        ErrorStage::Collection,
        format!("the snapshot of this invocation has no process with a verified membership in this instance, or the membership or the footprint of the instance cannot be read: the application exited, the ID is of an earlier launch, or the instance is of another user{hint}; the command made no change"),
    )
    .with_fields(if outside == 0 {
        &["group"]
    } else {
        &["group", "include_attributed"]
    })
    .with_next_action(NextAction::RefreshObservation)
}

/// The membership choice of a request: the choice of `--include-attributed`
/// for `--group`, and `None` for another subject.
fn membership_of(arguments: &ProcessesStopArgs) -> Option<GroupMembership> {
    arguments.subject.group.as_ref().map(|_| {
        if arguments.include_attributed {
            GroupMembership::Attributed
        } else {
            GroupMembership::Bundle
        }
    })
}

/// One text for each attributed member of the group of `key` that the
/// default membership leaves out: its process ID and its name. Empty for a
/// request with `--include-attributed` and for another subject.
fn outside_lines(
    key: &StopKey,
    membership: Option<GroupMembership>,
    snapshot: &ProcessSnapshot,
    control_plane: Option<&[ControlPlaneProcess]>,
) -> Vec<String> {
    let StopKey::Group(instance) = key else {
        return Vec::new();
    };
    if membership != Some(GroupMembership::Bundle) {
        return Vec::new();
    }
    let protection = ProtectionContext {
        principal: session::current_uid(),
        control_plane,
    };
    client::members_outside_bundle(snapshot, &protection, instance)
        .into_iter()
        .map(|record| {
            let label: String = record
                .display_label()
                .map_or_else(String::new, |label| {
                    format!(" ({})", crate::text::escape(&label))
                });
            format!(
                "PID {}{label}: attributed to the application from outside its bundle; `--include-attributed` binds it",
                record.identity.pid.get()
            )
        })
        .collect()
}

/// The strategy, the durations, and the membership choice of the request.
struct Shape {
    mode: StopMode,
    grace: Nanoseconds,
    strategy: StopStrategy,
    limits: StopLimits,
    /// The membership choice of a stop of a group; `None` for another
    /// subject.
    membership: Option<GroupMembership>,
}

fn shape(arguments: &ProcessesStopArgs) -> Result<Shape, ErrorBody> {
    let grace: Nanoseconds = Nanoseconds::try_from(arguments.grace.unwrap_or(DEFAULT_GRACE))
        .ok()
        .filter(|grace| *grace <= MAX_GRACE)
        .ok_or_else(|| {
            ErrorBody::new(
                "invalid_grace",
                ErrorFamily::Request,
                ErrorStage::Arguments,
                "the grace period is longer than 5 minutes; the command sent no signal",
            )
            .with_fields(&["grace"])
        })?;
    let mode: StopMode = if arguments.force {
        StopMode::ImmediateForce
    } else if arguments.force_after_timeout {
        StopMode::ForceAfterGrace
    } else {
        // With no force step, the grace period is the time in which the
        // executor observes the exit after the graceful request.
        StopMode::Graceful
    };
    let (strategy, limits) = client::manual_stop(mode, grace);
    Ok(Shape {
        mode,
        grace,
        strategy,
        limits,
        membership: membership_of(arguments),
    })
}

/// The candidate of a stop plan with one process: the process of the
/// target ID, with the association that the inventory gave it. The plan
/// builder binds it as the only member of its instance, or, with no
/// application or job evidence, as a target of one process.
fn process_candidate(
    record: &ProcessRecord,
    control_plane: Option<&[ControlPlaneProcess]>,
) -> Result<ApplicationCandidate, ErrorBody> {
    let identity: ProcessIdentity = record.identity.clone();
    let protection = ProtectionContext {
        principal: session::current_uid(),
        control_plane,
    };
    let processes: Vec<ProcessIdentity> = vec![identity];
    Ok(ApplicationCandidate {
        hard_protection: hard_protection(&processes, &protection),
        membership_snapshot: MembershipSnapshotId::new(format!(
            "ms-{}-1",
            record.identity.generation_id
        ))
        .map_err(|_| session::identity_error())?,
        foreground: match record.foreground {
            ForegroundState::Foreground => ForegroundStatus::Foreground,
            ForegroundState::Background => ForegroundStatus::Background,
            ForegroundState::Unknown => ForegroundStatus::Unknown,
        },
        footprint: record.metrics.footprint.clone(),
        processes,
    })
}

/// The candidate of the request: the one process of `--target`, or the
/// verified members of the instance of `--group` with the membership
/// choice of the request.
fn candidate_of(
    key: &StopKey,
    snapshot: &ProcessSnapshot,
    control_plane: Option<&[ControlPlaneProcess]>,
    membership: Option<GroupMembership>,
) -> Result<ApplicationCandidate, ErrorBody> {
    match key {
        StopKey::Process(target) => {
            let record: &ProcessRecord = processes::find_target(snapshot, target.as_str())?;
            process_candidate(record, control_plane)
        }
        StopKey::Group(instance) => {
            let protection = ProtectionContext {
                principal: session::current_uid(),
                control_plane,
            };
            let membership: GroupMembership = membership.unwrap_or_default();
            client::group_candidate(snapshot, &protection, instance, membership).ok_or_else(|| {
                group_not_found(outside_lines(key, Some(membership), snapshot, control_plane).len())
            })
        }
        // The leftovers and the end of a session have plans of their own
        // (`new_leftover_plan`, `new_session_end_plan`).
        StopKey::Sessions(_) | StopKey::EndSession(_) => Err(session::identity_error()),
    }
}

fn plan_error(error: &PlanBuildError) -> ErrorBody {
    let code: &'static str = match error {
        PlanBuildError::Limits | PlanBuildError::Lifetime => "stop_durations_not_usable",
        PlanBuildError::Authority | PlanBuildError::Principal => "plan_authority_not_usable",
        _ => "plan_not_buildable",
    };
    ErrorBody::new(
        code,
        error.family(),
        ErrorStage::Admission,
        format!("the stop plan cannot be built: {error}; the command sent no signal"),
    )
}

/// The plan of an earlier request for the same process generation, when
/// it can still be used: it was applied, or it is not expired.
fn earlier_plan(
    journal: &OperationJournal,
    environment: &Environment,
    target: &StopKey,
    requested: &Shape,
    now: &Now,
) -> Result<Option<StoredPlan>, ErrorBody> {
    let Some(record) = plan_store::load_stop(environment, target)? else {
        return Ok(None);
    };
    let operation = apply::existing_operation(journal, &record.plan_id)?;
    let blocked = |reason: &str| {
        let mut error: ErrorBody = ErrorBody::new(
            "stop_plan_exists",
            ErrorFamily::Evidence,
            ErrorStage::Admission,
            format!("an earlier request for this {} has a plan{reason}; the command made no second plan and sent no signal; query the earlier operation", match target {
                StopKey::Process(_) => "process",
                StopKey::Group(_) => "group",
                StopKey::Sessions(_) => "selection of leftovers",
                StopKey::EndSession(_) => "session",
            }),
        )
        .with_plan(record.plan_id.as_str())
        .with_fields(match target {
            StopKey::Group(_) => &["force", "force_after_timeout", "grace", "include_attributed"],
            _ => &["force", "force_after_timeout", "grace"],
        })
        .with_next_action(NextAction::QueryOperation);
        if let Some(operation) = &operation {
            error = error.with_operation(operation.operation_id().as_str());
        }
        error
    };
    let stored: StoredPlan = match load_plan(Some(journal), environment, &record.plan_id) {
        Ok(stored) => stored,
        // The journal has no such plan and no operation of it: the
        // earlier request stopped before its admission, or the retention
        // removed its records. It sent no signal that a new plan repeats.
        Err(error) if &*error.code == "plan_not_found" && operation.is_none() => {
            return Ok(None);
        }
        // The earlier plan cannot be read, so its effect is not known.
        Err(_) => return Err(blocked(", and its records cannot be read")),
    };
    if operation.is_none() && check_expiry(&stored.plan, &now.clock).is_err() {
        // The earlier plan was never applied and is expired: it has no
        // effect, and a new plan takes its place.
        return Ok(None);
    }
    // The members of a group can change after its plan, for example when
    // the application starts a helper again. After a settled operation, a
    // repeated group request is a new decision with a new reading, so a
    // member that came later is in the new plan. A process generation
    // cannot change, so a settled operation of `--target` is kept.
    if matches!(
        target,
        StopKey::Group(_) | StopKey::Sessions(_) | StopKey::EndSession(_)
    ) && operation
        .as_ref()
        .is_some_and(|operation| operation.state().is_settled())
    {
        return Ok(None);
    }
    // The membership choice of a group is part of the request: a plan of
    // the bundle does not answer a request that includes the attributed
    // members, and the converse.
    let same_request: bool = record.kind == requested.strategy.kind()
        && record.grace == requested.strategy.grace()
        && record.verification_window == requested.limits.verification_window
        && record.membership == requested.membership;
    if !same_request {
        // A settled operation is complete. A request with a different
        // strategy or membership after it is a new decision of the user, for
        // example a force quit after a graceful request that the process
        // ignored.
        if operation
            .as_ref()
            .is_some_and(|operation| operation.state().is_settled())
        {
            return Ok(None);
        }
        return Err(blocked(match target {
            StopKey::Group(_) => {
                " with a different strategy or membership choice, and its operation is not settled"
            }
            _ => " with a different strategy, and its operation is not settled",
        }));
    }
    Ok(Some(stored))
}

/// Refuses a process that is protected, or whose protection is not known.
/// For a group, one protected member protects the group.
fn check_protection(key: &StopKey, protection: ProtectionFact) -> Result<(), ErrorBody> {
    match protection {
        ProtectionFact::NotProtected => Ok(()),
        ProtectionFact::Protected => Err(stop_error(
            key,
            "target_protected",
            ErrorFamily::Eligibility,
            match key {
                StopKey::Process(_) => "a hard protection applies to the process: it is a system process, a process of Svalnir, this client or one of its ancestors, or a process of a different user; `--force` does not change a protection",
                StopKey::Group(_) | StopKey::Sessions(_) | StopKey::EndSession(_) => "a hard protection applies to a member of the group: a system process, a process of Svalnir, this client or one of its ancestors, or a process of a different user; one protected member protects the group; `svalnir processes show` gives each member; `--force` does not change a protection",
            },
        )),
        ProtectionFact::Unknown => Err(stop_error(
            key,
            "target_protection_unknown",
            ErrorFamily::Evidence,
            match key {
                StopKey::Process(_) => "the protection of the process is not known: it has no executable evidence, or the ancestors of this client are not known",
                StopKey::Group(_) | StopKey::Sessions(_) | StopKey::EndSession(_) => "the protection of a member of the group is not known: a member has no executable evidence, or the ancestors of this client are not known",
            },
        )
        .with_next_action(NextAction::RefreshObservation)),
    }
}

/// Builds and records the plan of a new stop request.
fn new_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    key: &StopKey,
    candidate: &ApplicationCandidate,
    control_plane: Option<&[ControlPlaneProcess]>,
    requested: &Shape,
    now: &Now,
) -> Result<StoredPlan, ErrorBody> {
    let authority = session::read_authority(journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(journal, &authority.state)?;
    check_protection(key, candidate.hard_protection)?;
    let plan_text: String = session::new_id("plan");
    let plan_id: PlanId = PlanId::new(plan_text.clone()).map_err(|_| session::identity_error())?;
    let home = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| svalnir_core::file::LosslessPath::from_path(&home).ok());
    let outcome: PlanOutcome = client::build_manual_stop(&ManualStopPlan {
        plan_id: &plan_text,
        principal: &session::principal(),
        active: &active,
        config: &config,
        clock: &now.clock,
        created_wall: now.wall,
        home_directory: home.as_ref(),
        candidate,
        protection: &ProtectionContext {
            principal: session::current_uid(),
            control_plane,
        },
        strategy: requested.strategy,
        limits: requested.limits,
    })
    .map_err(|error| match error {
        ManualStopError::Identity => session::identity_error(),
        ManualStopError::Build(error) => plan_error(&error),
    })?;
    let Some(plan) = outcome.plan.clone() else {
        let reasons: Vec<String> = outcome
            .preview
            .omitted
            .iter()
            .flat_map(|omission| omission.reasons.iter())
            .copied()
            .map(plan_view::wire_reason)
            .collect();
        return Err(stop_error(
            key,
            "target_not_eligible",
            ErrorFamily::Eligibility,
            &format!(
                "the {} is not a permitted target ({}); `--force` does not change a protection",
                match key {
                    StopKey::Process(_) => "process",
                    StopKey::Group(_) => "group",
                    StopKey::Sessions(_) => "selection of leftovers",
                    StopKey::EndSession(_) => "session",
                },
                if reasons.is_empty() {
                    "no reason recorded".to_owned()
                } else {
                    reasons.join(", ")
                }
            ),
        ));
    };
    record_plan(journal, environment, key, plan_id, plan, outcome, requested)
}

/// Records a new stop plan: the plan in the journal, its document, and the
/// stop record of `key`, in this sequence.
fn record_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    key: &StopKey,
    plan_id: PlanId,
    plan: Plan,
    outcome: PlanOutcome,
    requested: &Shape,
) -> Result<StoredPlan, ErrorBody> {
    journal
        .try_record_plan(&plan)
        .map_err(|error| journal_error(&error))?;
    let mut document = PlanDocument::new(plan_id.clone(), plan.digest().clone(), outcome);
    document.stop_target = Some(key.clone());
    document.group_membership = requested.membership;
    plan_store::save_plan(environment, &document)?;
    // The stop record is the last write: a request that stops before it
    // leaves a plan that no later request applies.
    plan_store::save_stop(
        environment,
        &StopRecord::new(
            key.clone(),
            plan_id,
            requested.strategy.kind(),
            requested.strategy.grace(),
            requested.limits.verification_window,
        )
        .with_membership(requested.membership),
    )?;
    plan_store::prune(environment);
    Ok(StoredPlan {
        plan,
        document: Some(document),
        document_state: super::clean::DocumentState::Used,
    })
}

/// The reasons of the leftovers that a plan left out, one text for each.
fn omitted_reasons(outcome: &PlanOutcome) -> Vec<String> {
    outcome
        .preview
        .omitted
        .iter()
        .map(|omission| {
            let reasons: Vec<String> = omission
                .reasons
                .iter()
                .copied()
                .map(plan_view::wire_reason)
                .collect();
            format!("{} ({})", omission.target_id, reasons.join(", "))
        })
        .collect()
}

/// Builds and records the plan of a new stop of the leftovers of closed
/// coding-agent sessions: one plan with one process target for each
/// leftover of the selection that no protection leaves out.
fn new_leftover_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    key: &StopKey,
    reading: &LeftoverReading<'_>,
    requested: &Shape,
    now: &Now,
) -> Result<StoredPlan, ErrorBody> {
    let selected: &LeftoverSelectionResult<'_> = match reading.selected {
        Ok(selected) => selected,
        Err(LeftoverSelectionError::NotClosed) => {
            return Err(stop_error(
                key,
                "session_not_closed",
                ErrorFamily::Eligibility,
                "the session is open or its state is not known; only the leftovers of a closed session are stopped, and no timer or option ends an open session here",
            ));
        }
        Err(LeftoverSelectionError::NoLeftover) => return Err(no_leftover(key, &[])),
    };
    if selected.leftovers.is_empty() {
        let not_bound: Vec<String> = not_bound_lines(selected, &[]);
        // Each leftover of the selection is attributed to an application:
        // no plan binds it.
        if !selected.attributed.is_empty() {
            return Err(stop_error(
                key,
                "target_not_eligible",
                ErrorFamily::Eligibility,
                &format!(
                    "no leftover of the selection is a permitted target: {}; such a process is a target only through its application instance",
                    not_bound.join("; ")
                ),
            ));
        }
        return Err(no_leftover(key, &not_bound));
    }
    leftover_plan(
        journal,
        environment,
        key,
        &LeftoverBatch {
            leftovers: &selected.leftovers,
            not_bound: not_bound_lines(selected, &[]),
            control_plane: reading.control_plane,
        },
        requested,
        now,
    )
}

/// The processes of a stop of leftovers or of a session end that the plan
/// does not bind, one text for each, and the status of the record of an
/// ended session.
fn unbound_and_status(
    selected: Option<&Result<LeftoverSelectionResult<'_>, LeftoverSelectionError>>,
    ended: Option<&Result<SessionEndSelection<'_>, SessionEndError>>,
    bound: &[ProcessKey],
) -> (Vec<String>, Option<String>) {
    let mut not_bound: Vec<String> = selected
        .and_then(|selected| selected.as_ref().ok())
        .map_or_else(Vec::new, |selected| not_bound_lines(selected, bound));
    let ended: Option<&SessionEndSelection<'_>> = ended.and_then(|ended| ended.as_ref().ok());
    if let Some(ended) = ended {
        not_bound.extend(unbound_lines(
            &ended.attributed,
            &ended.not_in_inventory,
            bound,
        ));
    }
    let status: Option<String> = ended.map(|ended| client::session_end::status_text(&ended.record));
    (not_bound, status)
}

/// The selection of the hand end of the session of `key`, from a new
/// session report and the session record of its agent. `None` for a key
/// that is not an end of a session.
fn read_session_end<'a>(
    key: &StopKey,
    environment: &Environment,
    snapshot: &'a ProcessSnapshot,
    allow_busy: bool,
) -> Result<Option<Result<SessionEndSelection<'a>, SessionEndError>>, ErrorBody> {
    let consent: BusyConsent = if allow_busy {
        BusyConsent::Given
    } else {
        BusyConsent::No
    };
    let StopKey::EndSession(text) = key else {
        return Ok(None);
    };
    let id: SessionId = SessionId::from_str(text).map_err(|_| session::identity_error())?;
    let SessionId::Open { kind, agent } = id else {
        return Ok(Some(Err(SessionEndError::NotOpen)));
    };
    let report: SessionReport = session_report(environment)?;
    let record = environment
        .seams
        .session_record(environment.home.as_deref(), kind, agent);
    Ok(Some(select_session_end(
        snapshot, &report, id, record, consent,
    )))
}

/// The refusal of a selection of the end of a session.
fn session_end_error(key: &StopKey, error: &SessionEndError) -> ErrorBody {
    match error {
        SessionEndError::NotOpen => stop_error(
            key,
            error.code(),
            ErrorFamily::Eligibility,
            "the session is not open; `--end-session` ends an open session only",
        ),
        SessionEndError::NotFound => stop_error(
            key,
            error.code(),
            ErrorFamily::Evidence,
            "the reading of this invocation has no open session of this identity: its agent exited, or a fact is not known; `svalnir processes sessions --state open` gives the open sessions",
        )
        .with_next_action(NextAction::RefreshObservation),
        SessionEndError::MayBeBusy { status } => stop_error(
            key,
            error.code(),
            ErrorFamily::Eligibility,
            &format!(
                "the session can have work in progress (status: {}); add `--allow-busy` to end it, and its work in progress is lost",
                crate::text::escape(status)
            ),
        )
        .with_fields(&["end_session", "allow_busy"])
        .with_next_action(NextAction::CorrectRequest),
        SessionEndError::AgentNotTarget { reason } => stop_error(
            key,
            error.code(),
            ErrorFamily::Eligibility,
            &format!(
                "the agent of the session is not a target, so no plan ends the session: {}",
                crate::text::escape(reason)
            ),
        ),
    }
}

/// Builds and records the plan of a hand end of one open session: one
/// process target for the agent process generation and for each attached
/// process that no protection leaves out, with no sealed session facts.
fn new_session_end_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    key: &StopKey,
    selected: &Result<SessionEndSelection<'_>, SessionEndError>,
    control_plane: Option<&[ControlPlaneProcess]>,
    requested: &Shape,
    now: &Now,
) -> Result<StoredPlan, ErrorBody> {
    let selected: &SessionEndSelection<'_> = selected
        .as_ref()
        .map_err(|error| session_end_error(key, error))?;
    let not_bound: Vec<String> =
        unbound_lines(&selected.attributed, &selected.not_in_inventory, &[]);
    if selected.processes.is_empty() {
        return Err(stop_error(
            key,
            "target_not_eligible",
            ErrorFamily::Eligibility,
            &format!(
                "no process of the session is a permitted target: {}; such a process is a target only through its application instance",
                not_bound.join("; ")
            ),
        ));
    }
    let authority = session::read_authority(journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(journal, &authority.state)?;
    // One plan binds each process of the session: a session with more
    // processes than one plan holds in the lifetime of a manual plan is
    // refused with its own code.
    // With no usable lifetime the builder reports its own cause.
    let capacity: usize = manual_plan_lifetime(&config).map_or(MAX_LEFTOVER_TARGETS, |lifetime| {
        client::leftover_capacity(requested.mode, requested.grace, lifetime)
    });
    if selected.processes.len() > capacity {
        return Err(stop_error(
            key,
            "session_too_large",
            ErrorFamily::Eligibility,
            &format!(
                "the session has {} processes, and one plan binds at most {capacity} of them in the lifetime of a manual plan",
                selected.processes.len()
            ),
        ));
    }
    let plan_text: String = session::new_id("plan");
    let plan_id: PlanId = PlanId::new(plan_text.clone()).map_err(|_| session::identity_error())?;
    let home = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| svalnir_core::file::LosslessPath::from_path(&home).ok());
    // The execution deadline covers the steps of each target, as for the
    // leftovers.
    let (strategy, limits) =
        client::leftover_stop(requested.mode, requested.grace, selected.processes.len());
    let outcome: PlanOutcome = build_session_end(&SessionEndPlan {
        plan_id: &plan_text,
        principal: &session::principal(),
        active: &active,
        config: &config,
        clock: &now.clock,
        created_wall: now.wall,
        home_directory: home.as_ref(),
        processes: &selected.processes,
        protection: &ProtectionContext {
            principal: session::current_uid(),
            control_plane,
        },
        strategy,
        limits,
    })
    .map_err(|error| match error {
        ManualStopError::Identity => session::identity_error(),
        ManualStopError::Build(error) => plan_error(&error),
    })?;
    let Some(plan) = outcome.plan.clone() else {
        let mut reasons: Vec<String> = omitted_reasons(&outcome);
        reasons.extend(not_bound);
        return Err(stop_error(
            key,
            "target_not_eligible",
            ErrorFamily::Eligibility,
            &format!(
                "no process of the session is a permitted target: {}; `--force` does not change a protection",
                reasons.join("; ")
            ),
        ));
    };
    // A protection that leaves the agent out makes a plan that does not end
    // the session: it is not offered.
    if let Some(agent) = selected.processes.first()
        && !client::session_end::agent_bound(&outcome, &agent.identity)
    {
        return Err(stop_error(
            key,
            "session_agent_not_target",
            ErrorFamily::Eligibility,
            &format!(
                "a protection leaves out the agent of the session, so no plan ends the session: {}",
                omitted_reasons(&outcome).join("; ")
            ),
        ));
    }
    record_plan(journal, environment, key, plan_id, plan, outcome, requested)
}

/// The readings from which a stop request takes its plan.
struct PlanInputs<'r, 'a> {
    key: &'r StopKey,
    selected: Option<&'r Result<LeftoverSelectionResult<'a>, LeftoverSelectionError>>,
    ended: Option<&'r Result<SessionEndSelection<'a>, SessionEndError>>,
    snapshot: &'a ProcessSnapshot,
    control_plane: Option<&'r [ControlPlaneProcess]>,
    requested: &'r Shape,
    now: &'r Now,
}

/// The plan of a stop request: the plan of an earlier request, or a new
/// plan of the subject. The refusals of an end of a session hold also for
/// an earlier plan of the same session: a stored plan is not applied when
/// the new reading refuses the end, for example a session that became busy
/// with no `--allow-busy`.
fn plan_of(
    journal: &mut OperationJournal,
    environment: &Environment,
    earlier: Option<StoredPlan>,
    inputs: &PlanInputs<'_, '_>,
) -> Result<StoredPlan, ErrorBody> {
    let key: &StopKey = inputs.key;
    if let Some(Err(error)) = inputs.ended {
        return Err(session_end_error(key, error));
    }
    if let Some(stored) = earlier {
        return Ok(stored);
    }
    if let Some(ended) = inputs.ended {
        return new_session_end_plan(
            journal,
            environment,
            key,
            ended,
            inputs.control_plane,
            inputs.requested,
            inputs.now,
        );
    }
    if let Some(selected) = inputs.selected {
        return new_leftover_plan(
            journal,
            environment,
            key,
            &LeftoverReading {
                selected,
                control_plane: inputs.control_plane,
            },
            inputs.requested,
            inputs.now,
        );
    }
    let candidate: ApplicationCandidate = candidate_of(
        key,
        inputs.snapshot,
        inputs.control_plane,
        inputs.requested.membership,
    )?;
    new_plan(
        journal,
        environment,
        key,
        &candidate,
        inputs.control_plane,
        inputs.requested,
        inputs.now,
    )
}

/// The leftovers of one plan of a stop of leftovers.
struct LeftoverBatch<'b, 'a> {
    /// The leftovers that the plan binds, at most
    /// [`svalnir_core::plan::MAX_LEFTOVER_TARGETS`].
    leftovers: &'b [SelectedLeftover<'a>],
    /// One text for each leftover of the selection that no plan binds.
    not_bound: Vec<String>,
    control_plane: Option<&'b [ControlPlaneProcess]>,
}

/// Builds and records the plan of a stop of the leftovers of `batch`: one
/// process target for each leftover that no protection leaves out.
fn leftover_plan(
    journal: &mut OperationJournal,
    environment: &Environment,
    key: &StopKey,
    batch: &LeftoverBatch<'_, '_>,
    requested: &Shape,
    now: &Now,
) -> Result<StoredPlan, ErrorBody> {
    let authority = session::read_authority(journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(journal, &authority.state)?;
    let plan_text: String = session::new_id("plan");
    let plan_id: PlanId = PlanId::new(plan_text.clone()).map_err(|_| session::identity_error())?;
    let home = environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| svalnir_core::file::LosslessPath::from_path(&home).ok());
    // The execution deadline covers the steps of each target.
    let (strategy, limits) =
        client::leftover_stop(requested.mode, requested.grace, batch.leftovers.len());
    let outcome: PlanOutcome = client::build_leftover_stop(&LeftoverStopPlan {
        plan_id: &plan_text,
        principal: &session::principal(),
        active: &active,
        config: &config,
        clock: &now.clock,
        created_wall: now.wall,
        home_directory: home.as_ref(),
        leftovers: batch.leftovers,
        protection: &ProtectionContext {
            principal: session::current_uid(),
            control_plane: batch.control_plane,
        },
        strategy,
        limits,
    })
    .map_err(|error| match error {
        ManualStopError::Identity => session::identity_error(),
        ManualStopError::Build(error) => plan_error(&error),
    })?;
    let Some(plan) = outcome.plan.clone() else {
        let mut reasons: Vec<String> = omitted_reasons(&outcome);
        reasons.extend(batch.not_bound.iter().cloned());
        return Err(stop_error(
            key,
            "target_not_eligible",
            ErrorFamily::Eligibility,
            &format!(
                "no leftover of the selection is a permitted target: {}; `--force` does not change a protection",
                reasons.join("; ")
            ),
        ));
    };
    record_plan(journal, environment, key, plan_id, plan, outcome, requested)
}

/// The refusal of a selection with no leftover in the reading. `not_bound`
/// names the leftovers of the report that the inventory does not have.
fn no_leftover(key: &StopKey, not_bound: &[String]) -> ErrorBody {
    let named: String = if not_bound.is_empty() {
        String::new()
    } else {
        format!(" ({})", not_bound.join("; "))
    };
    stop_error(
        key,
        "no_leftover",
        ErrorFamily::Evidence,
        &format!(
            "the reading of this invocation has no leftover of the selection in the inventory{named}: the processes exited, a live agent of their kind makes them not leftovers, or a fact is not known; `svalnir processes sessions` gives the sessions"
        ),
    )
    .with_next_action(NextAction::RefreshObservation)
}

/// One text for each leftover of a selection that no plan binds: a
/// leftover that macOS attributes to an application, with its process ID
/// and the bundle identifier of the application, and a leftover of the
/// report that the inventory does not have, with its process ID. A process
/// generation of `bound`, a target of the plan, is not named.
pub(crate) fn not_bound_lines(
    selected: &LeftoverSelectionResult<'_>,
    bound: &[ProcessKey],
) -> Vec<String> {
    unbound_lines(&selected.attributed, &selected.not_in_inventory, bound)
}

/// One text for each process of a selection that no plan binds: one that
/// macOS attributes to an application, and one of the report that the
/// inventory does not have. A process generation of `bound` is not named.
fn unbound_lines(
    attributed: &[AttributedLeftover<'_>],
    not_in_inventory: &[ProcessKey],
    bound: &[ProcessKey],
) -> Vec<String> {
    let attributed = attributed
        .iter()
        .filter(|leftover| {
            !bound.contains(&ProcessKey {
                pid: leftover.record.identity.pid,
                start_time: leftover.record.identity.start_time,
            })
        })
        .map(|leftover| {
            let label: String = leftover
                .record
                .display_label()
                .map_or_else(String::new, |label| {
                    format!(" ({})", crate::text::escape(&label))
                });
            format!(
                "PID {}{label}: attributed to application {}",
                leftover.record.identity.pid.get(),
                crate::text::escape(leftover.bundle_identifier)
            )
        });
    let missing = not_in_inventory
        .iter()
        .filter(|key| !bound.contains(key))
        .map(|key| {
            format!(
                "PID {}: not in the process inventory of this invocation with the same start time (it started or changed after the inventory, or the inventory could not read it)",
                key.pid.get()
            )
        });
    attributed.chain(missing).collect()
}

/// The selection of leftovers of `key` in `snapshot` and a new session
/// report. `None` for a key that is not a selection of leftovers.
fn read_selection<'a>(
    key: &StopKey,
    environment: &Environment,
    snapshot: &'a ProcessSnapshot,
) -> Result<Option<Result<LeftoverSelectionResult<'a>, LeftoverSelectionError>>, ErrorBody> {
    let StopKey::Sessions(selection) = key else {
        return Ok(None);
    };
    let report: SessionReport = session_report(environment)?;
    Ok(Some(client::select_leftovers(
        snapshot,
        &report,
        selection_of(selection)?,
    )))
}

/// The readings of a stop of leftovers.
struct LeftoverReading<'a> {
    selected: &'a Result<LeftoverSelectionResult<'a>, LeftoverSelectionError>,
    control_plane: Option<&'a [ControlPlaneProcess]>,
}

/// The session report of this invocation, with the change of a test.
#[cfg_attr(
    target_os = "macos",
    expect(
        clippy::unnecessary_wraps,
        reason = "a host other than macOS has no session report"
    )
)]
fn session_report(environment: &Environment) -> Result<SessionReport, ErrorBody> {
    #[cfg(target_os = "macos")]
    let mut report: SessionReport = svalnir_agent::observe::session_report(
        &svalnir_agent::platform::process::DarwinProcessSource::new(),
    );
    #[cfg(not(target_os = "macos"))]
    let mut report: SessionReport = {
        let _ = environment;
        return Err(crate::host::unsupported_platform("processes"));
    };
    environment.seams.edit_session_reading(&mut report);
    Ok(report)
}

fn kind_text(kind: StopKind) -> &'static str {
    match kind {
        StopKind::Graceful => "a request to exit",
        StopKind::ForceAfterGrace => "a request to exit, then a force quit after the grace period",
        StopKind::ImmediateForce => "an immediate force quit",
    }
}

/// The question of a stop: the plan with each bound process, the
/// consequence of the request, and, for a stop of leftovers, each leftover
/// that the plan does not bind (`not_bound`).
fn summary_of(
    key: &StopKey,
    stored: &StoredPlan,
    requested: &Shape,
    now: &Now,
    not_bound: &[String],
    status: Option<&str>,
) -> Result<String, ErrorBody> {
    let mut summary: String = String::new();
    plan_view::render_question(
        &explain(&outcome_of(stored)?, &now.clock),
        &[],
        &mut summary,
    );
    match key {
        StopKey::Process(target) => crate::text::put_line!(
            summary,
            "This request sends {} to process {target}. Unsaved data of the process can be lost.",
            kind_text(requested.strategy.kind())
        ),
        StopKey::Group(instance) => {
            crate::text::put_line!(
                summary,
                "This request sends {} to each process of the list above, the verified members of instance {instance}{}. Unsaved data of these processes can be lost.",
                kind_text(requested.strategy.kind()),
                match requested.membership {
                    Some(GroupMembership::Attributed) => {
                        ", also the processes that macOS attributes to the application from outside its bundle"
                    }
                    _ => "",
                }
            );
            if !not_bound.is_empty() {
                crate::text::put_line!(
                    summary,
                    "Not in the plan, with no signal: {}.",
                    not_bound.join("; ")
                );
            }
        }
        StopKey::EndSession(id) => {
            crate::text::put_line!(
                summary,
                "This request ends the open coding-agent session {id} by hand: it sends {} to each process of the list above, the agent process generation of the session and its attached processes. Each one is checked again before its signal. The work in progress of the session and unsaved data of these processes are lost.",
                kind_text(requested.strategy.kind())
            );
            if let Some(status) = status {
                crate::text::put_line!(
                    summary,
                    "The session record says: {}.",
                    crate::text::escape(status)
                );
            }
            let omitted: Vec<String> = stored
                .document
                .as_ref()
                .map_or_else(Vec::new, |document| omitted_reasons(&document.outcome));
            if !omitted.is_empty() {
                crate::text::put_line!(
                    summary,
                    "Left out, with no signal: {}.",
                    omitted.join("; ")
                );
            }
            if !not_bound.is_empty() {
                crate::text::put_line!(
                    summary,
                    "Not in the plan, with no signal: {}.",
                    not_bound.join("; ")
                );
            }
        }
        StopKey::Sessions(_) => {
            crate::text::put_line!(
                summary,
                "This request sends {} to each process of the list above: the leftovers of closed coding-agent sessions. Each one is checked again before its signal. Unsaved data of these processes can be lost.",
                kind_text(requested.strategy.kind())
            );
            let omitted: Vec<String> = stored
                .document
                .as_ref()
                .map_or_else(Vec::new, |document| omitted_reasons(&document.outcome));
            if !omitted.is_empty() {
                crate::text::put_line!(
                    summary,
                    "Left out, with no signal: {}.",
                    omitted.join("; ")
                );
            }
            if !not_bound.is_empty() {
                crate::text::put_line!(
                    summary,
                    "Not in the plan, with no signal: {}.",
                    not_bound.join("; ")
                );
            }
        }
    }
    Ok(summary)
}

/// The process generations that the process targets of `plan` bind.
fn bound_processes(plan: &Plan) -> Vec<ProcessKey> {
    plan.targets
        .iter()
        .filter_map(|target| match &target.binding {
            TargetBinding::Process(binding) => Some(ProcessKey {
                pid: binding.process.pid,
                start_time: binding.process.start_time,
            }),
            _ => None,
        })
        .collect()
}

/// A leftover, or an attributed member of a group outside the bundle, that
/// no plan binds is also a warning, so that a request with `--yes` or JSON
/// output names it.
fn warn_not_bound(key: &StopKey, not_bound: &[String], invocation: &mut Invocation<'_>) {
    let code: &'static str = match key {
        StopKey::Group(_) => "attributed_member_not_in_plan",
        _ => "leftover_not_in_plan",
    };
    for line in not_bound {
        invocation.warnings.push(Warning {
            code: code.into(),
            message: line.clone(),
        });
    }
}

/// The warning of a grace period that `--force` does not use.
fn warn_unused_grace(arguments: &ProcessesStopArgs, invocation: &mut Invocation<'_>) {
    if arguments.force && arguments.grace.is_some() {
        invocation.warnings.push(Warning {
            code: "grace_not_used".into(),
            message: "`--force` sends the force signal at once; `--grace` has no effect".to_owned(),
        });
    }
}

pub(crate) fn stop(
    arguments: &ProcessesStopArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let key: StopKey = key_of(&arguments.subject)?;
    let requested: Shape = shape(arguments)?;
    warn_unused_grace(arguments, invocation);
    let environment: &Environment = invocation.environment;
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;

    // One client at a time reads the stop record of a process generation
    // or of a group and makes its plan, so two requests make one plan.
    let lock = plan_store::lock_stop(environment, &key, invocation.timeout.unwrap_or(LOCK_WAIT))?;
    // An earlier request for the same subject has the plan. The processes
    // of an applied plan can be gone, so this lookup is before the
    // inventory.
    let earlier: Option<StoredPlan> = earlier_plan(&journal, environment, &key, &requested, &now)?;
    let mut snapshot: ProcessSnapshot = processes::collect_snapshot()?;
    environment.seams.edit_process_reading(&mut snapshot);
    let control_plane: Option<Vec<ControlPlaneProcess>> = control_plane_of_this_process(&snapshot);
    // A stop of leftovers reads the sessions also for an earlier plan, so
    // that the question names each leftover that no plan binds.
    let selected: Option<Result<LeftoverSelectionResult<'_>, LeftoverSelectionError>> =
        read_selection(&key, environment, &snapshot)?;
    // The end of an open session reads the session and the record of its
    // agent. A busy session needs `--allow-busy`.
    let ended: Option<Result<SessionEndSelection<'_>, SessionEndError>> =
        read_session_end(&key, environment, &snapshot, arguments.allow_busy)?;
    // More leftovers than one plan can bind: several plans, each with its
    // own approval.
    if earlier.is_none()
        && let Some(Ok(first)) = &selected
        && let capacity = plan_capacity(&journal, &requested)?
        && first.leftovers.len() > capacity
    {
        drop(journal);
        return stop_batches(
            arguments,
            invocation,
            &Batches {
                host: &host,
                key: &key,
                requested: &requested,
                first,
                capacity,
                control_plane: control_plane.as_deref(),
                now: &now,
            },
            lock,
        );
    }
    let stored: StoredPlan = plan_of(
        &mut journal,
        environment,
        earlier,
        &PlanInputs {
            key: &key,
            selected: selected.as_ref(),
            ended: ended.as_ref(),
            snapshot: &snapshot,
            control_plane: control_plane.as_deref(),
            requested: &requested,
            now: &now,
        },
    )?;
    // The leftovers of this reading that the plan does not bind. A plan of
    // an earlier request binds the processes of its own reading, so a
    // process that it binds is not named.
    let bound: Vec<ProcessKey> = bound_processes(&stored.plan);
    let (mut not_bound, status) = unbound_and_status(selected.as_ref(), ended.as_ref(), &bound);
    // The attributed members of a group outside the bundle of the
    // application that the default membership leaves out.
    not_bound.extend(outside_lines(
        &key,
        requested.membership,
        &snapshot,
        control_plane.as_deref(),
    ));
    let authority = session::read_authority(&journal)?.state;
    drop(journal);
    // The plan and its stop record exist: a later request finds them.
    drop(lock);
    let plan: &Plan = &stored.plan;
    let summary: String = summary_of(
        &key,
        &stored,
        &requested,
        &now,
        &not_bound,
        status.as_deref(),
    )?;
    warn_not_bound(&key, &not_bound, invocation);
    apply::run(
        ApplyFlow {
            plan,
            document: stored.document.clone(),
            authority,
            control_plane,
            no_wait: arguments.apply.no_wait,
            yes: arguments.apply.yes,
            summary,
            what: match key {
                StopKey::Process(_) => "the stop of the process",
                StopKey::Group(_) => "the stop of the group",
                StopKey::Sessions(_) => "the stop of the leftovers",
                StopKey::EndSession(_) => "the end of the session",
            },
            require_agent: false,
            principal: session::principal(),
            request_id: None,
        },
        invocation,
    )
}

/// The most leftovers that one plan of `requested` binds: at most
/// [`MAX_LEFTOVER_TARGETS`], and at most the number whose steps end before
/// a manual plan of the configuration in effect expires.
fn plan_capacity(journal: &OperationJournal, requested: &Shape) -> Result<usize, ErrorBody> {
    let authority = session::read_authority(journal)?;
    let ActiveConfig { config, .. } = session::active_config(journal, &authority.state)?;
    // With no lifetime, the builder refuses the plan with its own reason.
    Ok(
        manual_plan_lifetime(&config).map_or(MAX_LEFTOVER_TARGETS, |lifetime| {
            client::leftover_capacity(requested.mode, requested.grace, lifetime)
        }),
    )
}

/// The first reading of a stop of more leftovers than one plan binds.
struct Batches<'r, 'a> {
    host: &'r Host,
    key: &'r StopKey,
    requested: &'r Shape,
    /// The selection of the first reading. Its order is the order of the
    /// plans.
    first: &'r LeftoverSelectionResult<'a>,
    /// The most leftovers of one plan ([`client::leftover_capacity`]).
    capacity: usize,
    control_plane: Option<&'r [ControlPlaneProcess]>,
    now: &'r Now,
}

/// One plan of a stop of several plans, with its response.
#[derive(Debug, Serialize)]
struct BatchEntry {
    plan_id: PlanId,
    /// The number of process targets of the plan.
    targets: usize,
    /// The response of the apply of the plan.
    response: Response,
}

/// The response of a stop of several plans.
#[derive(Debug, Serialize)]
struct BatchView {
    /// The number of plans of the first reading.
    batches: usize,
    /// Each plan that was made and applied, in their order.
    plans: Vec<BatchEntry>,
}

impl BatchView {
    fn render(&self) -> String {
        let mut out = String::new();
        for (index, entry) in self.plans.iter().enumerate() {
            crate::text::put_line!(
                out,
                "Plan {} of {} ({}, {} process targets):",
                index + 1,
                self.batches,
                entry.plan_id,
                entry.targets
            );
            out.push_str(&entry.response.render());
        }
        out
    }
}

/// The exit status of a stop of several plans: the first status of a plan
/// that is not success, else success.
fn batch_status(statuses: &[ExitStatus]) -> ExitStatus {
    statuses
        .iter()
        .copied()
        .find(|status| *status != ExitStatus::Success)
        .unwrap_or(ExitStatus::Success)
}

/// The warning that names a plan that an earlier step of this command
/// applied, for a response that ends with an error.
fn earlier_plan_warning(entry: &BatchEntry) -> Warning {
    let operation: String = match &entry.response {
        Response::Operation(view) => view.operation.as_ref().map_or_else(
            || "no operation".to_owned(),
            |report| format!("operation {}", report.operation_id),
        ),
        Response::Accepted(view) => view.operation_id.as_ref().map_or_else(
            || "a queued request".to_owned(),
            |operation| format!("operation {operation}"),
        ),
    };
    Warning {
        code: "earlier_plan_applied".into(),
        message: format!(
            "plan {} with {} process targets was applied before this error ({operation})",
            entry.plan_id, entry.targets
        ),
    }
}

/// Stops more leftovers than one plan can bind: plans of at most
/// [`MAX_LEFTOVER_TARGETS`] process targets in the order of the first
/// reading (by session, then by process ID), each with its own question.
/// A plan after the first is made from a new reading of the same
/// leftovers, only after the earlier plan was approved and applied, so a
/// refusal makes no later plan. With `--yes` each plan is applied in turn.
fn stop_batches(
    arguments: &ProcessesStopArgs,
    invocation: &mut Invocation<'_>,
    batches: &Batches<'_, '_>,
    lock: plan_store::StopLock,
) -> Result<ExitStatus, CommandFailure> {
    let keys: Vec<Vec<ProcessKey>> =
        client::leftover_batches(&batches.first.leftovers, batches.capacity)
            .map(|batch| batch.iter().map(leftover_key).collect())
            .collect();
    let count: usize = keys.len();
    // The leftovers that no plan binds are named once, with the first plan.
    let not_bound: Vec<String> = not_bound_lines(batches.first, &[]);
    for line in &not_bound {
        invocation.warnings.push(Warning {
            code: "leftover_not_in_plan".into(),
            message: line.clone(),
        });
    }
    let mut lock: Option<plan_store::StopLock> = Some(lock);
    let mut entries: Vec<BatchEntry> = Vec::new();
    let mut statuses: Vec<ExitStatus> = Vec::new();
    let interrupt = &invocation.environment.interrupt;
    for (index, batch_keys) in keys.iter().enumerate() {
        if interrupt.is_requested() || interrupt.stop_signal().is_some() {
            break;
        }
        let step: Result<Option<(BatchEntry, ExitStatus)>, CommandFailure> = batch_step(
            arguments,
            invocation,
            &BatchStep {
                batches,
                index,
                keys: batch_keys,
                count,
                not_bound: &not_bound,
            },
            &mut lock,
        );
        let (entry, status) = match step {
            Ok(Some(step)) => step,
            Ok(None) => continue,
            Err(failure) => {
                // The error names each plan that was applied before it.
                for entry in &entries {
                    invocation.warnings.push(earlier_plan_warning(entry));
                }
                return Err(failure);
            }
        };
        entries.push(entry);
        statuses.push(status);
        // An interrupt or a stop signal ends the command: no later plan.
        if matches!(
            status,
            ExitStatus::Interrupted | ExitStatus::Terminated | ExitStatus::HungUp
        ) {
            break;
        }
    }
    // No batch gave a plan, as for a single plan with no permitted target.
    let stopped = interrupt
        .stop_signal()
        .map(crate::interrupt::StopSignal::exit_status)
        .or_else(|| interrupt.is_requested().then_some(ExitStatus::Interrupted));
    if entries.is_empty() && stopped.is_none() {
        return Err(stop_error(
            batches.key,
            "target_not_eligible",
            ErrorFamily::Eligibility,
            "no batch of the selection gave a plan: the warnings `batch_not_planned` give the reason of each batch; `--force` does not change a protection",
        )
        .into());
    }
    let status = stopped.unwrap_or_else(|| batch_status(&statuses));
    let view = BatchView {
        batches: count,
        plans: entries,
    };
    invocation.emit_with_status(Kind::Operation, &view, BatchView::render, status)
}

/// One batch of a stop of several plans.
struct BatchStep<'s, 'r, 'a> {
    batches: &'s Batches<'r, 'a>,
    /// The number of the batch, from 0.
    index: usize,
    /// The leftovers of the batch in the first reading.
    keys: &'s [ProcessKey],
    /// The number of batches of the first reading.
    count: usize,
    /// One text for each leftover of the selection that no plan binds.
    not_bound: &'s [String],
}

/// Makes the plan of one batch, asks for it, and applies it. `None` when
/// the batch has no plan: no leftover of it is a leftover in the new
/// reading, or each one is protected; a warning gives the reason, and the
/// later batches still get their plans.
fn batch_step(
    arguments: &ProcessesStopArgs,
    invocation: &mut Invocation<'_>,
    step: &BatchStep<'_, '_, '_>,
    lock: &mut Option<plan_store::StopLock>,
) -> Result<Option<(BatchEntry, ExitStatus)>, CommandFailure> {
    let number: usize = step.index + 1;
    let (stored, summary, control_plane) = match batch_plan(invocation, step, lock) {
        Ok(Some(made)) => made,
        Ok(None) => {
            invocation.warnings.push(Warning {
                code: "batch_not_planned".into(),
                message: format!(
                    "plan {number} of {}: no leftover of its batch is a leftover in the new reading",
                    step.count
                ),
            });
            return Ok(None);
        }
        Err(error) if &*error.code == "target_not_eligible" => {
            invocation.warnings.push(Warning {
                code: "batch_not_planned".into(),
                message: format!("plan {number} of {}: {}", step.count, error.message),
            });
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let environment: &Environment = invocation.environment;
    let authority = session::read_authority(&session::open_journal(environment)?)?.state;
    let request_id: Option<RequestId> = if step.index == 0 {
        None
    } else {
        Some(
            RequestId::new(format!("{}-{number}", invocation.request_id))
                .map_err(|_| session::identity_error())?,
        )
    };
    let mut delivery = Delivery::Collect(Vec::new());
    apply::run_to(
        ApplyFlow {
            plan: &stored.plan,
            document: stored.document.clone(),
            authority,
            control_plane,
            no_wait: arguments.apply.no_wait,
            yes: arguments.apply.yes,
            summary,
            what: "the stop of the leftovers",
            require_agent: false,
            principal: session::principal(),
            request_id,
        },
        invocation,
        &mut delivery,
    )?;
    let Delivery::Collect(mut responses) = delivery else {
        return Ok(None);
    };
    Ok(responses.pop().map(|(response, status)| {
        (
            BatchEntry {
                plan_id: stored.plan.plan_id.clone(),
                targets: stored.plan.targets.len(),
                response,
            },
            status,
        )
    }))
}

/// The process generation of a leftover.
fn leftover_key(leftover: &SelectedLeftover<'_>) -> ProcessKey {
    ProcessKey {
        pid: leftover.record.identity.pid,
        start_time: leftover.record.identity.start_time,
    }
}

/// A plan of a stop of several plans, its question, and the control plane
/// of its reading.
type BatchPlan = (StoredPlan, String, Option<Vec<ControlPlaneProcess>>);

/// Makes and records the plan of one batch of `step` and its question. The first plan binds the first batch of the first reading. A
/// later plan binds the leftovers of `batch_keys` that a new reading still
/// has as leftovers, so that its evidence is new; `None` when it has none.
fn batch_plan(
    invocation: &Invocation<'_>,
    step: &BatchStep<'_, '_, '_>,
    lock: &mut Option<plan_store::StopLock>,
) -> Result<Option<BatchPlan>, ErrorBody> {
    let (batches, index, batch_keys, count): (&Batches<'_, '_>, usize, &[ProcessKey], usize) =
        (step.batches, step.index, step.keys, step.count);
    let environment: &Environment = invocation.environment;
    let key: &StopKey = batches.key;
    // One client at a time makes a plan of the stop key; the lock of the
    // first plan is the lock of the first reading.
    let _held: plan_store::StopLock = match lock.take() {
        Some(held) => held,
        None => plan_store::lock_stop(environment, key, invocation.timeout.unwrap_or(LOCK_WAIT))?,
    };
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let fresh: Now;
    let now: &Now = if index == 0 {
        batches.now
    } else {
        fresh = Now::read(batches.host)?;
        &fresh
    };
    let (stored, control_plane): (StoredPlan, Option<Vec<ControlPlaneProcess>>) = if index == 0 {
        let first: &[SelectedLeftover<'_>] =
            client::leftover_batches(&batches.first.leftovers, batches.capacity)
                .next()
                .unwrap_or_default();
        let stored: StoredPlan = leftover_plan(
            &mut journal,
            environment,
            key,
            &LeftoverBatch {
                leftovers: first,
                not_bound: Vec::new(),
                control_plane: batches.control_plane,
            },
            batches.requested,
            now,
        )?;
        (
            stored,
            batches.control_plane.map(<[ControlPlaneProcess]>::to_vec),
        )
    } else {
        let mut snapshot: ProcessSnapshot = processes::collect_snapshot()?;
        environment.seams.edit_process_reading(&mut snapshot);
        let control_plane: Option<Vec<ControlPlaneProcess>> =
            control_plane_of_this_process(&snapshot);
        let Some(Ok(selected)) = read_selection(key, environment, &snapshot)? else {
            return Ok(None);
        };
        let leftovers: Vec<SelectedLeftover<'_>> = selected
            .leftovers
            .into_iter()
            .filter(|leftover| batch_keys.contains(&leftover_key(leftover)))
            .collect();
        if leftovers.is_empty() {
            return Ok(None);
        }
        let stored: StoredPlan = leftover_plan(
            &mut journal,
            environment,
            key,
            &LeftoverBatch {
                leftovers: &leftovers,
                not_bound: Vec::new(),
                control_plane: control_plane.as_deref(),
            },
            batches.requested,
            now,
        )?;
        (stored, control_plane)
    };
    let mut summary: String = String::new();
    crate::text::put_line!(
        summary,
        "Plan {} of {}: the leftovers of the selection are more than one plan binds ({}), so each plan has its own question. A refusal makes no later plan.",
        index + 1,
        count,
        batches.capacity
    );
    // The first question names each leftover of the selection that no
    // plan binds.
    let not_bound: &[String] = if index == 0 { step.not_bound } else { &[] };
    summary.push_str(&summary_of(
        key,
        &stored,
        batches.requested,
        now,
        not_bound,
        None,
    )?);
    Ok(Some((stored, summary, control_plane)))
}
