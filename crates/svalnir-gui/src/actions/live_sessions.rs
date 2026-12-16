//! The live plans of a stop of coding-agent session processes (`SES-08`,
//! `SES-09`): the leftovers of closed sessions, and the hand end of one open
//! session. Both come from the functions that `processes stop` uses
//! (`client::select_leftovers`, `client::build_leftover_stop`,
//! `client::session_end`), so both clients bind the same processes in the
//! same way. Nothing is recorded until the user confirms a plan; the plan
//! then goes through the queue of the journal and needs the agent.

use super::{
    ActionState, SessionStop, StopProposal, StopScope, StopTarget,
    live::{
        clocks_of, existing_journal_refusal, expiry_wall, journal_refusal, plan_targets,
        read_authority,
    },
};
use crate::data::live_records::process_collector;
use std::{path::Path, str::FromStr as _, sync::Arc};
use svalnir_agent::{
    client::{
        self, ActiveConfig, ActiveConfigError, AttributedLeftover, LeftoverSelection,
        LeftoverSelectionError, LeftoverStopPlan, ManualStopError, StopMode,
        session_end::{
            BusyConsent, SessionEndError, SessionEndPlan, agent_bound, build_session_end, is_idle,
            select_session_end, status_text,
        },
    },
    journal::OperationJournal,
    observe::{self, Host, StoredAuthority},
    platform::process::{ProcessSnapshot, control_plane_of_this_process, read_session_record},
};
use svalnir_core::{
    action::{ClientRole, Plan},
    file::LosslessPath,
    plan::{PlanOutcome, manual_plan_lifetime},
    policy::ProtectionContext,
    quantity::Nanoseconds,
    session::{ProcessKey, SessionId, SessionReport},
};

/// One sentence for each process of a selection that no plan binds.
fn unbound_notes(attributed: &[AttributedLeftover<'_>], missing: &[ProcessKey]) -> Vec<String> {
    attributed
        .iter()
        .map(|process| {
            format!(
                "PID {}: attributed to application {}; no plan binds it.",
                process.record.identity.pid.get(),
                process.bundle_identifier
            )
        })
        .chain(missing.iter().map(|key| {
            format!(
                "PID {}: not in the process inventory of this reading with the same start time; no plan binds it.",
                key.pid.get()
            )
        }))
        .collect()
}

/// One sentence for each process that the plan builder left out.
fn omitted_notes(outcome: &PlanOutcome) -> Vec<String> {
    outcome
        .preview
        .omitted
        .iter()
        .map(|omission| {
            let reasons: Vec<String> = omission
                .reasons
                .iter()
                .map(|reason| client::cleanup::omission_reason_name(*reason))
                .collect();
            format!(
                "Target {}: left out ({}); it gets no signal.",
                omission.target_id,
                reasons.join(", ")
            )
        })
        .collect()
}

fn build_error(error: &ManualStopError) -> ActionState {
    match error {
        ManualStopError::Identity => ActionState::refused("identity_unavailable"),
        ManualStopError::Build(_) => ActionState::refused("plan_not_buildable"),
    }
}

/// The readings and the authority of one preparation.
struct Inputs<'a> {
    active: &'a svalnir_core::grant::ActiveRevision,
    config: &'a svalnir_core::config::ValidatedConfig,
    clock: &'a svalnir_core::policy::EvaluationClock,
    wall: svalnir_core::time::WallTime,
    home: Option<&'a LosslessPath>,
    principal: &'a svalnir_core::action::Principal,
    protection: &'a ProtectionContext<'a>,
    grace: Nanoseconds,
    capacity: usize,
}

/// The two plans of a preparation, the scope, and the notes.
type Prepared = (Arc<Plan>, Arc<Plan>, StopScope, Vec<String>);

/// Makes the two plans of `stop` for the journal at `path`. The caller
/// checked that the agent holds the coordinator lock and that `HOME` is the
/// home directory of the account record.
pub(super) fn prepare(path: &Path, stop: &SessionStop) -> Result<StopProposal, ActionState> {
    let journal: OperationJournal = match observe::open_existing_journal_read_only(path) {
        Ok(Some(journal)) => journal,
        Ok(None) => return Err(ActionState::Unavailable(super::Unavailable::NoJournal)),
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
    let host: Host =
        Host::open().map_err(|_| ActionState::Unavailable(super::Unavailable::Clock))?;
    let (clock, wall) = clocks_of(&host)?;
    // One collector gives the inventory and the session report.
    let collector = process_collector(&host)
        .map_err(|_| ActionState::refused("process_reading_unavailable"))?;
    let snapshot: ProcessSnapshot = collector
        .collect()
        .map_err(|_| ActionState::refused("process_reading_unavailable"))?;
    let report: SessionReport = observe::session_report(collector.source());
    let control_plane = control_plane_of_this_process(&snapshot);
    let protection = ProtectionContext {
        principal: observe::current_uid(),
        control_plane: control_plane.as_deref(),
    };
    let account_home = svalnir_agent::platform::account::verify_process_home().ok();
    let home: Option<LosslessPath> = account_home
        .as_deref()
        .and_then(|home| std::fs::canonicalize(home).ok())
        .and_then(|home| LosslessPath::from_path(&home).ok());
    let principal = client::principal(ClientRole::Gui);
    let grace: Nanoseconds = Nanoseconds::try_from(client::DEFAULT_STOP_GRACE)
        .map_err(|_| ActionState::refused("plan_not_buildable"))?;
    let lifetime: Nanoseconds =
        manual_plan_lifetime(&config).ok_or_else(|| ActionState::refused("plan_not_buildable"))?;
    // The quit plan and the force-quit plan bind the same processes, so a
    // plan holds what fits the deadlines of both (`SES-13`).
    let capacity: usize = client::leftover_capacity(StopMode::Graceful, grace, lifetime).min(
        client::leftover_capacity(StopMode::ImmediateForce, grace, lifetime),
    );
    let inputs = Inputs {
        active: &active,
        config: &config,
        clock: &clock,
        wall,
        home: home.as_ref(),
        principal: &principal,
        protection: &protection,
        grace,
        capacity,
    };
    let (quit, force, scope, mut notes) = match stop {
        SessionStop::Leftovers { session } => {
            leftovers(&snapshot, &report, session.as_deref(), &inputs)?
        }
        SessionStop::End { session, .. } => end(
            &snapshot,
            &report,
            session,
            account_home.as_deref(),
            &inputs,
        )?,
    };
    // The dialog lists exactly the processes that the sealed plans bind.
    // The two plans come from one reading, so they bind the same
    // processes; plans that do not are not offered.
    let targets: Vec<StopTarget> = plan_targets(&quit, &snapshot);
    if targets.is_empty() || targets != plan_targets(&force, &snapshot) {
        return Err(ActionState::refused("plan_not_buildable"));
    }
    notes.dedup();
    Ok(StopProposal {
        membership: client::GroupMembership::Bundle,
        outside: 0,
        instance: stop.key(),
        name: stop.name(),
        targets,
        expires_at: expiry_wall(&quit),
        quit: Some(quit),
        force: Some(force),
        scope,
        notes,
    })
}

/// The plans of the first batch of the leftovers of `session`, or of each
/// closed set.
fn leftovers(
    snapshot: &ProcessSnapshot,
    report: &SessionReport,
    session: Option<&str>,
    inputs: &Inputs<'_>,
) -> Result<Prepared, ActionState> {
    let selection: LeftoverSelection = match session {
        Some(text) => LeftoverSelection::Session(
            SessionId::from_str(text).map_err(|_| ActionState::refused("session_not_closed"))?,
        ),
        None => LeftoverSelection::AllClosed,
    };
    let selected =
        client::select_leftovers(snapshot, report, selection).map_err(|error| match error {
            LeftoverSelectionError::NotClosed => ActionState::refused("session_not_closed"),
            LeftoverSelectionError::NoLeftover => ActionState::refused("no_leftover"),
        })?;
    let mut notes: Vec<String> = unbound_notes(&selected.attributed, &selected.not_in_inventory);
    if selected.leftovers.is_empty() {
        return Err(if selected.attributed.is_empty() {
            ActionState::refused("no_leftover")
        } else {
            ActionState::Refused {
                code: "target_not_eligible".to_owned(),
                reason: format!(
                    "No leftover of the selection is a permitted target: {}",
                    notes.join(" ")
                ),
            }
        });
    }
    let build = |batch: &[client::SelectedLeftover<'_>], mode: StopMode| {
        let plan_text: String = client::new_id("plan");
        let (strategy, limits) = client::leftover_stop(mode, inputs.grace, batch.len());
        client::build_leftover_stop(&LeftoverStopPlan {
            plan_id: &plan_text,
            principal: inputs.principal,
            active: inputs.active,
            config: inputs.config,
            clock: inputs.clock,
            created_wall: inputs.wall,
            home_directory: inputs.home,
            leftovers: batch,
            protection: inputs.protection,
            strategy,
            limits,
        })
        .map_err(|error| build_error(&error))
    };
    let batches = client::leftover_batches(&selected.leftovers, inputs.capacity);
    let (batch, quit, later) = first_eligible(batches, selected.leftovers.len(), |batch| {
        let outcome = build(batch, StopMode::Graceful)?;
        notes.extend(omitted_notes(&outcome));
        Ok(outcome.plan)
    })?;
    let force = build(batch, StopMode::ImmediateForce)?
        .plan
        .ok_or_else(|| ActionState::refused("target_not_eligible"))?;
    if later > 0 {
        notes.push(format!(
            "{later} more leftovers need a later plan with its own approval: use Stop all leftovers again after this stop."
        ));
    }
    Ok((Arc::new(quit), Arc::new(force), StopScope::Leftovers, notes))
}

fn first_eligible<'a, T, P>(
    batches: std::slice::Chunks<'a, T>,
    mut remaining: usize,
    mut prepare: impl FnMut(&'a [T]) -> Result<Option<P>, ActionState>,
) -> Result<(&'a [T], P, usize), ActionState> {
    for batch in batches {
        remaining = remaining.saturating_sub(batch.len());
        if let Some(plan) = prepare(batch)? {
            return Ok((batch, plan, remaining));
        }
    }
    Err(ActionState::refused("target_not_eligible"))
}

/// The plans of the hand end of the open session `session`. The plans are
/// made also for a busy session: the dialog states that work in progress is
/// lost and sends a plan only after the explicit consent of the user.
fn end(
    snapshot: &ProcessSnapshot,
    report: &SessionReport,
    session: &str,
    account_home: Option<&Path>,
    inputs: &Inputs<'_>,
) -> Result<Prepared, ActionState> {
    let id: SessionId =
        SessionId::from_str(session).map_err(|_| ActionState::refused("session_not_open"))?;
    let SessionId::Open { kind, agent } = id else {
        return Err(ActionState::refused("session_not_open"));
    };
    let record = read_session_record(account_home, kind, agent);
    let selected = select_session_end(snapshot, report, id, record, BusyConsent::Given).map_err(
        |error| match error {
            SessionEndError::NotOpen => ActionState::refused("session_not_open"),
            SessionEndError::NotFound => ActionState::refused("session_not_found"),
            SessionEndError::MayBeBusy { .. } => ActionState::refused("session_busy"),
            SessionEndError::AgentNotTarget { reason } => ActionState::Refused {
                code: "session_agent_not_target".to_owned(),
                reason: format!(
                    "The agent of the session is not a target, so no plan ends the session: {reason}"
                ),
            },
        },
    )?;
    if selected.processes.len() > inputs.capacity {
        return Err(ActionState::refused("session_too_large"));
    }
    let mut notes: Vec<String> = vec![format!(
        "The session record says: {}.",
        status_text(&selected.record)
    )];
    notes.extend(unbound_notes(
        &selected.attributed,
        &selected.not_in_inventory,
    ));
    let busy: bool = !is_idle(&selected.record);
    let build = |mode: StopMode| -> Result<(Arc<Plan>, Vec<String>), ActionState> {
        let plan_text: String = client::new_id("plan");
        let (strategy, limits) =
            client::leftover_stop(mode, inputs.grace, selected.processes.len());
        let outcome: PlanOutcome = build_session_end(&SessionEndPlan {
            plan_id: &plan_text,
            principal: inputs.principal,
            active: inputs.active,
            config: inputs.config,
            clock: inputs.clock,
            created_wall: inputs.wall,
            home_directory: inputs.home,
            processes: &selected.processes,
            protection: inputs.protection,
            strategy,
            limits,
        })
        .map_err(|error| build_error(&error))?;
        // A plan that leaves out the agent does not end the session.
        if let Some(agent) = selected.processes.first()
            && !agent_bound(&outcome, &agent.identity)
        {
            return Err(ActionState::Refused {
                code: "session_agent_not_target".to_owned(),
                reason: format!(
                    "A protection leaves out the agent of the session, so no plan ends the session: {}",
                    omitted_notes(&outcome).join(" ")
                ),
            });
        }
        let omitted: Vec<String> = omitted_notes(&outcome);
        outcome
            .plan
            .map(|plan| (Arc::new(plan), omitted))
            .ok_or_else(|| ActionState::refused("target_not_eligible"))
    };
    let (quit, omitted) = build(StopMode::Graceful)?;
    let (force, _) = build(StopMode::ImmediateForce)?;
    notes.extend(omitted);
    Ok((quit, force, StopScope::EndSession { busy }, notes))
}

#[test]
fn a_protected_batch_does_not_hide_the_next_permitted_target() {
    let candidates = [false, false, true, false, true];
    let result = first_eligible(candidates.chunks(2), candidates.len(), |batch| {
        Ok(batch.iter().position(|value| *value))
    });
    assert!(matches!(result, Ok(([true, false], 0, 1))));
    let protected = [false, false];
    assert!(first_eligible(protected.chunks(1), protected.len(), |_| Ok(None::<usize>)).is_err());
}
