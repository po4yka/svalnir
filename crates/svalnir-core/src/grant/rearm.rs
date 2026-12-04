use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::authorize::{RefusalReason, standing_refusal};
use super::guard::{GuardStanding, guard_standing};
use super::pause::{ControlClock, pause_status};
use super::state::{AuthorityState, InstanceInhibition, policy_id};
use crate::action::ErrorFamily;
use crate::authority::Generation;
use crate::id::{IncidentId, RequestId};
use crate::policy::{Cooldown, CooldownStatus, PolicyId, WorkUsage};
use crate::process::Uid;
use crate::time::WallTime;

pub const MAX_BUDGET_GENERATIONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "guard", rename_all = "snake_case")]
pub enum IncidentUsage {
    Disk {
        usage: WorkUsage,
        passes_started: u32,
    },
    Memory {
        consumed_slots: u32,
        reserved_slots: u32,
    },
}

impl IncidentUsage {
    const fn policy(&self) -> PolicyId {
        match self {
            Self::Disk { .. } => PolicyId::DiskGuard,
            Self::Memory { .. } => PolicyId::MemoryGuard,
        }
    }

    fn has_reservation(&self) -> bool {
        match self {
            Self::Disk { usage, .. } => {
                usage.reserved_bytes.get() != 0 || usage.reserved_items.get() != 0
            }
            Self::Memory { reserved_slots, .. } => *reserved_slots != 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationBasis {
    IncidentOpened,
    Rearmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetGenerationRecord {
    pub generation: Generation,
    pub basis: GenerationBasis,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub authorized_by: Option<Uid>,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub request_id: Option<RequestId>,
    pub started_at: WallTime,
    #[serde(deserialize_with = "crate::authority::required_option::deserialize")]
    pub final_usage: Option<IncidentUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentBudget {
    pub incident_id: IncidentId,
    #[serde(with = "policy_id")]
    pub policy: PolicyId,
    pub generation: Generation,
    pub history: Vec<BudgetGenerationRecord>,
    pub volatile_exception_at_open: bool,
}

impl IncidentBudget {
    pub fn open(
        incident_id: IncidentId,
        policy: PolicyId,
        state: &AuthorityState,
        inhibition: &InstanceInhibition,
        now: WallTime,
    ) -> Self {
        let generation: Generation = Generation::new(1);
        let volatile_exception_at_open: bool = policy == PolicyId::MemoryGuard
            && guard_standing(state, inhibition, policy, now) == GuardStanding::Active
            && state
                .active
                .as_ref()
                .is_some_and(|active| active.scope.memory.allow_volatile_journal_on_critical)
            && state
                .guard(policy)
                .and_then(|guard| guard.grant.as_ref())
                .is_some_and(|grant| grant.allow_volatile_journal_on_critical);
        Self {
            incident_id,
            policy,
            generation,
            history: vec![BudgetGenerationRecord {
                generation,
                basis: GenerationBasis::IncidentOpened,
                authorized_by: None,
                request_id: None,
                started_at: now,
                final_usage: None,
            }],
            volatile_exception_at_open,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RearmRequest {
    pub principal: Uid,
    pub policy: PolicyId,
    pub incident_id: IncidentId,
    pub generation: Generation,
    pub request_id: Option<RequestId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentCondition<'a> {
    pub usage: IncidentUsage,
    pub outstanding_operation: bool,
    pub unknown_outcome: bool,
    pub cooldowns: &'a [Cooldown],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RearmRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
    #[error("the request does not name the incident of the record")]
    UnknownIncident,
    #[error("the guard has no standing for a rearm: {0}")]
    NotAuthorized(RefusalReason),
    #[error("the budget generation {requested} is not the current generation {current}")]
    GenerationConflict {
        requested: Generation,
        current: Generation,
    },
    #[error("an operation of the incident is not settled")]
    OperationUnsettled,
    #[error("an earlier outcome of the incident is not known")]
    UnknownOutcome,
    #[error("the usage is not the usage of the guard of the incident")]
    UsageMismatch,
    #[error("the incident has the largest number of budget generations")]
    HistoryFull,
    #[error("the budget record of the incident is not usable")]
    RecordNotUsable,
}

impl RearmRefusal {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WrongPrincipal => "wrong_principal",
            Self::UnknownIncident => "incident_not_found",
            Self::NotAuthorized(reason) => reason.code(),
            Self::GenerationConflict { .. } => "generation_conflict",
            Self::OperationUnsettled => "incident_operation_unsettled",
            Self::UnknownOutcome => "incident_outcome_unknown",
            Self::UsageMismatch | Self::RecordNotUsable => "incident_record_not_usable",
            Self::HistoryFull => "budget_generations_exhausted",
        }
    }

    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::WrongPrincipal => ErrorFamily::Authority,
            Self::NotAuthorized(reason) => reason.family(),
            Self::UnknownIncident
            | Self::GenerationConflict { .. }
            | Self::UsageMismatch
            | Self::RecordNotUsable => ErrorFamily::Evidence,
            Self::OperationUnsettled | Self::HistoryFull => ErrorFamily::Limits,
            Self::UnknownOutcome => ErrorFamily::Outcome,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rearm {
    pub budget: IncidentBudget,
    pub previous_generation: Generation,
    pub new_generation: Generation,
    pub retained_usage: IncidentUsage,
    pub cooldowns_in_force: Vec<Cooldown>,
    pub already_recorded: bool,
}

fn history_is_complete(budget: &IncidentBudget) -> bool {
    let mut expected: Option<Generation> = Some(Generation::new(1));
    let last: usize = budget.history.len().saturating_sub(1);
    for (index, entry) in budget.history.iter().enumerate() {
        if expected != Some(entry.generation) || (index < last && entry.final_usage.is_none()) {
            return false;
        }
        expected = entry.generation.next();
    }
    budget
        .history
        .last()
        .is_some_and(|entry| entry.generation == budget.generation)
}

fn made_by(budget: &IncidentBudget, request: &RearmRequest) -> Option<Rearm> {
    let id: &RequestId = request.request_id.as_ref()?;
    let index: usize = budget
        .history
        .iter()
        .position(|entry| entry.request_id.as_ref() == Some(id))?;
    let made: &BudgetGenerationRecord = budget.history.get(index)?;
    let previous: &BudgetGenerationRecord = budget.history.get(index.checked_sub(1)?)?;
    if made.basis != GenerationBasis::Rearmed
        || made.authorized_by != Some(request.principal)
        || previous.generation != request.generation
        || previous.generation.next() != Some(made.generation)
    {
        return None;
    }
    Some(Rearm {
        budget: budget.clone(),
        previous_generation: previous.generation,
        new_generation: made.generation,
        retained_usage: previous.final_usage?,
        cooldowns_in_force: Vec::new(),
        already_recorded: true,
    })
}

pub fn rearm(
    state: &AuthorityState,
    inhibition: &InstanceInhibition,
    budget: &IncidentBudget,
    condition: &IncidentCondition<'_>,
    request: &RearmRequest,
    clock: &ControlClock<'_>,
) -> Result<Rearm, RearmRefusal> {
    if request.principal != state.principal {
        return Err(RearmRefusal::WrongPrincipal);
    }
    if request.incident_id != budget.incident_id || request.policy != budget.policy {
        return Err(RearmRefusal::UnknownIncident);
    }
    if let Some(made) = made_by(budget, request) {
        return Ok(made);
    }
    let standing: GuardStanding = guard_standing(state, inhibition, request.policy, clock.wall);
    if let Some(reason) = standing_refusal(standing) {
        return Err(RearmRefusal::NotAuthorized(reason));
    }
    let paused: bool = [state.pause.as_ref(), inhibition.pause.as_ref()]
        .into_iter()
        .any(|pause| pause_status(pause, clock).is_paused());
    if paused {
        return Err(RearmRefusal::NotAuthorized(RefusalReason::AutomationPaused));
    }
    if request.generation != budget.generation {
        return Err(RearmRefusal::GenerationConflict {
            requested: request.generation,
            current: budget.generation,
        });
    }
    if condition.usage.policy() != budget.policy {
        return Err(RearmRefusal::UsageMismatch);
    }
    if condition.unknown_outcome {
        return Err(RearmRefusal::UnknownOutcome);
    }
    if condition.outstanding_operation || condition.usage.has_reservation() {
        return Err(RearmRefusal::OperationUnsettled);
    }
    if !history_is_complete(budget) {
        return Err(RearmRefusal::RecordNotUsable);
    }
    if budget.history.len() >= MAX_BUDGET_GENERATIONS {
        return Err(RearmRefusal::HistoryFull);
    }
    let new_generation: Generation = budget
        .generation
        .next()
        .ok_or(RearmRefusal::RecordNotUsable)?;
    let mut next: IncidentBudget = budget.clone();
    match next.history.last_mut() {
        Some(current)
            if current.generation == budget.generation && current.final_usage.is_none() =>
        {
            current.final_usage = Some(condition.usage);
        }
        _ => return Err(RearmRefusal::RecordNotUsable),
    }
    next.history.push(BudgetGenerationRecord {
        generation: new_generation,
        basis: GenerationBasis::Rearmed,
        authorized_by: Some(request.principal),
        request_id: request.request_id.clone(),
        started_at: clock.wall,
        final_usage: None,
    });
    next.generation = new_generation;
    let cooldowns_in_force: Vec<Cooldown> = condition
        .cooldowns
        .iter()
        .filter(|cooldown| cooldown.status(clock.clock) != CooldownStatus::Elapsed)
        .cloned()
        .collect();
    Ok(Rearm {
        budget: next,
        previous_generation: budget.generation,
        new_generation,
        retained_usage: condition.usage,
        cooldowns_in_force,
        already_recorded: false,
    })
}
