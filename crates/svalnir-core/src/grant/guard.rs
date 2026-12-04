use serde::Serialize;
use thiserror::Error;

use super::scope::{PolicyScope, ScopeDifference, ScopeEffect, difference};
use super::state::{
    ActiveRevision, AuthorityState, Change, Fallback, GuardAuthority, InhibitedGuard,
    InhibitionCause, InstanceInhibition, Settled, policy_id,
};
use crate::action::ActionClass;
use crate::authority::{ActionGrant, ActionGrantRef, Generation};
use crate::id::{ActionGrantId, PolicyRevisionId};
use crate::policy::PolicyId;
use crate::process::Uid;
use crate::time::WallTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Acceptance {
    PermanentEviction,
    ApplicationExit,
    ForceQuit,
}

impl Acceptance {
    pub fn classes(self) -> Vec<ActionClass> {
        match self {
            Self::PermanentEviction => vec![ActionClass::EvictRegenerableData],
            Self::ApplicationExit => vec![ActionClass::RequestApplicationExit],
            Self::ForceQuit => vec![
                ActionClass::RequestApplicationExit,
                ActionClass::ForceApplicationExit,
            ],
        }
    }

    pub fn classes_of(acceptances: &[Self]) -> Vec<ActionClass> {
        let mut classes: Vec<ActionClass> = Vec::new();
        for class in acceptances
            .iter()
            .flat_map(|acceptance| acceptance.classes())
        {
            if !classes.contains(&class) {
                classes.push(class);
            }
        }
        classes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardStanding {
    Active,
    NoActiveRevision,
    Inhibited,
    NotRequested,
    ObserveProfile,
    Disabled,
    NoGrant,
    GrantRevoked,
    GrantExpired,
    AcceptanceRequired,
}

fn covers_scope(grant: &ActionGrant, scope: &PolicyScope, policy: PolicyId) -> bool {
    scope
        .action_classes(policy)
        .iter()
        .all(|class| grant.action_classes.contains(class))
        && scope
            .escalations(policy)
            .iter()
            .all(|escalation| grant.escalations.contains(escalation))
        && scope
            .rules(policy)
            .iter()
            .all(|rule| grant.rules.contains(rule))
}

pub(super) fn uncovered(
    guard: &GuardAuthority,
    scope: &PolicyScope,
) -> Option<Vec<ScopeDifference>> {
    let reviewed: &PolicyScope = guard.reviewed.as_ref()?;
    guard.grant.as_ref()?;
    Some(
        difference(reviewed, scope)
            .into_iter()
            .filter(|difference| {
                difference.guards.includes(guard.policy)
                    && difference.effect == ScopeEffect::Widening
            })
            .collect(),
    )
}

pub fn guard_standing(
    state: &AuthorityState,
    inhibition: &InstanceInhibition,
    policy: PolicyId,
    now: WallTime,
) -> GuardStanding {
    let Some(active) = &state.active else {
        return GuardStanding::NoActiveRevision;
    };
    if inhibition.inhibits(policy) {
        return GuardStanding::Inhibited;
    }
    if !active.scope.requests(policy) {
        return GuardStanding::NotRequested;
    }
    if !active.scope.profile_permits_intervention() {
        return GuardStanding::ObserveProfile;
    }
    let Some(guard) = state.guard(policy).filter(|guard| guard.enabled) else {
        return GuardStanding::Disabled;
    };
    let Some(grant) = &guard.grant else {
        return GuardStanding::NoGrant;
    };
    if grant.revoked {
        return GuardStanding::GrantRevoked;
    }
    if !grant.is_in_effect(now) {
        return GuardStanding::GrantExpired;
    }
    let covers: bool = grant.principal == state.principal
        && grant.policy_revision == active.revision.revision_id
        && covers_scope(grant, &active.scope, policy)
        && uncovered(guard, &active.scope).is_some_and(|widening| widening.is_empty());
    if covers {
        GuardStanding::Active
    } else {
        GuardStanding::AcceptanceRequired
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableRequest {
    pub principal: Uid,
    pub policy: PolicyId,
    pub accepted: Vec<ActionClass>,
    pub reviewed_revision: Option<PolicyRevisionId>,
    pub grant_id: ActionGrantId,
    pub now: WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnableRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
    #[error("no policy revision is in effect")]
    NoActiveRevision,
    #[error("a request must name the reviewed policy revision")]
    ReviewedRevisionRequired,
    #[error("the reviewed policy revision {reviewed} is not the revision in effect {active}")]
    RevisionConflict {
        reviewed: PolicyRevisionId,
        active: PolicyRevisionId,
    },
    #[error("the profile in effect permits no automatic intervention")]
    ObserveProfile,
    #[error("the configuration in effect does not request the guard")]
    GuardNotRequested,
    #[error("the accepted action classes are not the classes that the guard can use")]
    AcceptanceMismatch {
        missing: Vec<ActionClass>,
        excess: Vec<ActionClass>,
    },
    #[error("the identity of the new action grant is in use")]
    GrantIdInUse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnableReport {
    #[serde(serialize_with = "policy_id::serialize")]
    pub policy: PolicyId,
    pub grant: ActionGrantRef,
    pub policy_revision: PolicyRevisionId,
    pub action_classes: Vec<ActionClass>,
    pub unchanged: bool,
}

fn check_acceptance(
    required: &[ActionClass],
    accepted: &[ActionClass],
) -> Result<(), EnableRefusal> {
    let missing: Vec<ActionClass> = required
        .iter()
        .filter(|class| !accepted.contains(class))
        .cloned()
        .collect();
    let mut excess: Vec<ActionClass> = Vec::new();
    for class in accepted {
        if !required.contains(class) && !excess.contains(class) {
            excess.push(class.clone());
        }
    }
    if missing.is_empty() && excess.is_empty() {
        Ok(())
    } else {
        Err(EnableRefusal::AcceptanceMismatch { missing, excess })
    }
}

fn accepted_grant(
    state: &AuthorityState,
    active: &ActiveRevision,
    earlier: Option<&ActionGrant>,
    request: &EnableRequest,
) -> Result<ActionGrant, EnableRefusal> {
    let policy: PolicyId = request.policy;
    let continued =
        earlier.and_then(|grant| Some((grant.grant_id.clone(), grant.generation.next()?)));
    let (grant_id, generation) = if let Some(continued) = continued {
        continued
    } else {
        let in_use: bool = state.guards.iter().any(|guard| {
            guard
                .grant
                .as_ref()
                .is_some_and(|grant| grant.grant_id == request.grant_id)
        });
        if in_use {
            return Err(EnableRefusal::GrantIdInUse);
        }
        (request.grant_id.clone(), Generation::new(1))
    };
    Ok(ActionGrant {
        grant_id,
        generation,
        principal: state.principal,
        policy_revision: active.revision.revision_id.clone(),
        action_classes: active.scope.action_classes(policy),
        rules: active.scope.rules(policy),
        escalations: active.scope.escalations(policy),
        allow_volatile_journal_on_critical: policy == PolicyId::MemoryGuard
            && active.scope.memory.allow_volatile_journal_on_critical,
        granted_at: request.now,
        expires_at: None,
        revoked: false,
    })
}

pub fn enable(
    state: &AuthorityState,
    inhibition: &InstanceInhibition,
    request: &EnableRequest,
) -> Result<Change<EnableReport>, EnableRefusal> {
    if request.principal != state.principal {
        return Err(EnableRefusal::WrongPrincipal);
    }
    let active: &ActiveRevision = state
        .active
        .as_ref()
        .ok_or(EnableRefusal::NoActiveRevision)?;
    match &request.reviewed_revision {
        None => return Err(EnableRefusal::ReviewedRevisionRequired),
        Some(reviewed) if reviewed != &active.revision.revision_id => {
            return Err(EnableRefusal::RevisionConflict {
                reviewed: reviewed.clone(),
                active: active.revision.revision_id.clone(),
            });
        }
        Some(_) => {}
    }
    let policy: PolicyId = request.policy;
    if !active.scope.profile_permits_intervention() {
        return Err(EnableRefusal::ObserveProfile);
    }
    if !active.scope.requests(policy) {
        return Err(EnableRefusal::GuardNotRequested);
    }
    check_acceptance(&active.scope.action_classes(policy), &request.accepted)?;

    let on_durable: Settled = Settled {
        clear_guards: [InhibitionCause::Disable, InhibitionCause::Revoke]
            .into_iter()
            .map(|cause| InhibitedGuard { policy, cause })
            .collect(),
        ..Settled::default()
    };
    let report = |grant: &ActionGrant, unchanged: bool| EnableReport {
        policy,
        grant: grant.reference(),
        policy_revision: grant.policy_revision.clone(),
        action_classes: grant.action_classes.clone(),
        unchanged,
    };

    let standing: GuardStanding = guard_standing(state, inhibition, policy, request.now);
    let current: Option<&GuardAuthority> = state.guard(policy);
    if let (GuardStanding::Active, Some(grant)) =
        (standing, current.and_then(|guard| guard.grant.as_ref()))
    {
        let unchanged: Change<EnableReport> = Change::new(
            state,
            state.clone(),
            report(grant, true),
            Fallback::default(),
            on_durable,
        );
        return Ok(unchanged);
    }

    let grant: ActionGrant = accepted_grant(
        state,
        active,
        current.and_then(|guard| guard.grant.as_ref()),
        request,
    )?;
    let mut next: AuthorityState = state.clone();
    let reviewed: PolicyScope = active.scope.clone();
    let entry: &mut GuardAuthority = next.guard_entry(policy);
    entry.enabled = true;
    entry.reviewed = Some(reviewed);
    let enabled: EnableReport = report(&grant, false);
    entry.grant = Some(grant);
    Ok(Change::new(
        state,
        next,
        enabled,
        Fallback::default(),
        on_durable,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControlRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
    #[error("the action grant {grant_id} is not in the authority record")]
    UnknownGrant { grant_id: ActionGrantId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableRequest {
    pub principal: Uid,
    pub policy: PolicyId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestrictionReport {
    #[serde(serialize_with = "policy_id::serialize")]
    pub policy: PolicyId,
    pub grant: Option<ActionGrantRef>,
    pub unchanged: bool,
}

fn restrict(grant: &mut ActionGrant, revoke: bool) {
    if revoke {
        grant.revoked = true;
    }
    match grant.generation.next() {
        Some(generation) => grant.generation = generation,
        None => grant.revoked = true,
    }
}

pub fn disable(
    state: &AuthorityState,
    request: &DisableRequest,
) -> Result<Change<RestrictionReport>, ControlRefusal> {
    if request.principal != state.principal {
        return Err(ControlRefusal::WrongPrincipal);
    }
    let policy: PolicyId = request.policy;
    let inhibited: InhibitedGuard = InhibitedGuard {
        policy,
        cause: InhibitionCause::Disable,
    };
    let on_failure: Fallback = Fallback {
        guards: vec![inhibited],
        pause: None,
    };
    let on_durable: Settled = Settled {
        clear_guards: vec![inhibited],
        ..Settled::default()
    };
    let mut next: AuthorityState = state.clone();
    let unchanged: bool = !state.guard(policy).is_some_and(|guard| guard.enabled);
    if !unchanged {
        let entry: &mut GuardAuthority = next.guard_entry(policy);
        entry.enabled = false;
        if let Some(grant) = &mut entry.grant {
            restrict(grant, false);
        }
    }
    let report: RestrictionReport = RestrictionReport {
        policy,
        grant: next
            .guard(policy)
            .and_then(|guard| guard.grant.as_ref())
            .map(ActionGrant::reference),
        unchanged,
    };
    Ok(Change::new(state, next, report, on_failure, on_durable))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeRequest {
    pub principal: Uid,
    pub grant_id: ActionGrantId,
}

pub fn revoke(
    state: &AuthorityState,
    request: &RevokeRequest,
) -> Result<Change<RestrictionReport>, ControlRefusal> {
    if request.principal != state.principal {
        return Err(ControlRefusal::WrongPrincipal);
    }
    let has_grant = |guard: &&GuardAuthority| {
        guard
            .grant
            .as_ref()
            .is_some_and(|grant| grant.grant_id == request.grant_id)
    };
    let policy: PolicyId = state
        .guards
        .iter()
        .find(has_grant)
        .map(|guard| guard.policy)
        .ok_or_else(|| ControlRefusal::UnknownGrant {
            grant_id: request.grant_id.clone(),
        })?;
    let inhibited: Vec<InhibitedGuard> = state
        .guards
        .iter()
        .filter(has_grant)
        .map(|guard| InhibitedGuard {
            policy: guard.policy,
            cause: InhibitionCause::Revoke,
        })
        .collect();
    let on_failure: Fallback = Fallback {
        guards: inhibited.clone(),
        pause: None,
    };
    let on_durable: Settled = Settled {
        clear_guards: inhibited,
        ..Settled::default()
    };
    let mut next: AuthorityState = state.clone();
    let mut unchanged: bool = true;
    for guard in &mut next.guards {
        if let Some(grant) = guard
            .grant
            .as_mut()
            .filter(|grant| grant.grant_id == request.grant_id && !grant.revoked)
        {
            restrict(grant, true);
            unchanged = false;
        }
    }
    let report: RestrictionReport = RestrictionReport {
        policy,
        grant: next
            .guards
            .iter()
            .find(has_grant)
            .and_then(|guard| guard.grant.as_ref())
            .map(ActionGrant::reference),
        unchanged,
    };
    Ok(Change::new(state, next, report, on_failure, on_durable))
}
