use serde::Serialize;
use thiserror::Error;

use super::guard::{GuardStanding, guard_standing, uncovered};
use super::scope::{
    PolicyScope, ScopeDifference, ScopeDifferenceKind, ScopeEffect, ScopeError, difference,
    effect_on,
};
use super::state::{
    ActiveRevision, AuthorityState, Change, Fallback, GuardAuthority, InhibitedGuard,
    InhibitionCause, InstanceInhibition, Settled, policy_id,
};
use crate::authority::PolicyRevision;
use crate::config::ValidatedConfig;
use crate::digest::ContentDigest;
use crate::id::PolicyRevisionId;
use crate::policy::PolicyId;
use crate::process::Uid;
use crate::rule::{RuleMode, RuleRef, RuleRegistry};
use crate::time::WallTime;

#[derive(Debug, Clone)]
pub struct ActivationRequest<'a> {
    pub principal: Uid,
    pub config: &'a ValidatedConfig,
    pub content: ContentDigest,
    pub expected_revision: Option<PolicyRevisionId>,
    pub revision_id: PolicyRevisionId,
    pub now: WallTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ActivationRefusal {
    #[error("the request is from a different user than the authority record")]
    WrongPrincipal,
    #[error("the expected policy revision is not the revision in effect")]
    RevisionConflict {
        expected: Option<PolicyRevisionId>,
        active: Option<PolicyRevisionId>,
        content_is_active: bool,
    },
    #[error("the identity of the new policy revision is in use")]
    RevisionIdInUse,
    #[error(transparent)]
    Scope(#[from] ScopeError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardActivation {
    #[serde(serialize_with = "policy_id::serialize")]
    pub policy: PolicyId,
    pub effect: ScopeEffect,
    pub standing: GuardStanding,
    pub uncovered: Vec<ScopeDifference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivationReport {
    pub revision: PolicyRevision,
    pub previous: Option<PolicyRevisionId>,
    pub unchanged: bool,
    pub differences: Vec<ScopeDifference>,
    pub guards: Vec<GuardActivation>,
    pub invalidates_unconsumed_plans: bool,
    pub rules_not_validated: Vec<RuleRef>,
}

fn rules_not_validated(scope: &PolicyScope, registry: &dyn RuleRegistry) -> Vec<RuleRef> {
    scope
        .rules(PolicyId::DiskGuard)
        .into_iter()
        .filter(|reference| {
            !registry.rule(reference).is_some_and(|rule| {
                rule.layouts
                    .iter()
                    .any(|support| support.permits(&RuleMode::AutomaticEviction))
            })
        })
        .collect()
}

fn carry_forward(
    guard: &mut GuardAuthority,
    revision_id: &PolicyRevisionId,
    scope: &PolicyScope,
) -> bool {
    let policy: PolicyId = guard.policy;
    let Some(grant) = &mut guard.grant else {
        return false;
    };
    let Some(generation) = grant.generation.next() else {
        return false;
    };
    let classes = scope.action_classes(policy);
    let escalations = scope.escalations(policy);
    let rules = scope.rules(policy);
    grant.generation = generation;
    grant.policy_revision = revision_id.clone();
    grant.action_classes.retain(|class| classes.contains(class));
    grant
        .escalations
        .retain(|escalation| escalations.contains(escalation));
    grant.rules.retain(|rule| rules.contains(rule));
    grant.allow_volatile_journal_on_critical = grant.allow_volatile_journal_on_critical
        && policy == PolicyId::MemoryGuard
        && scope.memory.allow_volatile_journal_on_critical;
    true
}

fn reported_differences(
    previous: Option<&ActiveRevision>,
    scope: &PolicyScope,
) -> Vec<ScopeDifference> {
    match previous {
        Some(active) => difference(&active.scope, scope),
        None => difference(&PolicyScope::none(), scope)
            .into_iter()
            .filter(|difference| difference.kind != ScopeDifferenceKind::Threshold)
            .collect(),
    }
}

fn check_expected(
    state: &AuthorityState,
    request: &ActivationRequest<'_>,
) -> Result<(), ActivationRefusal> {
    let active: Option<&PolicyRevision> = state.active.as_ref().map(|active| &active.revision);
    let active_id: Option<&PolicyRevisionId> = active.map(|revision| &revision.revision_id);
    if request.expected_revision.as_ref() != active_id {
        return Err(ActivationRefusal::RevisionConflict {
            expected: request.expected_revision.clone(),
            active: active_id.cloned(),
            content_is_active: active.is_some_and(|revision| revision.content == request.content),
        });
    }
    Ok(())
}

fn unchanged_report(
    state: &AuthorityState,
    active: &ActiveRevision,
    registry: &dyn RuleRegistry,
    now: WallTime,
) -> ActivationReport {
    let guards: Vec<GuardActivation> = PolicyId::ALL
        .iter()
        .map(|policy| GuardActivation {
            policy: *policy,
            effect: ScopeEffect::Neutral,
            standing: guard_standing(state, &InstanceInhibition::default(), *policy, now),
            uncovered: state
                .guard(*policy)
                .and_then(|guard| uncovered(guard, &active.scope))
                .unwrap_or_default(),
        })
        .collect();
    ActivationReport {
        revision: active.revision.clone(),
        previous: Some(active.revision.revision_id.clone()),
        unchanged: true,
        differences: Vec::new(),
        guards,
        invalidates_unconsumed_plans: false,
        rules_not_validated: rules_not_validated(&active.scope, registry),
    }
}

fn persistence_effects(differences: &[ScopeDifference]) -> (Fallback, Settled) {
    let restriction = |policy: PolicyId| InhibitedGuard {
        policy,
        cause: InhibitionCause::Restriction,
    };
    let on_failure: Fallback = Fallback {
        guards: PolicyId::ALL
            .iter()
            .copied()
            .filter(|policy| {
                differences.iter().any(|difference| {
                    difference.effect == ScopeEffect::Narrowing
                        && difference.guards.includes(*policy)
                })
            })
            .map(restriction)
            .collect(),
        pause: None,
    };
    let on_durable: Settled = Settled {
        clear_guards: PolicyId::ALL.iter().copied().map(restriction).collect(),
        ..Settled::default()
    };
    (on_failure, on_durable)
}

pub fn activate(
    state: &AuthorityState,
    request: &ActivationRequest<'_>,
    registry: &dyn RuleRegistry,
) -> Result<Change<ActivationReport>, ActivationRefusal> {
    if request.principal != state.principal {
        return Err(ActivationRefusal::WrongPrincipal);
    }
    check_expected(state, request)?;
    let scope: PolicyScope = PolicyScope::of(request.config, registry)?;
    let previous: Option<&ActiveRevision> = state.active.as_ref();
    let standing = |state: &AuthorityState, policy: PolicyId| {
        guard_standing(state, &InstanceInhibition::default(), policy, request.now)
    };

    if let Some(active) = previous
        .filter(|active| active.revision.content == request.content && active.scope == scope)
    {
        let report: ActivationReport = unchanged_report(state, active, registry, request.now);
        return Ok(Change::new(
            state,
            state.clone(),
            report,
            Fallback::default(),
            Settled::default(),
        ));
    }
    if previous.is_some_and(|active| active.revision.revision_id == request.revision_id) {
        return Err(ActivationRefusal::RevisionIdInUse);
    }

    let revision: PolicyRevision = PolicyRevision {
        revision_id: request.revision_id.clone(),
        schema_version: request.config.schema_version(),
        content: request.content.clone(),
        activated_at: request.now,
    };
    let differences: Vec<ScopeDifference> = reported_differences(previous, &scope);
    let mut next: AuthorityState = state.clone();
    next.active = Some(ActiveRevision {
        revision: revision.clone(),
        scope: scope.clone(),
    });
    let mut open: Vec<(PolicyId, Vec<ScopeDifference>)> = Vec::new();
    for guard in &mut next.guards {
        let Some(widening) = uncovered(guard, &scope) else {
            continue;
        };
        let revoked: bool = guard.grant.as_ref().is_some_and(|grant| grant.revoked);
        if widening.is_empty() && !revoked && carry_forward(guard, &request.revision_id, &scope) {
            guard.reviewed = Some(scope.clone());
        } else {
            open.push((guard.policy, widening));
        }
    }

    let guards: Vec<GuardActivation> = PolicyId::ALL
        .iter()
        .map(|policy| GuardActivation {
            policy: *policy,
            effect: effect_on(&differences, *policy),
            standing: standing(&next, *policy),
            uncovered: open
                .iter()
                .find(|(guard, _)| guard == policy)
                .map_or_default(|(_, widening)| widening.clone()),
        })
        .collect();
    let (on_failure, on_durable) = persistence_effects(&differences);
    let report: ActivationReport = ActivationReport {
        revision,
        previous: previous.map(|active| active.revision.revision_id.clone()),
        unchanged: false,
        differences,
        guards,
        invalidates_unconsumed_plans: true,
        rules_not_validated: rules_not_validated(&scope, registry),
    };
    Ok(Change::new(state, next, report, on_failure, on_durable))
}
