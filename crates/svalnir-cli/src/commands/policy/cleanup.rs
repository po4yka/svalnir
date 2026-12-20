use std::collections::BTreeMap;
use std::time::Instant;

use serde::Serialize;
use svalnir_agent::controller::MAX_PREPARED_CANDIDATES;
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::{
    DiscoveryCompletion, DiscoveryHost, DiscoveryLimits, EvictionDiscovery, EvictionRequest,
    ReviewedRules, RootProblem, RootResult, SkipReason,
};
use svalnir_agent::scan::CancellationToken;
use svalnir_core::config::{EvictionSchedule, Profile, ValidatedConfig};
use svalnir_core::grant::PolicyScope;
use svalnir_core::id::{RuleId, VolumeId};
use svalnir_core::policy::{
    self, AssumedGrants, DiskSnapshot, EvaluationContext, FirstBatch, GrantBasis, MemorySnapshot,
    PolicyInputError, RuleAllowance, TriggerState,
};
use svalnir_core::process::Uid;
use svalnir_core::rule::{RuleMode, RuleRegistry};
use svalnir_core::state::PressureState;

use crate::environment::Environment;
use crate::output::ErrorBody;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum RootStatus {
    Examined {
        completion: DiscoveryCompletion,
        skipped: BTreeMap<SkipReason, usize>,
        skipped_omitted: u64,
    },
    NotBound {
        reason: RootProblem,
    },
    OtherVolume,
    NothingKnown,
    Refused {
        reason: &'static str,
    },
}

impl From<RootResult> for RootStatus {
    fn from(result: RootResult) -> Self {
        match result {
            RootResult::Examined {
                completion,
                skipped,
                skipped_omitted,
            } => {
                let mut counts = BTreeMap::new();
                for reason in skipped.into_iter().flat_map(|unit| unit.reasons) {
                    *counts.entry(reason).or_default() += 1;
                }
                Self::Examined {
                    completion,
                    skipped: counts,
                    skipped_omitted,
                }
            }
            RootResult::NotBound(reason) => Self::NotBound { reason },
            RootResult::OtherVolume => Self::OtherVolume,
            RootResult::NothingKnown => Self::NothingKnown,
            RootResult::Refused(reason) => Self::Refused { reason },
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct Discovery {
    validated: Vec<RuleId>,
    not_validated: Vec<RuleId>,
    unknown: Vec<RuleId>,
    scope_error: Option<String>,
    roots: Vec<(RuleId, RootStatus)>,
    found: usize,
    conflicts: usize,
    blocked_by: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub(super) struct Selection {
    pub(super) snapshot: DiskSnapshot,
    pub(super) discovery: Discovery,
}

impl Selection {
    pub(super) fn unresolved() -> Self {
        Self {
            snapshot: DiskSnapshot::default(),
            discovery: Discovery {
                blocked_by: Some("volume_unresolved"),
                ..Discovery::default()
            },
        }
    }
}

struct Source<'a> {
    registry: ReviewedRules,
    host: DiscoveryHost,
    environment: &'a Environment,
    volume: &'a VolumeId,
    config: &'a ValidatedConfig,
}

impl Source<'_> {
    fn select(&self, rules: &[RuleId]) -> Selection {
        let mut discovery = Discovery::default();
        let mut snapshot = DiskSnapshot::default();
        let declarations = self.registry.rules();
        for id in rules {
            let Some(rule) = declarations.iter().find(|rule| &rule.reference.id == id) else {
                discovery.unknown.push(id.clone());
                continue;
            };
            if !rule.layouts.iter().any(|layout| {
                rule.permits(&layout.layout, &RuleMode::AutomaticEviction)
                    .is_ok()
            }) {
                discovery.not_validated.push(id.clone());
                continue;
            }
            discovery.validated.push(id.clone());
            let limit = rule.budget.per_pass;
            snapshot.rule_allowances.push(RuleAllowance {
                rule_id: id.clone(),
                remaining_bytes: limit.work_bytes,
                remaining_items: limit.items,
            });
        }
        discovery.scope_error = PolicyScope::of(self.config, &self.registry)
            .err()
            .map(|error| error.to_string());
        if discovery.validated.is_empty() {
            discovery.blocked_by = Some(if rules.is_empty() {
                "no_approved_rules"
            } else {
                "no_automatic_layout"
            });
            return Selection {
                snapshot,
                discovery,
            };
        }
        if discovery.scope_error.is_some() || self.host.locations.state_directory().is_none() {
            discovery.blocked_by = Some(if discovery.scope_error.is_some() {
                "invalid_grant_scope"
            } else {
                "state_directory_unresolved"
            });
            return Selection {
                snapshot,
                discovery,
            };
        }
        let start = Instant::now();
        let result = self.registry.discover_for_eviction(
            &EvictionRequest {
                host: &self.host,
                purpose: &RuleMode::AutomaticEviction,
                rules: Some(&discovery.validated),
                volumes: Some(std::slice::from_ref(self.volume)),
                known: None,
                limits: DiscoveryLimits::default(),
                cancel: &CancellationToken::new(),
                projects: None,
            },
            self.environment.seams.discovery_environment().as_ref(),
        );
        discovery.blocked_by = discovery_block(
            &result,
            start.elapsed() > self.config.agent().decision_sample_max_age,
        );
        discovery.roots = result
            .roots
            .into_iter()
            .map(|root| (root.rule.id, root.result.into()))
            .collect();
        discovery.found = result.candidates.len();
        discovery.conflicts = result.conflicts.len();
        if discovery.blocked_by.is_none() {
            snapshot.candidates = result
                .candidates
                .into_iter()
                .map(|entry| entry.candidate.into_inner().candidate)
                .collect();
        }
        Selection {
            snapshot,
            discovery,
        }
    }
}

fn discovery_block(result: &EvictionDiscovery, stale: bool) -> Option<&'static str> {
    if !result.complete {
        Some("discovery_incomplete")
    } else if result.candidates.len() > MAX_PREPARED_CANDIDATES {
        Some("candidate_limit")
    } else if stale {
        Some("discovery_stale")
    } else {
        None
    }
}

pub(super) fn collect(
    config: &ValidatedConfig,
    environment: &Environment,
    principal: Uid,
    volume: &VolumeId,
) -> Result<(Selection, Option<Selection>), ErrorBody> {
    let registry = environment
        .seams
        .rule_registry()
        .map_err(|_| super::super::evict::registry_unavailable())?;
    let locations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let mut host = DiscoveryHost::automatic(principal, locations, config);
    host.full_disk_access = environment.seams.full_disk_access();
    let source = Source {
        registry,
        host,
        environment,
        volume,
        config,
    };
    let guard = config.disk_guard();
    let started = Instant::now();
    let mut pressure = source.select(&guard.approved_rules);
    let scheduled = guard.schedule.as_ref().map(|schedule| {
        if schedule.approved_rules == guard.approved_rules {
            pressure.clone()
        } else {
            source.select(&schedule.approved_rules)
        }
    });
    if pressure.discovery.blocked_by.is_none()
        && started.elapsed() > config.agent().decision_sample_max_age
    {
        pressure.discovery.blocked_by = Some("discovery_stale");
        pressure.snapshot.candidates.clear();
    }
    Ok((pressure, scheduled))
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct SchedulePreview {
    assume_due: bool,
    assumed_grants: AssumedGrants,
    schedule: EvictionSchedule,
    discovery: Discovery,
    pressure: Option<PressureState>,
    blocked_by: Option<&'static str>,
    first_batch: Option<FirstBatch>,
}

pub(super) fn preview(
    context: EvaluationContext<'_>,
    schedule: &EvictionSchedule,
    selection: Selection,
    memory: &MemorySnapshot,
) -> Result<SchedulePreview, PolicyInputError> {
    let context = EvaluationContext {
        grants: AssumedGrants {
            evict_regenerable_data: true,
            ..AssumedGrants::none(GrantBasis::Hypothetical)
        },
        ..context
    };
    let Selection {
        snapshot,
        discovery,
    } = selection;
    let disk =
        policy::evaluate_disk_guard(&context, &policy::DiskGuardState::default(), &snapshot)?;
    let global =
        policy::evaluate_memory_guard(&context, &policy::MemoryGuardState::default(), memory)?
            .global;
    let mut result = SchedulePreview {
        assume_due: true,
        assumed_grants: context.grants,
        schedule: schedule.clone(),
        pressure: global.pressure.clone(),
        blocked_by: discovery.blocked_by,
        discovery,
        first_batch: None,
    };
    if result.blocked_by.is_none() {
        result.blocked_by = if context.config.agent().profile == Profile::Observe {
            Some("observe_profile")
        } else if !global.evidence.usable
            || global.pressure != Some(PressureState::Normal)
            || global.state != TriggerState::Normal
        {
            Some("memory_pressure_not_normal_or_unknown")
        } else if disk.volumes.is_empty()
            || disk.volumes.iter().any(|volume| {
                !volume.domain_verified
                    || !volume.evidence.usable
                    || !matches!(volume.state, TriggerState::Normal | TriggerState::Advisory)
            })
        {
            Some("disk_pressure_or_unknown")
        } else {
            result.first_batch = policy::plan_scheduled_eviction(&context, &disk, &snapshot);
            result
                .first_batch
                .is_none()
                .then_some("no_eligible_unit_within_limits")
        };
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{EvictionDiscovery, discovery_block};

    #[test]
    fn incomplete_and_stale_discoveries_do_not_supply_automatic_targets() {
        let mut result = EvictionDiscovery::default();
        assert_eq!(
            discovery_block(&result, false),
            Some("discovery_incomplete")
        );
        result.complete = true;
        assert_eq!(discovery_block(&result, true), Some("discovery_stale"));
        assert_eq!(discovery_block(&result, false), None);
    }
}
