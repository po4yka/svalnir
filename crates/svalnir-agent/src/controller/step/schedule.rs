use svalnir_core::action::{BudgetScope, ScopedAllowance, WorkAllowance, WorkBudget};
use svalnir_core::config::EvictionSchedule;
use svalnir_core::policy::{MemoryEvaluation, PolicyId, TriggerState, plan_scheduled_eviction};
use svalnir_core::rule::RuleMode;
use svalnir_core::state::PressureState;
use svalnir_core::time::MonotonicNanos;

use super::{Batch, DiskView, Run, nanoseconds, pacing, stamp};
use crate::controller::{
    AutomaticApply, BlockedReason, Guard, Intent, MonotonicMark, Outstanding, PreparationMode,
    RuleUsage, ScheduledRun, TriggerKey, TriggerRecord,
};
use crate::coordinator::{IncidentAllowance, TriggerStanding};
use crate::rules::DiscoveryLimits;

impl<'a> Run<'a> {
    fn schedule_sample(
        &self,
        view: &DiskView,
        memory: Option<&MemoryEvaluation>,
    ) -> Option<MonotonicNanos> {
        let global = &memory?.global;
        if self.state.memory_incident.is_some()
            || !self.state.disk_incidents.is_empty()
            || global.pressure != Some(PressureState::Normal)
            || global.state != TriggerState::Normal
            || !global.evidence.usable
            || view.evaluation.volumes.is_empty()
            || self.input.health.self_over_budget
            || self.input.health.journal_unavailable
            || self.gate(Guard::Disk).is_some()
        {
            return None;
        }
        let mut oldest = global.evidence.sampled_at?;
        for trigger in &view.evaluation.volumes {
            if !trigger.evidence.usable
                || !trigger.domain_verified
                || !matches!(trigger.state, TriggerState::Normal | TriggerState::Advisory)
            {
                return None;
            }
            oldest = oldest.min(trigger.evidence.sampled_at?);
        }
        self.is_fresh(Some(oldest)).then_some(oldest)
    }

    fn schedule_due(&mut self, schedule: &EvictionSchedule) -> bool {
        let Some(grant) = self
            .grant(Guard::Disk)
            .map(svalnir_core::authority::ActionGrant::reference)
        else {
            if let Some(run) = &mut self.state.schedule {
                run.preparing = None;
            }
            return false;
        };
        let clock = &self.input.time.clock;
        if let Some(run) = &mut self.state.schedule
            && run.grant == grant
            && run.anchor.boot_id == clock.boot_id
            && run.anchor.clock_domain == clock.clock_domain
            && let Some(elapsed) = clock.now.checked_duration_since(run.anchor.at)
        {
            let agent = self.input.config.agent();
            let wait = match run.preparing {
                Some(PreparationMode::Refresh) => DiscoveryLimits::default()
                    .max_duration
                    .saturating_add(agent.sample_interval),
                _ => agent.decision_sample_max_age,
            };
            if elapsed > nanoseconds(wait) || elapsed >= schedule.interval {
                run.preparing = None;
            }
            return run.preparing.is_some() || elapsed >= schedule.interval;
        }
        self.state.schedule = Some(ScheduledRun {
            grant,
            anchor: MonotonicMark {
                at: clock.now,
                boot_id: clock.boot_id.clone(),
                clock_domain: clock.clock_domain.clone(),
            },
            preparing: None,
        });
        false
    }

    pub(super) fn decide_schedule(&mut self, view: &DiskView, memory: Option<&MemoryEvaluation>) {
        let Some(schedule) = &self.input.config.disk_guard().schedule else {
            self.state.schedule = None;
            return;
        };
        let sample = self.schedule_sample(view, memory);
        if let Some(plan) = &self.state.outstanding {
            if let TriggerKey::Scheduled { volume_id } = &plan.trigger
                && let Some(at) = sample
                && view
                    .evaluation
                    .volumes
                    .iter()
                    .any(|trigger| trigger.volume_id.as_ref() == Some(volume_id))
            {
                self.triggers.push(TriggerRecord {
                    key: plan.trigger.clone(),
                    standing: TriggerStanding::Holds(stamp(self.input.time, at)),
                });
            }
            return;
        }
        if !self.schedule_due(schedule) {
            return;
        }
        let Some(at) = sample else { return };
        let can_discover = self.input.registry.rules().iter().any(|rule| {
            schedule.approved_rules.contains(&rule.reference.id)
                && rule.layouts.iter().any(|layout| {
                    rule.permits(&layout.layout, &RuleMode::AutomaticEviction)
                        .is_ok()
                })
        });
        if !can_discover {
            return;
        }
        let Some(set) = self.schedule_candidates(view) else {
            return;
        };
        let Some(selected) =
            plan_scheduled_eviction(&self.context(), &view.evaluation, &view.snapshot)
        else {
            return;
        };
        let Some(volume_id) = selected.volume_id.clone() else {
            return;
        };
        let targets: Vec<_> = set
            .candidates
            .iter()
            .filter(|entry| {
                selected
                    .targets
                    .contains(&entry.candidate.candidate.target_id)
            })
            .collect();
        let Ok(batch) = Self::batch_from_targets(&targets, &selected) else {
            return;
        };
        let key = TriggerKey::Scheduled { volume_id };
        self.triggers.push(TriggerRecord {
            key: key.clone(),
            standing: TriggerStanding::Holds(stamp(self.input.time, at)),
        });
        if let Err(detail) = self.commit_schedule(&batch, key) {
            self.block(Guard::Disk, BlockedReason::PlanNotBuilt { detail });
        }
    }

    fn schedule_candidates(
        &mut self,
        view: &DiskView,
    ) -> Option<&'a crate::controller::CandidateSet> {
        let now = self.now();
        let fresh = self.usable_candidates().filter(|set| !set.invalidated);
        let run = self.state.schedule.as_mut()?;
        if run.preparing.is_some() {
            let available = self.input.observations.candidates.as_ref()?;
            if available.prepared_at < run.anchor.at || !available.complete || available.invalidated
            {
                return None;
            }
        }
        let pending = run.preparing.take();
        run.anchor.at = now;
        if fresh.is_some() {
            return fresh;
        }
        let mode = match pending {
            None => PreparationMode::Refresh,
            Some(PreparationMode::Refresh) => PreparationMode::KnownOnly,
            _ => return None,
        };
        run.preparing = Some(mode);
        if !self
            .intents
            .iter()
            .any(|intent| matches!(intent, Intent::PrepareCandidates { .. }))
        {
            self.prepare(
                view.evaluation
                    .volumes
                    .iter()
                    .filter_map(|trigger| trigger.volume_id.clone())
                    .collect(),
                mode,
            );
        }
        None
    }

    fn commit_schedule(&mut self, batch: &Batch<'_>, key: TriggerKey) -> Result<(), String> {
        let guard = Guard::Disk;
        let id = self.incident_id(guard).ok_or("no run identity")?;
        let budget = self.open_budget(&id, PolicyId::DiskGuard);
        let built = self.build_eviction(batch)?;
        let plan = self.automatic_plan(guard, &built, &key, &id, budget.generation)?;
        let rule = self
            .input
            .registry
            .rule(&batch.reference)
            .ok_or("no rule for this run")?;
        let work = WorkBudget::new(vec![
            ScopedAllowance {
                scope: BudgetScope::Incident(id.clone()),
                allowance: WorkAllowance::new(batch.limit),
            },
            ScopedAllowance {
                scope: BudgetScope::Pass,
                allowance: WorkAllowance::new(batch.limit),
            },
            ScopedAllowance {
                scope: BudgetScope::Batch,
                allowance: WorkAllowance::new(batch.limit),
            },
            ScopedAllowance {
                scope: BudgetScope::Rule(batch.reference.id.clone()),
                allowance: WorkAllowance::new(rule.budget.per_pass),
            },
        ])
        .map_err(|error| error.to_string())?;
        let allowance = IncidentAllowance {
            incident_id: id.clone(),
            generation: budget.generation,
            opened_in: self.input.epoch.clone(),
            slots: None,
            work: Some(work),
            pacing: pacing(nanoseconds(
                self.input.config.disk_guard().no_effect_backoff,
            )),
        };
        self.state.outstanding = Some(Outstanding {
            guard,
            incident_id: id,
            plan_id: plan.plan_id.clone(),
            operation_id: None,
            trigger: key.clone(),
            rules: vec![RuleUsage {
                rule_id: batch.reference.id.clone(),
                charge: batch.work,
            }],
            application: None,
        });
        self.applied = true;
        self.intents.push(Intent::Apply(Box::new(AutomaticApply {
            guard,
            plan,
            allowance,
            budget,
            trigger: key,
        })));
        Ok(())
    }
}
