use svalnir_core::action::{BudgetScope, ScopedAllowance, WorkAllowance, WorkBudget};
use svalnir_core::config::EvictionSchedule;
use svalnir_core::policy::{MemoryEvaluation, PolicyId, TriggerState, plan_scheduled_eviction};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::rule::RuleMode;
use svalnir_core::state::PressureState;
use svalnir_core::time::MonotonicNanos;

use super::{Batch, DiskView, Run, nanoseconds, pacing, stamp};
use crate::controller::{
    AutomaticApply, BlockedReason, Guard, Intent, MonotonicMark, Outstanding, PreparationMode,
    RuleUsage, ScheduleEvent, ScheduleReason, ScheduledRun, TriggerKey, TriggerRecord,
};
use crate::coordinator::{IncidentAllowance, TriggerStanding};
use crate::rules::DiscoveryLimits;

impl<'a> Run<'a> {
    pub(super) fn schedule_event(&mut self, reason: ScheduleReason) {
        let history = &mut self.state.scheduled_eviction_history;
        if !matches!(
            reason,
            ScheduleReason::NoEligibleTarget
                | ScheduleReason::PlanNotBuilt
                | ScheduleReason::PlanPrepared
        ) && history.last().is_some_and(|last| last.reason == reason)
        {
            return;
        }
        history.push(ScheduleEvent {
            at: self.input.time.wall,
            reason,
        });
        history.drain(..history.len().saturating_sub(32));
    }

    fn end_schedule(&mut self, reason: ScheduleReason) {
        if let Some(run) = &mut self.state.schedule {
            run.elapsed = Nanoseconds::ZERO;
            run.anchor.at = self.input.time.clock.now;
            run.preparing = None;
        }
        self.schedule_event(reason);
    }

    fn schedule_sample(
        &self,
        view: &DiskView,
        memory: Option<&MemoryEvaluation>,
    ) -> Result<MonotonicNanos, ScheduleReason> {
        if self.input.health.journal_unavailable {
            return Err(ScheduleReason::JournalUnavailable);
        }
        if self.input.health.self_over_budget {
            return Err(ScheduleReason::AgentOverBudget);
        }
        if let Some(block) = self.gate(Guard::Disk) {
            return Err(match block {
                BlockedReason::AgentStopping => ScheduleReason::Stopping,
                BlockedReason::RestartBackoff => ScheduleReason::RestartBackoff,
                BlockedReason::Paused => ScheduleReason::Paused,
                _ => ScheduleReason::GuardUnavailable,
            });
        }
        if self.state.memory_incident.is_some() || !self.state.disk_incidents.is_empty() {
            return Err(ScheduleReason::IncidentOpen);
        }
        let global = &memory.ok_or(ScheduleReason::StaleMeasurement)?.global;
        if !global.evidence.usable {
            return Err(ScheduleReason::StaleMeasurement);
        }
        if global.pressure != Some(PressureState::Normal) || global.state != TriggerState::Normal {
            return Err(ScheduleReason::MemoryPressure);
        }
        if view.evaluation.volumes.is_empty() {
            return Err(ScheduleReason::VolumeUnavailable);
        }
        let mut oldest = global
            .evidence
            .sampled_at
            .ok_or(ScheduleReason::StaleMeasurement)?;
        for trigger in &view.evaluation.volumes {
            if !trigger.evidence.usable
                || !trigger.domain_verified
                || !matches!(trigger.state, TriggerState::Normal | TriggerState::Advisory)
            {
                return Err(ScheduleReason::VolumeUnavailable);
            }
            oldest = oldest.min(
                trigger
                    .evidence
                    .sampled_at
                    .ok_or(ScheduleReason::StaleMeasurement)?,
            );
        }
        self.is_fresh(Some(oldest))
            .then_some(oldest)
            .ok_or(ScheduleReason::StaleMeasurement)
    }

    fn schedule_due(&mut self, schedule: &EvictionSchedule) -> bool {
        let grant = self
            .grant(Guard::Disk)
            .map(svalnir_core::authority::ActionGrant::reference);
        if let Some(run) = &mut self.state.schedule
            && grant.as_ref().is_none_or(|current| current == &run.grant)
        {
            run.checkpoint(
                self.input.time,
                self.input.health.stopping,
                schedule.interval,
            );
            if grant.is_none() {
                run.preparing = None;
            }
            return run.elapsed >= schedule.interval;
        }
        let Some(grant) = grant else {
            return false;
        };
        let clock = &self.input.time.clock;
        self.state.schedule = Some(ScheduledRun {
            grant,
            anchor: MonotonicMark {
                at: clock.now,
                boot_id: clock.boot_id.clone(),
                clock_domain: clock.clock_domain.clone(),
            },
            elapsed: Nanoseconds::ZERO,
            preparing: None,
        });
        false
    }

    pub(super) fn decide_schedule(&mut self, view: &DiskView, memory: Option<&MemoryEvaluation>) {
        let Some(schedule) = &self.input.config.disk_guard().schedule else {
            self.state.schedule = None;
            return;
        };
        let due = self.schedule_due(schedule);
        let sample = self.schedule_sample(view, memory);
        if let Some(plan) = &self.state.outstanding {
            if let TriggerKey::Scheduled { volume_id } = &plan.trigger
                && let Ok(at) = sample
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
            if due {
                self.schedule_event(ScheduleReason::OperationInProgress);
            }
            return;
        }
        if !due {
            return;
        }
        let at = match sample {
            Ok(at) if self.grant(Guard::Disk).is_some() => at,
            result => {
                if let Some(run) = &mut self.state.schedule {
                    run.preparing = None;
                }
                self.schedule_event(result.err().unwrap_or(ScheduleReason::GuardUnavailable));
                return;
            }
        };
        let can_discover = self.input.registry.rules().iter().any(|rule| {
            schedule.approved_rules.contains(&rule.reference.id)
                && rule.layouts.iter().any(|layout| {
                    rule.permits(&layout.layout, &RuleMode::AutomaticEviction)
                        .is_ok()
                })
        });
        if !can_discover {
            self.schedule_event(ScheduleReason::RuleNotValidated);
            return;
        }
        let Some(set) = self.schedule_candidates(view) else {
            return;
        };
        let Some(selected) =
            plan_scheduled_eviction(&self.context(), &view.evaluation, &view.snapshot)
        else {
            self.end_schedule(ScheduleReason::NoEligibleTarget);
            return;
        };
        let Some(volume_id) = selected.volume_id.clone() else {
            self.end_schedule(ScheduleReason::PlanNotBuilt);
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
            self.end_schedule(ScheduleReason::PlanNotBuilt);
            return;
        };
        let key = TriggerKey::Scheduled { volume_id };
        self.triggers.push(TriggerRecord {
            key: key.clone(),
            standing: TriggerStanding::Holds(stamp(self.input.time, at)),
        });
        if let Err(detail) = self.commit_schedule(&batch, key) {
            self.block(Guard::Disk, BlockedReason::PlanNotBuilt { detail });
            self.end_schedule(ScheduleReason::PlanNotBuilt);
        } else {
            self.end_schedule(ScheduleReason::PlanPrepared);
        }
    }

    fn schedule_candidates(
        &mut self,
        view: &DiskView,
    ) -> Option<&'a crate::controller::CandidateSet> {
        let now = self.now();
        let approved = &self
            .input
            .config
            .disk_guard()
            .schedule
            .as_ref()?
            .approved_rules;
        let fresh = self
            .usable_candidates()
            .filter(|set| !set.invalidated && &set.rules == approved);
        let pending = self.state.schedule.as_ref()?.preparing;
        if let Some((mode, started)) = pending {
            let agent = self.input.config.agent();
            let wait = match mode {
                PreparationMode::Refresh => DiscoveryLimits::default()
                    .max_duration
                    .saturating_add(agent.sample_interval),
                _ => agent.decision_sample_max_age,
            };
            if now
                .checked_duration_since(started)
                .is_none_or(|age| age > nanoseconds(wait))
            {
                self.end_schedule(ScheduleReason::DiscoveryTimedOut);
                return None;
            }
            let available = self.input.observations.candidates.as_ref()?;
            if available.prepared_at < started || &available.rules != approved {
                return None;
            }
            if !available.complete {
                self.end_schedule(ScheduleReason::IncompleteDiscovery);
                return None;
            }
            if available.invalidated {
                self.end_schedule(ScheduleReason::Invalidated);
                return None;
            }
        }
        if fresh.is_some() {
            return fresh;
        }
        let (mode, reason) = match pending {
            None => (PreparationMode::Refresh, ScheduleReason::Discovering),
            Some((PreparationMode::Refresh, _)) => {
                (PreparationMode::KnownOnly, ScheduleReason::CheckingKnown)
            }
            _ => {
                self.end_schedule(ScheduleReason::StaleMeasurement);
                return None;
            }
        };
        self.state.schedule.as_mut()?.preparing = Some((mode, now));
        self.schedule_event(reason);
        self.intents.retain(|intent| {
            !matches!(
                intent,
                Intent::PrepareCandidates {
                    mode: PreparationMode::Refresh,
                    ..
                }
            )
        });
        self.intents.push(Intent::PrepareCandidates {
            volumes: view
                .evaluation
                .volumes
                .iter()
                .filter_map(|trigger| trigger.volume_id.clone())
                .collect(),
            mode,
            scheduled: true,
        });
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
