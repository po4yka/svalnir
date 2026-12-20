use super::{
    Bench, GIBIBYTE, SAMPLE, SECOND, applies, disk, epoch, observations, paused, preparations,
    proposed_registry, specs, the_apply, validated_registry,
};
use crate::controller::{ControllerState, PreparationMode, PriorState, ScheduleReason, TriggerKey};
use svalnir_core::action::TriggerClass;
use svalnir_core::state::PressureState;

const DAY: u64 = 86_400 * SECOND;
const SCHEDULE: &str = "[disk_guard.schedule]\ninterval='1d'\nquiet_period='1h'\nbyte_limit='1MiB'\nunit_limit=1\napproved_rules=['test.cache']\n[memory_guard]";

fn bench() -> Bench {
    Bench::with(validated_registry(), &[("[memory_guard]", SCHEDULE)])
}

#[test]
fn scheduled_eviction_records_one_batch_before_dispatch_and_never_replays_it() {
    let mut bench = bench();
    let specs = specs();
    let sample = disk(50 * GIBIBYTE, &specs);
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 0);
    bench.advance(DAY - 1);
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 0);
    bench.advance(1);
    let output = bench.step(&sample(bench.now), &[]);
    let apply = the_apply(&output);
    assert_eq!(apply.plan.trigger.class, TriggerClass::ScheduledEviction);
    assert_eq!(apply.plan.targets.len(), 1);
    assert_eq!(
        output.incidents.as_slice(),
        std::slice::from_ref(&apply.budget)
    );
    assert_eq!(
        output.state.open_incident_ids().as_slice(),
        std::slice::from_ref(&apply.budget.incident_id)
    );
    assert!(
        output
            .triggers
            .iter()
            .any(|trigger| trigger.key == apply.trigger)
    );
    let critical = observations(
        Some(50 * GIBIBYTE),
        Some(PressureState::Critical),
        bench.now,
    );
    assert!(
        !bench
            .peek(&critical, &[])
            .triggers
            .iter()
            .any(|trigger| matches!(trigger.key, TriggerKey::Scheduled { .. }))
    );
    let encoded = serde_json::to_vec(&output.state.durable_view()).unwrap();
    let saved = serde_json::from_slice(&encoded).unwrap();
    bench.state = ControllerState::restore(PriorState::Recorded(saved));
    bench.epoch = epoch("epoch_2");
    bench.advance(SAMPLE);
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 0);
    bench.advance(DAY - SAMPLE);
    let next = bench.step(&sample(bench.now), &[]);
    assert_ne!(apply.plan.plan_id, the_apply(&next).plan.plan_id);
}

#[test]
fn a_schedule_defers_during_pressure_pause_or_storage_failure() {
    let mut bench = bench();
    let specs = specs();
    let sample = disk(50 * GIBIBYTE, &specs);
    bench.step(&sample(bench.now), &[]);
    bench.advance(DAY);
    let critical = observations(
        Some(50 * GIBIBYTE),
        Some(PressureState::Critical),
        bench.now,
    );
    assert_eq!(preparations(&bench.peek(&critical, &[])).len(), 0);
    bench.health.journal_unavailable = true;
    assert_eq!(applies(&bench.peek(&sample(bench.now), &[])).len(), 0);
    bench.health.journal_unavailable = false;
    bench.health.self_over_budget = true;
    assert_eq!(applies(&bench.peek(&sample(bench.now), &[])).len(), 0);
    bench.health.self_over_budget = false;
    let active = bench.authority.clone().unwrap();
    bench.authority = Some(paused(&active, bench.now));
    assert_eq!(applies(&bench.peek(&sample(bench.now), &[])).len(), 0);
    bench.authority = Some(active);
    assert_eq!(applies(&bench.peek(&sample(bench.now), &[])).len(), 1);
}

#[test]
fn an_unpromoted_rule_starts_no_scheduled_discovery() {
    let mut bench = Bench::with(proposed_registry(), &[("[memory_guard]", SCHEDULE)]);
    let sample = disk(50 * GIBIBYTE, &[]);
    bench.step(&sample(bench.now), &[]);
    bench.advance(DAY);
    let due = bench.step(&sample(bench.now), &[]);
    assert_eq!(preparations(&due).len(), 0);
    assert_eq!(applies(&due).len(), 0);
    bench.registry = validated_registry();
    let prepared = bench.step(&sample(bench.now), &[]);
    assert_eq!(preparations(&prepared), [PreparationMode::Refresh]);
    assert_eq!(preparations(&bench.step(&sample(bench.now), &[])).len(), 0);
}

#[test]
fn a_schedule_starts_a_full_interval_after_a_clock_or_boot_change_without_a_checkpoint() {
    use svalnir_core::id::{BootId, ClockDomainId};

    for change_boot in [true, false] {
        let mut bench = bench();
        let specs = specs();
        let sample = disk(50 * GIBIBYTE, &specs);
        bench.step(&sample(bench.now), &[]);
        bench.advance(DAY);
        let run = bench.state.schedule.as_mut().unwrap();
        if change_boot {
            run.anchor.boot_id = BootId::new("old_boot").unwrap();
        } else {
            run.anchor.clock_domain = ClockDomainId::new("previous").unwrap();
        }
        assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 0);
        bench.advance(DAY);
        assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 1);
    }
}

#[test]
fn a_slow_scheduled_discovery_needs_fresh_target_evidence_and_no_second_scan() {
    let mut bench = bench();
    let quiet = disk(50 * GIBIBYTE, &[]);
    bench.step(&quiet(bench.now), &[]);
    bench.advance(DAY);
    let request = bench.step(&quiet(bench.now), &[]);
    assert_eq!(preparations(&request), [PreparationMode::Refresh]);
    let specs = specs();
    let sample = disk(50 * GIBIBYTE, &specs);
    let previous = sample(bench.now);
    bench.advance(60 * SECOND);
    let mut fresh = quiet(bench.now);
    fresh.candidates = previous.candidates;
    let recheck = bench.step(&fresh, &[]);
    assert_eq!(preparations(&recheck), [PreparationMode::KnownOnly]);
    assert_eq!(applies(&recheck).len(), 0);
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 1);
    bench.state =
        ControllerState::restore(PriorState::Recorded(Box::new(request.state.durable_view())));
    let restarted = bench.step(&quiet(bench.now), &[]);
    assert_eq!(applies(&restarted).len(), 0);
    assert_eq!(preparations(&restarted), [PreparationMode::Refresh]);
    let resumed = bench.step(&sample(bench.now), &[]);
    assert_eq!(applies(&resumed).len(), 1);
    assert_eq!(preparations(&resumed).len(), 0);
}

#[test]
fn a_schedule_with_no_target_within_budget_waits_for_the_next_interval() {
    let table = SCHEDULE.replace("1MiB", "512KiB");
    let mut bench = Bench::with(validated_registry(), &[("[memory_guard]", &table)]);
    let oversized = [super::CandidateSpec::synthetic("oversized", 11, 524_289)];
    let sample = disk(50 * GIBIBYTE, &oversized);
    bench.step(&sample(bench.now), &[]);
    bench.advance(DAY);
    let due = bench.step(&sample(bench.now), &[]);
    assert_eq!(applies(&due).len(), 0);
    assert_eq!(preparations(&due).len(), 0);
    let exact = [super::CandidateSpec::synthetic("at_limit", 12, 524_288)];
    let smaller = disk(50 * GIBIBYTE, &exact);
    bench.advance(DAY - SECOND);
    assert_eq!(applies(&bench.step(&smaller(bench.now), &[])).len(), 0);
    bench.advance(SECOND);
    assert_eq!(applies(&bench.step(&smaller(bench.now), &[])).len(), 1);
}

#[test]
fn a_boot_keeps_only_recorded_elapsed_time_and_restarts_due_discovery() {
    use svalnir_core::id::BootId;
    let mut bench = bench();
    let quiet = disk(50 * GIBIBYTE, &[]);
    bench.step(&quiet(bench.now), &[]);
    bench.advance(DAY / 2);
    bench.step(&quiet(bench.now), &[]);
    let restart = |bench: &mut Bench| {
        let mut record = bench.state.durable_view();
        record.schedule.as_mut().unwrap().anchor.boot_id = BootId::new("old_boot").unwrap();
        let encoded = serde_json::to_vec(&record).unwrap();
        let saved = serde_json::from_slice(&encoded).unwrap();
        bench.state = ControllerState::restore(PriorState::Recorded(saved));
        bench.now = super::START;
    };
    restart(&mut bench);
    assert_eq!(preparations(&bench.step(&quiet(bench.now), &[])).len(), 0);
    bench.advance(DAY / 2 - 1);
    assert_eq!(preparations(&bench.step(&quiet(bench.now), &[])).len(), 0);
    bench.advance(1);
    assert_eq!(
        preparations(&bench.step(&quiet(bench.now), &[])),
        [PreparationMode::Refresh]
    );
    restart(&mut bench);
    assert_eq!(
        preparations(&bench.step(&quiet(bench.now), &[])),
        [PreparationMode::Refresh]
    );
    let specs = specs();
    let sample = disk(50 * GIBIBYTE, &specs);
    let planned = bench.step(&sample(bench.now), &[]);
    assert_eq!(applies(&planned).len(), 1);
    restart(&mut bench);
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 0);
}

#[test]
fn scheduled_deferrals_are_bounded_coalesced_and_visible_after_restart() {
    let mut bench = bench();
    let quiet = disk(50 * GIBIBYTE, &[]);
    bench.step(&quiet(bench.now), &[]);
    bench.advance(DAY);
    for tick in 0..80 {
        bench.health.self_over_budget = tick % 4 < 2;
        bench.health.journal_unavailable = !bench.health.self_over_budget;
        let skipped = bench.step(&quiet(bench.now), &[]);
        assert_eq!(preparations(&skipped).len(), 0);
        assert_eq!(
            skipped.status.scheduled_eviction_history.len(),
            (tick / 2 + 1).min(32)
        );
        bench.advance(SAMPLE);
    }
    bench.state =
        ControllerState::restore(PriorState::Recorded(Box::new(bench.state.durable_view())));
    bench.health.journal_unavailable = false;
    let due = bench.step(&quiet(bench.now), &[]);
    assert_eq!(preparations(&due), [PreparationMode::Refresh]);
    let history = &due.status.scheduled_eviction_history;
    assert_eq!(history.len(), 32);
    assert_eq!(history[30].reason, ScheduleReason::JournalUnavailable);
    assert_eq!(history[31].reason, ScheduleReason::Discovering);
}

#[test]
fn a_failed_discovery_records_the_cause_and_does_not_loop() {
    let mut bench = bench();
    let quiet = disk(50 * GIBIBYTE, &[]);
    bench.step(&quiet(bench.now), &[]);
    bench.advance(DAY);
    bench.step(&quiet(bench.now), &[]);
    let specs = specs();
    let mut sample = disk(50 * GIBIBYTE, &specs)(bench.now);
    sample.candidates.as_mut().unwrap().complete = false;
    let failed = bench.step(&sample, &[]);
    assert_eq!(applies(&failed).len(), 0);
    assert_eq!(
        failed
            .status
            .scheduled_eviction_history
            .last()
            .unwrap()
            .reason,
        ScheduleReason::IncompleteDiscovery
    );
    bench.advance(SAMPLE);
    assert_eq!(preparations(&bench.step(&quiet(bench.now), &[])).len(), 0);
}

#[test]
fn a_due_schedule_replaces_the_warning_request_and_ignores_a_different_scope() {
    use crate::controller::Intent;
    use svalnir_core::id::RuleId;
    let mut bench = bench();
    let quiet = disk(50 * GIBIBYTE, &[]);
    bench.step(&quiet(bench.now), &[]);
    bench.advance(DAY);
    let specs = specs();
    let mut advisory = disk(15 * GIBIBYTE, &specs)(bench.now);
    advisory
        .candidates
        .as_mut()
        .unwrap()
        .rules
        .push(RuleId::new("other.cache").unwrap());
    let request = bench.step(&advisory, &[]);
    assert_eq!(applies(&request).len(), 0);
    assert_eq!(preparations(&request), [PreparationMode::Refresh]);
    assert!(request.intents.iter().any(|intent| matches!(
        intent,
        Intent::PrepareCandidates {
            scheduled: true,
            ..
        }
    )));
    assert_eq!(preparations(&bench.step(&advisory, &[])).len(), 0);
    assert_eq!(
        applies(&bench.step(&disk(15 * GIBIBYTE, &specs)(bench.now), &[])).len(),
        1
    );
}
