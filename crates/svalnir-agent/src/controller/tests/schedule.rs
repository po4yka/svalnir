use super::{
    Bench, GIBIBYTE, SAMPLE, SECOND, applies, disk, epoch, observations, paused, preparations,
    proposed_registry, specs, the_apply, validated_registry,
};
use crate::controller::{ControllerState, PreparationMode, PriorState, TriggerKey};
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
    assert!(applies(&bench.step(&sample(bench.now), &[])).is_empty());
    bench.advance(DAY - 1);
    assert!(applies(&bench.step(&sample(bench.now), &[])).is_empty());
    bench.advance(1);
    let output = bench.step(&sample(bench.now), &[]);
    let apply = the_apply(&output);
    assert_eq!(apply.plan.trigger.class, TriggerClass::ScheduledEviction);
    assert_eq!(apply.plan.targets.len(), 1);
    assert_eq!(output.incidents, [apply.budget.clone()]);
    assert_eq!(
        output.state.open_incident_ids(),
        [apply.budget.incident_id.clone()]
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
    assert!(applies(&bench.step(&sample(bench.now), &[])).is_empty());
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
    assert!(preparations(&bench.peek(&critical, &[])).is_empty());
    bench.health.journal_unavailable = true;
    assert!(applies(&bench.peek(&sample(bench.now), &[])).is_empty());
    bench.health.journal_unavailable = false;
    bench.health.self_over_budget = true;
    assert!(applies(&bench.peek(&sample(bench.now), &[])).is_empty());
    bench.health.self_over_budget = false;
    let active = bench.authority.clone().unwrap();
    bench.authority = Some(paused(&active, bench.now));
    assert!(applies(&bench.peek(&sample(bench.now), &[])).is_empty());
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
    assert!(preparations(&due).is_empty());
    assert!(applies(&due).is_empty());
    bench.registry = validated_registry();
    let prepared = bench.step(&sample(bench.now), &[]);
    assert_eq!(preparations(&prepared), [PreparationMode::Refresh]);
    assert!(preparations(&bench.step(&sample(bench.now), &[])).is_empty());
}

#[test]
fn a_schedule_starts_a_full_interval_after_a_clock_or_boot_change() {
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
        assert!(applies(&bench.step(&sample(bench.now), &[])).is_empty());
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
    assert!(applies(&recheck).is_empty());
    assert_eq!(applies(&bench.step(&sample(bench.now), &[])).len(), 1);
    bench.state =
        ControllerState::restore(PriorState::Recorded(Box::new(request.state.durable_view())));
    let restarted = bench.step(&sample(bench.now), &[]);
    assert!(applies(&restarted).is_empty());
    assert!(preparations(&restarted).is_empty());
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
    assert!(applies(&due).is_empty());
    assert!(preparations(&due).is_empty());
    let exact = [super::CandidateSpec::synthetic("at_limit", 12, 524_288)];
    let smaller = disk(50 * GIBIBYTE, &exact);
    bench.advance(DAY - SECOND);
    assert!(applies(&bench.step(&smaller(bench.now), &[])).is_empty());
    bench.advance(SECOND);
    assert_eq!(applies(&bench.step(&smaller(bench.now), &[])).len(), 1);
}
