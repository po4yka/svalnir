use super::{
    Bench, GIBIBYTE, Ordering, PressureState, RunState, SECOND, TestClock, TestIdle,
    validated_registry,
};
use crate::store::{QueryLimit, SampleQuery, Store};
use svalnir_core::observation::metric;
use svalnir_core::quantity::Bytes;

#[test]
fn observe_only_keeps_reporting_across_fourteen_simulated_days_of_pressure_and_wake() {
    exercise_history(14, &[]);
}

#[test]
fn over_budget_suspends_only_the_expected_samples_and_history_resumes_each_day() {
    exercise_history(7, &[100, 101, 102, 103, 240, 241, 242, 243]);
}

fn exercise_history(days: u64, over_budget: &[u64]) {
    let mut bench = Bench::new(TestClock::fixed(), validated_registry());
    let sentinel = bench.file("keep");
    let mut driver = bench.start();
    let first = bench.status();
    for day in 0..days {
        for interval in 0..288 {
            bench.clock.advance(300 * SECOND);
            if interval == 96 {
                bench.clock.slept.store(true, Ordering::SeqCst);
            }
            let limited = over_budget.contains(&interval);
            bench
                .footprint
                .store(if limited { 128 << 20 } else { 32 << 20 }, Ordering::SeqCst);
            let capacity = if interval < 144 { 5 } else { 200 };
            driver.tick(Some(bench.sample(
                capacity * GIBIBYTE,
                PressureState::Normal,
                Vec::new(),
            )));
            assert!(driver.controller_state().outstanding.is_none());
            if matches!(interval, 96 | 103 | 104 | 243 | 244 | 287) {
                let current = bench.status();
                assert_eq!(current.state, RunState::Running);
                assert_eq!(current.executor_epoch, first.executor_epoch);
                assert_eq!(current.written_at, bench.clock.reading().wall);
                assert_eq!(current.limits.over_budget, limited);
                if interval == 96 {
                    assert_eq!(
                        super::phase(&driver, super::Guard::Disk),
                        super::GuardPhase::Qualifying
                    );
                }
                assert_eq!(
                    current.limits.optional_work_reduced, limited,
                    "day {day}, interval {interval}"
                );
                assert!(current.controller.unwrap().observation_only);
            }
        }
        let store =
            Store::open_read_only(&bench.state.join(crate::client::state::CATALOG_FILE_NAME))
                .unwrap();
        let mut query = SampleQuery::newest(QueryLimit::new(288).unwrap());
        query.metric_id = Some(metric::DISK_AVAILABLE_BYTES);
        let day_start = bench.clock.now() - 86_400 * SECOND;
        query.range.from = Some(super::wall(day_start + SECOND));
        let readings = store.samples(&query).unwrap();
        assert_eq!(readings.len(), 288 - over_budget.len());
        let expected_slots = (0..288).rev().filter(|slot| !over_budget.contains(slot));
        for (interval, row) in expected_slots.zip(&readings) {
            let expected = super::wall(day_start + (interval + 1) * 300 * SECOND).unix_seconds();
            assert_eq!(row.sample.captured_at().unix_seconds(), expected);
            let value = row.sample.decode::<Bytes>().unwrap();
            assert_eq!(
                value.value().unwrap().get() / GIBIBYTE,
                if interval < 144 { 5 } else { 200 }
            );
        }
        assert!(sentinel.is_file(), "day {day}");
        assert_eq!(bench.journal().unsettled_operation_count().unwrap(), 0);
    }
    assert_eq!(bench.clock.discontinuities.load(Ordering::SeqCst), days);
    assert_eq!(bench.modes.lock().unwrap().len(), 0);
    assert!(driver.shutdown(&mut TestIdle(bench.clock.clone())).clean);
    assert!(bench.lifecycle().stopped_cleanly);
}
