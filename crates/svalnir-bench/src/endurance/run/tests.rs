use super::*;
use svalnir_core::id::{ExecutorEpochId, VolumeId};
use svalnir_core::time::WallTime;

fn poll(due: Duration, series: &mut Series) -> Poll {
    let seconds = due.as_secs();
    let at = i64::try_from(seconds).unwrap();
    series.observe(WallTime::from_unix(at, 0).unwrap(), true);
    Poll {
        agent: Agent {
            pid: 21,
            epoch: ExecutorEpochId::new("first").unwrap(),
            started_at: WallTime::from_unix(0, 0).unwrap(),
            version: "test".to_owned(),
            volume: VolumeId::new("data").unwrap(),
            revision: 8,
            operations: 3,
            period: POLL_SECONDS,
            limit: 2_000_000,
            memory_limit: 500,
        },
        state: State {
            at,
            catalog_used: 500 + seconds,
            catalog_pages_bytes: 8192 + seconds,
            catalog_wal: if seconds == 300 { 4000 } else { 500 },
            journal: 1_800_000 - seconds,
            journal_wal: if seconds == 600 { 900 } else { 0 },
            agent_over_budget: false,
        },
        usage: Usage {
            process_start_ticks: 9,
            billed_energy: seconds * 4,
            serviced_energy: 0,
            cpu_nanoseconds: seconds * 10_000_000,
            wakes: seconds,
            bytes_read: 100 + seconds * 2,
            bytes_written: 200 + seconds * 3,
            phys_footprint: 250,
            resident_size: 300,
        },
        elapsed: due,
        slept: Nanoseconds::ZERO,
    }
}

#[test]
fn full_windows_count_every_interval_and_capture_growth_and_peaks() {
    for days in [7_u32, 14] {
        let mut samples = 0;
        let mut daily = 0;
        let mut summary = Value::Null;
        let clean = observe(
            Some(days),
            |due, series| {
                let mut next = poll(due, series);
                if due.as_secs() >= POLL_SECONDS * 2 {
                    next.slept = Nanoseconds::new(30_000_000_000);
                }
                Ok(next)
            },
            |row| {
                if row["kind"] == "sample" {
                    samples += 1;
                    assert_eq!(row["interval"], samples);
                    assert_eq!(row["usage"].is_null(), samples == 2);
                    assert_eq!(row["sleep_boundary"], samples == 2);
                    if let Some(day) = row.get("day") {
                        daily += 1;
                        assert_eq!(day["catalog_growth_bytes"], 86_400);
                        assert_eq!(day["journal_growth_bytes"], -86_400);
                        assert_eq!(day["read_bytes"], 172_800);
                        assert_eq!(day["writes_bytes"], 259_200);
                        assert_eq!(day["billed_energy_delta"], 345_600);
                        assert!(day["serviced_energy_delta"].is_null());
                    }
                } else if row["kind"] == "summary" {
                    summary = row.clone();
                }
                Ok(())
            },
        )
        .unwrap();
        assert!(clean);
        assert_eq!(summary["continuous_observation"], true);
        assert_eq!(summary["release_validated"], false);
        assert_eq!(daily, days);
        assert_eq!(samples, days * 288);
        assert_eq!(summary["awake_intervals"], samples - 1);
        assert_eq!(summary["sleep_intervals"], 1);
        assert_eq!(summary["peak_bytes"]["catalog_wal"], 4000);
        assert_eq!(summary["peak_bytes"]["journal_wal"], 900);
        assert_eq!(summary["peak_bytes"]["journal"], 1_800_000);
        assert_eq!(summary["totals"]["writes_bytes"], days * 259_200);
        assert!((summary["cpu_percent_of_one_core"].as_f64().unwrap() - 1.0).abs() < 1e-9);
    }
}

fn interrupted(mut inject: impl FnMut(&mut Poll) -> Result<()>) -> (Result<bool>, Value) {
    let mut last = Value::Null;
    let result = observe(
        Some(7),
        |due, series| {
            let mut next = poll(due, series);
            if !due.is_zero() {
                inject(&mut next)?;
            }
            Ok(next)
        },
        |row| {
            last = row.clone();
            Ok(())
        },
    );
    (result, last)
}

#[test]
fn a_restart_or_unreadable_poll_never_looks_like_a_completed_run() {
    for problem in 0..6 {
        let (status, last) = interrupted(|next| {
            match problem {
                0 => next.agent.epoch = ExecutorEpochId::new("restarted").unwrap(),
                1 => next.agent.operations += 1,
                2 => next.agent.revision += 1,
                3 => next.usage.process_start_ticks += 1,
                4 => next.state.at = 0,
                _ => return Err("unavailable".into()),
            }
            Ok(())
        });
        assert!(status.is_err());
        assert_eq!(last["kind"], "interrupted");
        assert_eq!(last["continuous_observation"], false);
        assert_eq!(last["at_interval"], 1);
    }
}

#[test]
fn a_gap_or_a_budget_overrun_stops_at_the_first_bad_poll() {
    for problem in 0..5 {
        let (status, last) = interrupted(|next| {
            match problem {
                0 => next.state.at = 601,
                1 => next.elapsed = Duration::from_secs(601),
                2 => next.state.agent_over_budget = true,
                3 => next.usage.phys_footprint = next.agent.memory_limit + 1,
                _ => next.state.catalog_used = next.agent.limit + 1,
            }
            Ok(())
        });
        assert!(!status.unwrap());
        assert_eq!(last["kind"], "summary");
        assert_eq!(last["continuous_observation"], false);
        assert_eq!(last["intervals"], 1);
    }
}

#[test]
fn a_new_agent_cannot_use_the_old_agents_last_capacity_sample() {
    let mut last = Value::Null;
    let valid = observe(
        None,
        |due, series| {
            let mut first = poll(due, series);
            first.agent.started_at = WallTime::from_unix(1, 0).unwrap();
            Ok(first)
        },
        |row| {
            last = row.clone();
            Ok(())
        },
    )
    .unwrap();
    assert!(!valid);
    assert_eq!(last["kind"], "probe");
    assert_eq!(last["current"], false);
}
