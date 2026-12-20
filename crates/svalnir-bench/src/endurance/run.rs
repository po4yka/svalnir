use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use svalnir_agent::platform::sleep::{SleepBoundary, sleep_between};
use svalnir_bench::sample::{self, Usage};
use svalnir_core::observation::Reading;
use svalnir_core::quantity::Nanoseconds;

use super::{Agent, POLL_SECONDS, Result, Series, State};

const PER_DAY: u32 = 288;

#[derive(Debug, Clone)]
pub(super) struct Poll {
    pub agent: Agent,
    pub state: State,
    pub usage: Usage,
    pub elapsed: Duration,
    pub slept: Nanoseconds,
}

impl Poll {
    fn valid(&self, series: &Series) -> bool {
        series.intact(&self.agent)
            && self.state.within_budget(&self.agent)
            && self.usage.process_start_ticks != 0
            && self.usage.phys_footprint <= self.agent.memory_limit
    }

    fn check(&self, previous: &Self) -> Result<bool> {
        if self.agent != previous.agent {
            return Err("the agent, authority revision, operation count or volume changed".into());
        }
        if self.state.at <= previous.state.at || self.elapsed <= previous.elapsed {
            return Err("a clock did not advance".into());
        }
        match sleep_between(
            &Reading::Available(previous.slept),
            &Reading::Available(self.slept),
        ) {
            Ok(()) => Ok(false),
            Err(SleepBoundary::Slept) => Ok(true),
            Err(_) => Err("the cumulative sleep counter decreased".into()),
        }
    }
}

#[derive(Debug, Default, Serialize)]
struct Peaks {
    catalog_used: u64,
    catalog_pages_bytes: u64,
    catalog_wal: u64,
    journal: u64,
    journal_wal: u64,
    footprint: u64,
    rss: u64,
}

impl Peaks {
    fn update(&mut self, poll: &Poll) {
        self.catalog_used = self.catalog_used.max(poll.state.catalog_used);
        self.catalog_pages_bytes = self.catalog_pages_bytes.max(poll.state.catalog_pages_bytes);
        self.catalog_wal = self.catalog_wal.max(poll.state.catalog_wal);
        self.journal = self.journal.max(poll.state.journal);
        self.journal_wal = self.journal_wal.max(poll.state.journal_wal);
        self.footprint = self.footprint.max(poll.usage.phys_footprint);
        self.rss = self.rss.max(poll.usage.resident_size);
    }
}

fn changes(before: &Poll, after: &Poll) -> Value {
    let delta = |a, b| i128::from(a) - i128::from(b);
    json!({
        "from":before.state.at, "until":after.state.at,
        "elapsed_seconds":after.elapsed.saturating_sub(before.elapsed).as_secs_f64(),
        "catalog_growth_bytes":delta(after.state.catalog_used,before.state.catalog_used),
        "catalog_pages_growth_bytes":delta(after.state.catalog_pages_bytes,before.state.catalog_pages_bytes),
        "journal_growth_bytes":delta(after.state.journal,before.state.journal),
        "cpu_ns":after.usage.cpu_nanoseconds-before.usage.cpu_nanoseconds,
        "billed_energy_delta":(after.usage.billed_energy != 0).then(|| after.usage.billed_energy - before.usage.billed_energy),
        "serviced_energy_delta":(after.usage.serviced_energy != 0).then(|| after.usage.serviced_energy - before.usage.serviced_energy),
        "wakes":after.usage.wakes-before.usage.wakes,
        "read_bytes":after.usage.bytes_read-before.usage.bytes_read,
        "writes_bytes":after.usage.bytes_written-before.usage.bytes_written,
    })
}

#[derive(Default)]
struct Run {
    count: u32,
    peak_bytes: Peaks,
    sleep_intervals: u32,
    poll_gaps: u32,
    awake: Vec<sample::Interval>,
    awake_time: Duration,
}

impl Run {
    fn advance(&mut self, previous: &Poll, current: &Poll, series: &Series) -> Result<Value> {
        let slept = current.check(previous)?;
        let elapsed = current
            .elapsed
            .checked_sub(previous.elapsed)
            .ok_or("clock regression")?;
        if current.state.at.abs_diff(previous.state.at) > POLL_SECONDS * 2
            || elapsed > Duration::from_secs(POLL_SECONDS * 2)
        {
            self.poll_gaps += 1;
        }
        let usage = sample::interval(previous.usage, current.usage, current.elapsed.as_secs_f64())?;
        if slept {
            self.sleep_intervals += 1;
        } else {
            self.awake_time += elapsed;
            self.awake.push(sample::Interval {
                end_seconds: self.awake_time.as_secs_f64(),
                ..usage
            });
        }
        self.peak_bytes.update(current);
        self.count += 1;
        Ok(json!({
            "kind":"sample","interval":self.count,"state":current.state,"series":series,
            "usage":(!slept).then_some(usage),"sleep_boundary":slept,
            "poll_gaps":self.poll_gaps,"elapsed_seconds":current.elapsed.as_secs_f64()
        }))
    }

    fn summary(self, first: &Poll, last: &Poll, series: &Series, days: u32, clean: bool) -> Value {
        let complete = self.count == days * PER_DAY
            && last.elapsed >= Duration::from_secs(u64::from(days) * 86_400)
            && self.poll_gaps == 0
            && clean
            && !self.awake.is_empty();
        let mut value = json!({
            "kind":"summary","days":days,"intervals":self.count,"series":series,
            "sleep_intervals":self.sleep_intervals,"awake_intervals":self.awake.len(),
            "awake_seconds":self.awake_time.as_secs_f64(),"poll_gaps":self.poll_gaps,
            "peak_bytes":self.peak_bytes,"totals":changes(first,last),
            "continuous_observation":complete,"release_validated":false
        });
        if !self.awake.is_empty() {
            let summary = sample::report(first.agent.pid, POLL_SECONDS, self.awake, false);
            value["cpu_percent_of_one_core"] = json!(summary.cpu_percent_of_one_core);
            value["cpu_ms"] = json!(summary.cpu_milliseconds);
            value["rss_bytes"] = json!(summary.resident_size);
            value["footprint_bytes"] = json!(summary.phys_footprint);
            value["read_bytes"] = json!(summary.bytes_read);
            value["writes_bytes"] = json!(summary.bytes_written);
            value["wakes"] = json!(summary.wakes);
        }
        value
    }
}

pub(super) fn observe(
    days: Option<u32>,
    mut poll: impl FnMut(Duration, &mut Series) -> Result<Poll>,
    mut emit: impl FnMut(&Value) -> Result<()>,
) -> Result<bool> {
    let mut series = Series::default();
    let first = poll(Duration::ZERO, &mut series)?;
    let mut clean = first.valid(&series);
    emit(
        &json!({"kind":"probe","days":days,"agent_version":first.agent.version,
        "sample_seconds":first.agent.period,"catalog_limit":first.agent.limit,
        "memory_limit_bytes":first.agent.memory_limit,"state":first.state,"series":series,
        "rss_bytes":first.usage.resident_size,"footprint_bytes":first.usage.phys_footprint,
        "current":clean,"release_validated":false}),
    )?;
    let Some(days) = days.filter(|_| clean) else {
        return Ok(clean);
    };
    let mut run = Run::default();
    run.peak_bytes.update(&first);
    let mut day_start = first.clone();
    let mut previous = first.clone();
    for index in 1..=days * PER_DAY {
        let due = Duration::from_secs(POLL_SECONDS * u64::from(index));
        let next = poll(due, &mut series).and_then(|current| {
            let row = run.advance(&previous, &current, &series)?;
            Ok((current, row))
        });
        let (current, mut row) = match next {
            Ok(next) => next,
            Err(error) => {
                emit(&json!({"kind":"interrupted","at_interval":index,
                    "continuous_observation":false,"release_validated":false}))?;
                return Err(error);
            }
        };
        clean = current.valid(&series) && run.poll_gaps == 0;
        let mut growth = changes(&first, &current);
        row["catalog_growth_bytes"] = growth["catalog_growth_bytes"].take();
        row["journal_growth_bytes"] = growth["journal_growth_bytes"].take();
        if index % PER_DAY == 0 {
            row["day"] = changes(&day_start, &current);
            day_start = current.clone();
        }
        emit(&row)?;
        previous = current;
        if !clean {
            break;
        }
    }
    let summary = run.summary(&first, &previous, &series, days, clean);
    emit(&summary)?;
    Ok(summary["continuous_observation"] == true)
}

#[cfg(test)]
mod tests;
