use std::error::Error;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use serde::Serialize;
#[cfg(test)]
use serde_json::json;
use svalnir_agent::client::{self, AgentPresence};
use svalnir_agent::observe::{self, Freshness, Host};
use svalnir_agent::platform::memory::{Clock, SystemClock};
use svalnir_agent::runtime::{RunState, journal_path};
use svalnir_agent::store::{QueryLimit, SampleQuery, Store, TimeOrder, TimeRange};
use svalnir_bench::sample::{self, Timebase};
use svalnir_core::config::{Profile, ValidatedConfig};
use svalnir_core::id::{ExecutorEpochId, VolumeId};
use svalnir_core::observation::{Coverage, Sample, Scope, metric};
use svalnir_core::quantity::Bytes;
use svalnir_core::time::WallTime;

mod run;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const POLL_SECONDS: u64 = 300;

#[derive(Debug)]
pub(super) struct Request {
    state: PathBuf,
    days: Option<u32>,
}

impl Request {
    pub(super) fn parse(
        mut words: impl Iterator<Item = String>,
    ) -> std::result::Result<Self, String> {
        let mut state = None;
        let mut duration = None;
        while let Some(flag) = words.next() {
            match flag.as_str() {
                "--state-dir" if state.is_none() => {
                    state = Some(super::path_argument(&flag, words.next())?);
                }
                "--probe" if duration.is_none() => duration = Some(None),
                "--days" if duration.is_none() => {
                    let days: u32 = super::number(&flag, words.next().as_deref())?;
                    if !(7..=14).contains(&days) {
                        return Err("the duration must be 7 to 14 days".to_owned());
                    }
                    duration = Some(Some(days));
                }
                _ => return Err(format!("unknown or repeated endurance option: {flag}")),
            }
        }
        Ok(Self {
            state: state
                .filter(|path| path.is_absolute())
                .ok_or("endurance needs an absolute --state-dir DIR")?,
            days: duration.ok_or("endurance needs --probe or --days N")?,
        })
    }

    pub(super) fn run(&self) -> Result<ExitCode> {
        let clock = Timebase::host()?;
        let mut origin = None;
        let poll = |due: Duration, series: &mut Series| -> Result<run::Poll> {
            if let Some(start) = origin {
                let elapsed = SystemClock
                    .monotonic_now()?
                    .checked_duration_since(start)
                    .ok_or("the monotonic clock moved backwards")?;
                std::thread::sleep(due.saturating_sub(Duration::from_nanos(elapsed.get())));
            }
            let (agent, state) = snapshot(&self.state, series)?;
            let usage =
                sample::read_usage(agent.pid, clock).ok_or("cannot read the agent process")?;
            let slept = SystemClock
                .sleep_time()
                .map_err(|_| "cannot measure sleep time")?;
            let now = SystemClock.monotonic_now()?;
            let elapsed = now
                .checked_duration_since(*origin.get_or_insert(now))
                .ok_or("the monotonic clock moved backwards")?;
            Ok(run::Poll {
                agent,
                state,
                usage,
                elapsed: Duration::from_nanos(elapsed.get()),
                slept,
            })
        };
        let clean = run::observe(self.days, poll, emit)?;
        Ok(ExitCode::from(u8::from(!clean)))
    }
}

fn emit(value: &serde_json::Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Agent {
    pid: i32,
    epoch: ExecutorEpochId,
    started_at: WallTime,
    version: String,
    volume: VolumeId,
    revision: u64,
    operations: u64,
    period: u64,
    limit: u64,
    memory_limit: u64,
}

#[derive(Clone, Debug, Serialize)]
struct State {
    at: i64,
    catalog_used: u64,
    catalog_pages_bytes: u64,
    catalog_wal: u64,
    journal: u64,
    journal_wal: u64,
    agent_over_budget: bool,
}

impl State {
    fn within_budget(&self, agent: &Agent) -> bool {
        !self.agent_over_budget && self.catalog_used <= agent.limit
    }
}

fn wal(path: &Path) -> io::Result<u64> {
    match path.with_extension("sqlite-wal").metadata() {
        Ok(info) => Ok(info.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}

fn read_agent(state: &Path, now: WallTime) -> Result<(Agent, bool)> {
    if !client::is_private_directory(state) {
        return Err("expected a private state directory".into());
    }
    let path = journal_path(state);
    if client::agent_presence(&path) != AgentPresence::Agent {
        return Err("a running agent must hold the journal lock".into());
    }
    let journal = observe::open_existing_journal_read_only(&path)?.ok_or("no agent journal")?;
    let reading = observe::read_status(&journal, now);
    let reading = reading
        .recorded()
        .ok_or("missing or unreadable agent status")?;
    let status = &reading.status;
    if !journal.coordination()?.is_some_and(|record| {
        !record.released
            && !record.reconciliation_pending
            && record.executor_epoch == status.executor_epoch
            && record.process_id == status.process_id
    }) {
        return Err("the agent registration is stale or recovery is pending".into());
    }
    let authority = observe::read_authority(&journal, observe::current_uid())?;
    if !matches!(reading.freshness, Freshness::Current { .. })
        || status.state != RunState::Running
        || status.policy.problem.is_some()
        || status.policy.revision.as_ref()
            != authority
                .state
                .active
                .as_ref()
                .map(|active| &active.revision.revision_id)
        || authority.state.guards.iter().any(|guard| guard.enabled)
        || journal.unsettled_operation_count()? > 0
    {
        return Err("expected current agent status, matching policy, no enabled guards and no unsettled operations".into());
    }
    let config: ValidatedConfig = match client::active_config(&journal, &authority.state) {
        Ok(active) => active.config,
        Err(client::ActiveConfigError::NoActiveRevision) => {
            svalnir_core::config::parse_and_validate("schema_version = 1\n")
                .result
                .map_err(|_| "the configuration template is unavailable")?
        }
        Err(error) => return Err(error.into()),
    };
    if config.agent().profile != Profile::Observe {
        return Err("the active profile must be observe".into());
    }
    let operations = journal
        .operation_totals()?
        .iter()
        .map(|row| row.totals.operations)
        .fold(0_u64, u64::saturating_add);
    Ok((
        Agent {
            pid: i32::try_from(status.process_id)?,
            epoch: status.executor_epoch.clone(),
            started_at: status.started_at,
            version: status.agent_version.clone(),
            volume: Host::startup_data_volume()?.identity.volume_id,
            revision: authority.revision,
            operations,
            period: config.agent().sample_interval.as_secs().max(1),
            limit: config.history().max_database_size.get(),
            memory_limit: status.limits.budget_bytes,
        },
        status.limits.over_budget,
    ))
}

fn snapshot(directory: &Path, series: &mut Series) -> Result<(Agent, State)> {
    let now = WallTime::try_from(SystemTime::now())?;
    let (agent, agent_over_budget) = read_agent(directory, now)?;
    let path = directory.join("catalog.sqlite");
    let store = Store::open_read_only(&path)?;
    series.read(&store, &agent.volume, now)?;
    let size = store.size()?;
    let journal = journal_path(directory);
    Ok((
        agent,
        State {
            at: now.unix_seconds(),
            catalog_used: size.used.get(),
            catalog_pages_bytes: size.file.get(),
            catalog_wal: wal(&path)?,
            journal: journal.metadata()?.len(),
            journal_wal: wal(&journal)?,
            agent_over_budget,
        },
    ))
}

#[derive(Debug, Default, Serialize)]
struct Series {
    measurements: u64,
    unavailable: u64,
    max_gap_seconds: u64,
    last_available: Option<i64>,
    #[serde(skip)]
    last: Option<WallTime>,
    #[serde(skip)]
    source: Option<(i64, Sample)>,
}

impl Series {
    fn intact(&self, agent: &Agent) -> bool {
        self.measurements > 0
            && self.last.is_some_and(|at| at >= agent.started_at)
            && self.unavailable == 0
            && self.max_gap_seconds <= agent.period.saturating_mul(3)
    }

    fn observe(&mut self, at: WallTime, available: bool) {
        if self.last.is_some_and(|last| last >= at) {
            return;
        }
        self.last = Some(at);
        if available {
            self.measurements += 1;
            self.gap(at.unix_seconds());
            self.last_available = Some(at.unix_seconds());
        } else {
            self.unavailable += 1;
        }
    }

    fn gap(&mut self, now: i64) {
        if let Some(last) = self.last_available {
            self.max_gap_seconds = self.max_gap_seconds.max(now.abs_diff(last));
        }
    }

    fn read(&mut self, store: &Store, volume: &VolumeId, now: WallTime) -> Result<()> {
        let limit = if self.last.is_none() {
            1
        } else {
            QueryLimit::MAX
        };
        let scope = Scope::volume(volume.clone());
        let rows = store.samples(&SampleQuery {
            metric_id: Some(metric::DISK_AVAILABLE_BYTES),
            scope: Some(scope.clone()),
            range: TimeRange {
                from: self.last,
                until: Some(now),
            },
            order: TimeOrder::NewestFirst,
            limit: QueryLimit::new(limit)?,
        })?;
        if self.last.is_some() && rows.len() >= usize::try_from(limit)? {
            return Err("too many capacity measurements for one interval".into());
        }
        for row in rows.iter().rev() {
            let observation = row.sample.decode::<Bytes>()?;
            let at = row.sample.captured_at();
            if at > now
                || observation.sample.captured_at != at
                || observation.scope != scope
                || observation.metric_id != metric::DISK_AVAILABLE_BYTES
            {
                return Err("inconsistent capacity series or timestamp".into());
            }
            let available =
                observation.coverage == Coverage::Complete && observation.value().is_some();
            let sample = observation.sample;
            if let Some((previous_row, previous)) = &self.source {
                if *previous_row == row.row_id && *previous == sample {
                    continue;
                }
                if previous.collector_epoch != sample.collector_epoch
                    || previous.boot_id != sample.boot_id
                    || previous.clock_domain != sample.clock_domain
                    || previous.captured_at >= sample.captured_at
                    || previous.finished_monotonic_ns >= sample.finished_monotonic_ns
                {
                    return Err("the capacity collector or sample clock changed".into());
                }
            }
            self.source = Some((row.row_id, sample));
            self.observe(at, available);
        }
        self.gap(now.unix_seconds());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_is_explicit_and_bounded() {
        let parse = |args: &str| Request::parse(args.split_whitespace().map(str::to_owned));
        for option in ["--probe", "--days 7", "--days 14"] {
            assert!(parse(&format!("--state-dir /tmp/example {option}")).is_ok());
        }
        for option in [
            "",
            "--days 6",
            "--days 15",
            "--days 7 --probe",
            "--probe --probe",
        ] {
            assert!(parse(&format!("--state-dir /tmp/example {option}")).is_err());
        }
        assert!(parse("--state-dir relative --probe").is_err());
    }

    #[test]
    fn gaps_include_missing_tail_and_omit_the_repeated_boundary() {
        let mut series = Series::default();
        for (time, available) in [(10, true), (10, true), (20, false), (250, true)] {
            series.observe(WallTime::from_unix(time, 0).unwrap(), available);
        }
        assert_eq!(series.measurements, 2);
        assert_eq!(series.unavailable, 1);
        assert_eq!(series.max_gap_seconds, 240);
        series.gap(600);
        assert_eq!(series.max_gap_seconds, 350);
    }

    #[test]
    fn history_reads_one_volume_from_the_previous_boundary_and_excludes_future_samples() {
        let mut store =
            Store::open_in_memory(&svalnir_agent::store::StoreOptions::default()).unwrap();
        let base = WallTime::from_unix(1_700_000_000, 0).unwrap();
        let time = |offset| WallTime::from_unix(base.unix_seconds() + offset, 0).unwrap();
        let volume = VolumeId::new("vol_fixture").unwrap();
        for (at, scope, coverage) in [
            (0, "vol_fixture", "complete"),
            (60, "vol_other", "complete"),
            (120, "vol_fixture", "partial"),
            (240, "vol_fixture", "complete"),
            (300, "vol_fixture", "complete"),
        ] {
            let observation: svalnir_core::observation::Observation<Bytes> = serde_json::from_value(json!({
                "metric_id":"disk.available_bytes", "scope":{"kind":"volume","identity_id":scope},
                "value":"4096","unit":"byte","kind":"gauge","availability":"available","reason":null,
                "coverage":coverage,
                "source":{"adapter_id":"macos.statfs","adapter_revision":"1","native_api":"statfs","native_field":"f_bavail * f_bsize","worker_id":"worker_example"},
                "sample":{"sample_id":"sample_example","clock_domain":"clock_example","boot_id":"boot_example","collector_epoch":if at == 300 {"collector_new"} else {"collector_example"},"started_monotonic_ns":(100+at).to_string(),"finished_monotonic_ns":(200+at).to_string(),"captured_at":time(at)}
            })).unwrap();
            store.insert_sample(&observation).unwrap();
        }
        let mut series = Series::default();
        series.read(&store, &volume, time(1)).unwrap();
        assert_eq!(series.measurements, 1);
        series.read(&store, &volume, time(200)).unwrap();
        assert_eq!((series.measurements, series.unavailable), (1, 1));
        series.read(&store, &volume, time(250)).unwrap();
        assert_eq!(
            (
                series.measurements,
                series.unavailable,
                series.max_gap_seconds
            ),
            (2, 1, 240)
        );
        assert!(series.read(&store, &volume, time(350)).is_err());
    }

    #[test]
    fn absent_state_stays_absent() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("absent");
        assert!(snapshot(&dir, &mut Series::default()).is_err());
        assert!(!dir.exists());
    }
}
