//! The benchmark suites of `docs/VALIDATION.md` section 10: scan
//! throughput, the peak footprint of a scan, and the cancellation latency
//! of a scan on a generated tree; policy evaluation; journal writes; and
//! the removal of a tree of 100,000 entries by the filesystem executor.
//!
//! Each suite works in a directory that it makes below the parent directory
//! of the run, and deletes that directory. The removal suite removes only a
//! tree that it made itself, through the filesystem executor of
//! `svalnir-agent` with an approved root below that directory. No suite
//! reads or changes another file.
//!
//! A run gives one value for each run of each measure, and
//! [`crate::budget`] compares the worst value with the budget of the
//! measure. A budget is a development limit, and a run is a measurement of
//! one host, not a validation record.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use svalnir_agent::client::principal;
use svalnir_agent::executor::fs::{
    AdmittedStep, ApprovedRoot, ApprovedRoots, ExecutorLimits, FsExecutor, FsExecutorConfig,
    TrashBackend, TrashFailure, TrashReply, TrashRequest,
};
use svalnir_agent::journal::{JournalOptions, OperationJournal, QueuedRequest, RequestBody};
use svalnir_agent::scan::{
    CancellationToken, DirectoryRecord, EntryRecord, NoObserver, ScanCompletion, ScanObserver,
    ScanRequest,
};
use svalnir_core::action::{
    ActionClass, Checked, ClientRole, Correlation, DispatchConsumption, DispatchReceipt,
    Durability, EnvelopeContent, Escalation, EvidenceBinding, ExecutorRole, FileBinding,
    FileObjectType, LeaseResource, PLAN_SCHEMA_VERSION, PlanTarget, Principal, RecordingMode,
    RequestEnvelope, Reservation, ResourceLease, StepLimits, TargetBinding, TargetEffect, Trigger,
    WorkCharge,
};
use svalnir_core::authority::AuthorityBinding;
use svalnir_core::config::{ValidatedConfig, VolumeSelector, parse_and_validate};
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
use svalnir_core::id::{
    AdapterId, BootId, CapacityDomainId, ClockDomainId, CollectorEpochId, ExecutorEpochId,
    IdentityId, LeaseId, MountId, OperationId, PlanId, PolicyRevisionId, RequestId, RootId,
    SampleId, StepId, TargetId, VolumeId, WorkerId,
};
use svalnir_core::observation::{
    Coverage, MetricId, MetricKind, Observation, Reading, Sample, Scope, ScopeKind, Source, Unit,
    metric,
};
use svalnir_core::policy::{
    AssumedGrants, ContinuityGeneration, CorroboratingEvidence, DiskGuardState, DiskSnapshot,
    EvaluationClock, EvaluationContext, InventoryEvidence, MemoryGuardState, MemorySnapshot,
    VolumeEvidence, evaluate_disk_guard, evaluate_memory_guard,
};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::state::PressureState;
use svalnir_core::time::{MonotonicNanos, WallTime};
use svalnir_core::volume::{CapacityDomainKind, CapacityDomainMembership, VolumeIdentity};

use crate::budget::{Bound, Budgets, MeasureReport};
use crate::fixture::{Fixture, FixtureSpec, FixtureSummary};
use crate::measure::{ScanMethod, bench_request, run_method};

/// The measure of the scan throughput: counted names for each second of
/// the scan call.
pub const SCAN_THROUGHPUT: &str = "scan.throughput";
/// The measure of the peak footprint of a scan: the largest physical
/// footprint of the process during the scan, minus the footprint before it.
pub const SCAN_PEAK_FOOTPRINT: &str = "scan.peak_footprint";
/// The measure of the cancellation latency of a scan: the time from the
/// cancel call on another thread to the return of the scan call.
pub const SCAN_CANCEL_LATENCY: &str = "scan.cancel_latency";
/// The measure of policy evaluation: the mean time of one evaluation of the
/// disk guard and the memory guard.
pub const POLICY_EVALUATION: &str = "policy.evaluation";
/// The measure of journal writes: the mean time of one durable write of a
/// request to the queue of the operation journal.
pub const JOURNAL_WRITE: &str = "journal.write";
/// The measure of the removal of a tree by the filesystem executor: the
/// time of the step that removes the tree.
pub const EXECUTOR_REMOVAL: &str = "executor.removal";

/// Each measure with its unit and its bound, in the sequence of a report.
pub const MEASURES: [(&str, &str, Bound); 6] = [
    (SCAN_THROUGHPUT, "entries_per_second", Bound::Minimum),
    (SCAN_PEAK_FOOTPRINT, "bytes", Bound::Maximum),
    (SCAN_CANCEL_LATENCY, "nanoseconds", Bound::Maximum),
    (POLICY_EVALUATION, "nanoseconds", Bound::Maximum),
    (JOURNAL_WRITE, "nanoseconds", Bound::Maximum),
    (EXECUTOR_REMOVAL, "nanoseconds", Bound::Maximum),
];

/// A suite: a group of measures with one workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// [`SCAN_THROUGHPUT`], [`SCAN_PEAK_FOOTPRINT`], and
    /// [`SCAN_CANCEL_LATENCY`] on one generated tree.
    Scan,
    /// [`POLICY_EVALUATION`].
    Policy,
    /// [`JOURNAL_WRITE`].
    Journal,
    /// [`EXECUTOR_REMOVAL`].
    Removal,
}

impl Suite {
    /// Each suite, in the sequence of a run.
    pub const ALL: [Self; 4] = [Self::Scan, Self::Policy, Self::Journal, Self::Removal];

    /// The stable name of the suite.
    pub fn name(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Policy => "policy",
            Self::Journal => "journal",
            Self::Removal => "removal",
        }
    }

    /// The suite with the stable name `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|suite| suite.name() == name)
    }
}

/// A delay that a run adds inside the measured interval of one measure, to
/// show that the budget check finds a slow path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowPath {
    /// The measure. The peak footprint has no time, so it cannot have one.
    pub measure: &'static str,
    /// The delay of each measured interval.
    pub delay: Duration,
}

/// The workload of a run.
#[derive(Debug, Clone)]
pub struct SuiteConfig {
    /// The suites to run.
    pub suites: Vec<Suite>,
    /// The number of runs of each measure. At least 1.
    pub runs: u32,
    /// The tree of the scan suite.
    pub scan_spec: FixtureSpec,
    /// The scan method of the scan suite.
    pub method: ScanMethod,
    /// The evaluations of each run of the policy suite.
    pub evaluations: u32,
    /// The writes of each run of the journal suite. At most 256, the bound
    /// of open requests of the queue.
    pub journal_writes: u32,
    /// The entries below the removed directory of the removal suite.
    pub removal_entries: u32,
    /// The directory below which each suite makes its own directory.
    pub parent: PathBuf,
    /// The injected slow path, when there is one.
    pub slow: Option<SlowPath>,
}

impl SuiteConfig {
    /// The workload of `docs/VALIDATION.md` section 10: the default fixture,
    /// 1,000 evaluations, 200 journal writes, a tree of 100,000 entries, and
    /// 3 runs.
    pub fn standard(parent: PathBuf) -> Self {
        Self {
            suites: Suite::ALL.to_vec(),
            runs: 3,
            scan_spec: FixtureSpec::default(),
            method: ScanMethod::Fstatat,
            evaluations: 1_000,
            journal_writes: 200,
            removal_entries: 100_000,
            parent,
            slow: None,
        }
    }

    fn delay_of(&self, measure: &str) -> Option<Duration> {
        self.slow
            .filter(|slow| slow.measure == measure)
            .map(|slow| slow.delay)
    }

    fn pause(&self, measure: &str) {
        if let Some(delay) = self.delay_of(measure) {
            thread::sleep(delay);
        }
    }
}

/// Why a suite failed.
#[derive(Debug)]
pub enum SuiteError {
    /// A file operation of the workload failed.
    Io(io::Error),
    /// A step of the workload gave an unexpected result.
    Workload(String),
}

impl std::fmt::Display for SuiteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "a file operation failed: {error}"),
            Self::Workload(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for SuiteError {}

impl From<io::Error> for SuiteError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn workload(message: impl Into<String>) -> SuiteError {
    SuiteError::Workload(message.into())
}

/// The report of a run.
#[derive(Debug, Clone, Serialize)]
pub struct SuiteReport {
    /// The suites that ran.
    pub suites: Vec<Suite>,
    /// The number of runs of each measure.
    pub runs: u32,
    /// The scan method of the scan suite.
    pub method: ScanMethod,
    /// The tree of the scan suite, when it ran.
    pub scan_fixture: Option<FixtureSummary>,
    /// The entries below the removed directory, when the removal suite ran.
    pub removal_entries: Option<u32>,
    /// The injected slow path, as `MEASURE:NANOSECONDS`, when there is one.
    pub slow_path: Option<String>,
    /// Each measure against its budget.
    pub measures: Vec<MeasureReport>,
    /// Whether each measure has a budget and is within it.
    pub within_budgets: bool,
}

/// Runs the suites of `config` and checks each measure against `budgets`.
///
/// # Errors
///
/// Returns a [`SuiteError`] when a workload cannot be made or gives an
/// unexpected result.
pub fn run_suites(config: &SuiteConfig, budgets: &Budgets) -> Result<SuiteReport, SuiteError> {
    let runs: u32 = config.runs.max(1);
    let mut values: Vec<(&'static str, Vec<u64>)> = Vec::new();
    let mut scan_fixture: Option<FixtureSummary> = None;
    for suite in &config.suites {
        match suite {
            Suite::Scan => {
                let fixture: Fixture = Fixture::generate(&config.scan_spec, &config.parent)?;
                scan_fixture = Some(fixture.summary().clone());
                let mut throughput: Vec<u64> = Vec::new();
                let mut footprint: Vec<u64> = Vec::new();
                let mut latency: Vec<u64> = Vec::new();
                for _ in 0..runs {
                    let (rate, peak) = scan_throughput(config, fixture.root())?;
                    throughput.push(rate);
                    if let Some(peak) = peak {
                        footprint.push(peak);
                    }
                    latency.push(scan_cancel_latency(config, fixture.root())?);
                }
                values.push((SCAN_THROUGHPUT, throughput));
                values.push((SCAN_PEAK_FOOTPRINT, footprint));
                values.push((SCAN_CANCEL_LATENCY, latency));
            }
            Suite::Policy => {
                let measured: Vec<u64> = (0..runs)
                    .map(|_| policy_evaluation(config))
                    .collect::<Result<_, _>>()?;
                values.push((POLICY_EVALUATION, measured));
            }
            Suite::Journal => {
                let measured: Vec<u64> = (0..runs)
                    .map(|_| journal_writes(config))
                    .collect::<Result<_, _>>()?;
                values.push((JOURNAL_WRITE, measured));
            }
            Suite::Removal => {
                let measured: Vec<u64> = (0..runs)
                    .map(|_| executor_removal(config))
                    .collect::<Result<_, _>>()?;
                values.push((EXECUTOR_REMOVAL, measured));
            }
        }
    }
    let measures: Vec<MeasureReport> = MEASURES
        .iter()
        .filter_map(|(measure, unit, bound)| {
            let found: Vec<u64> = values
                .iter()
                .find(|(name, _)| name == measure)
                .map(|(_, values)| values.clone())?;
            MeasureReport::check(measure, unit, *bound, found, budgets)
        })
        .collect();
    let within_budgets: bool = measures
        .iter()
        .all(|report| report.verdict == crate::budget::Verdict::WithinBudget);
    Ok(SuiteReport {
        suites: config.suites.clone(),
        runs,
        method: config.method,
        scan_fixture,
        removal_entries: config
            .suites
            .contains(&Suite::Removal)
            .then_some(config.removal_entries),
        slow_path: config
            .slow
            .map(|slow| format!("{}:{}", slow.measure, slow.delay.as_nanos())),
        measures,
        within_budgets,
    })
}

fn nanoseconds(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
}

/// The physical footprint of this process now, and the largest physical
/// footprint since the previous read (`ri_phys_footprint` and
/// `ri_interval_max_phys_footprint` of `proc_pid_rusage`). A read by the
/// process itself starts a new interval.
#[cfg(target_os = "macos")]
fn footprint() -> Option<(u64, u64)> {
    let mut info: std::mem::MaybeUninit<libc::rusage_info_v4> = std::mem::MaybeUninit::zeroed();
    // SAFETY: `getpid` has no precondition.
    let pid: libc::pid_t = unsafe { libc::getpid() };
    // SAFETY: `info` is valid for a write of one `rusage_info_v4`, which is
    // the structure of the flavor `RUSAGE_INFO_V4`, and the call keeps no
    // pointer after it returns.
    let status: libc::c_int =
        unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, info.as_mut_ptr().cast()) };
    if status != 0 {
        return None;
    }
    // SAFETY: the buffer was made with `zeroed`, each field is an integer,
    // and the successful call wrote the structure.
    let info: libc::rusage_info_v4 = unsafe { info.assume_init() };
    Some((info.ri_phys_footprint, info.ri_interval_max_phys_footprint))
}

#[cfg(not(target_os = "macos"))]
fn footprint() -> Option<(u64, u64)> {
    None
}

/// One scan of the tree: the counted names for each second, and the peak
/// footprint above the footprint before the scan.
fn scan_throughput(config: &SuiteConfig, root: &Path) -> Result<(u64, Option<u64>), SuiteError> {
    let request: ScanRequest = bench_request(root).map_err(|error| workload(error.to_string()))?;
    let before: Option<(u64, u64)> = footprint();
    let started: Instant = Instant::now();
    config.pause(SCAN_THROUGHPUT);
    let result = run_method(
        config.method,
        &request,
        &CancellationToken::new(),
        &mut NoObserver,
    )
    .map_err(|error| workload(format!("the scan did not start: {error}")))?;
    let elapsed: Duration = started.elapsed();
    let after: Option<(u64, u64)> = footprint();
    let names: u128 = u128::from(result.entries_examined.get());
    let rate: u64 =
        u64::try_from(names * 1_000_000_000 / elapsed.as_nanos().max(1)).unwrap_or(u64::MAX);
    let peak: Option<u64> = match (before, after) {
        (Some((baseline, _)), Some((_, peak))) => Some(peak.saturating_sub(baseline)),
        _ => None,
    };
    Ok((rate, peak))
}

/// Counts the names that a scan listed, for another thread. With a slow
/// path, the first directory that the scan leaves after the cancel waits
/// for the delay, in the interval that the measure times.
struct ListedNames<'a> {
    listed: &'a AtomicU64,
    cancel: &'a CancellationToken,
    slow: Option<Duration>,
}

impl ScanObserver for ListedNames<'_> {
    fn entry_listed(&mut self, _path: &Path) {
        self.listed.fetch_add(1, Ordering::Relaxed);
    }

    fn entry_measured(&mut self, _entry: &EntryRecord<'_>) {}

    fn directory_finished(&mut self, _directory: &DirectoryRecord<'_>) {
        if self.cancel.is_cancelled()
            && let Some(delay) = self.slow.take()
        {
            thread::sleep(delay);
        }
    }
}

/// The time from a cancel call on this thread to the return of a scan on
/// another thread. The cancel comes when the scan has listed half of the
/// names of the tree. A scan that ends before the cancel is run again, at
/// most three times.
fn scan_cancel_latency(config: &SuiteConfig, root: &Path) -> Result<u64, SuiteError> {
    let request: ScanRequest = bench_request(root).map_err(|error| workload(error.to_string()))?;
    let full = run_method(
        config.method,
        &request,
        &CancellationToken::new(),
        &mut NoObserver,
    )
    .map_err(|error| workload(format!("the scan did not start: {error}")))?;
    let half: u64 = (full.entries_examined.get() / 2).max(1);
    for _ in 0..3 {
        let listed = AtomicU64::new(0);
        let cancel = CancellationToken::new();
        let outcome = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut observer = ListedNames {
                    listed: &listed,
                    cancel: &cancel,
                    slow: config.delay_of(SCAN_CANCEL_LATENCY),
                };
                let result = run_method(config.method, &request, &cancel, &mut observer);
                (result, Instant::now())
            });
            while listed.load(Ordering::Relaxed) < half && !worker.is_finished() {
                thread::yield_now();
            }
            let cancelled_at: Instant = Instant::now();
            cancel.cancel();
            let (result, returned_at) = worker
                .join()
                .map_err(|_| workload("the scan thread panicked"))?;
            let latency: Duration = returned_at.saturating_duration_since(cancelled_at);
            let result = result.map_err(|error| workload(format!("the scan failed: {error}")))?;
            Ok::<_, SuiteError>((result.completion, latency))
        })?;
        if outcome.0 == ScanCompletion::Cancelled {
            return Ok(nanoseconds(outcome.1));
        }
    }
    Err(workload(
        "the scan ended three times before the cancel; use a larger tree",
    ))
}

/// The configuration of the policy suite: the guards of
/// `docs/POLICY_SPEC.md` section 4 with one application budget.
const POLICY_CONFIG: &str = r#"
schema_version = 1

[agent]
profile = "balanced"
sample_interval = "60s"
pressure_sample_interval = "5s"
decision_sample_max_age = "10s"
max_qualifying_sample_gap = "10s"
plan_ttl = "30s"

[disk_guard]
enabled = true
volumes = ["startup-data"]
warn_below = "20GiB"
reclaim_below = "10GiB"
emergency_below = "2GiB"
recover_above = "25GiB"
sustain_for = "30s"
emergency_sustain_for = "5s"
recovery_stable_for = "60s"
batch_limit = "1GiB"
pass_limit = "8GiB"
incident_limit = "16GiB"
batch_item_limit = 256
pass_item_limit = 2048
incident_item_limit = 4096
max_passes_per_incident = 2
approved_rules = ["xcode.inactive-derived-data"]

[memory_guard]
enabled = true
global_trigger = "critical"
sustain_for = "15s"
grace_period = "10s"
recovery_stable_for = "60s"
max_applications_per_incident = 3
protect_foreground = true
allow_force_quit = true
eligible_groups = ["background-user-applications", "managed-jobs"]

[[memory_guard.app_budgets]]
id = "build-worker"
bundle_id = "com.example.BuildWorker"
footprint_soft = "4GiB"
footprint_stop = "6GiB"
footprint_recover = "3GiB"
over_limit_for = "30s"
cooldown = "10m"
restart = "never"
"#;

const SECOND: u64 = 1_000_000_000;

fn identifier<T, E: std::fmt::Debug>(make: impl FnOnce() -> Result<T, E>) -> Result<T, SuiteError> {
    make().map_err(|error| {
        workload(format!(
            "an identity of the workload is not valid: {error:?}"
        ))
    })
}

fn sample(seconds: u64) -> Result<Sample, SuiteError> {
    Ok(Sample {
        sample_id: identifier(|| SampleId::new(format!("s_{seconds}")))?,
        clock_domain: identifier(|| ClockDomainId::new("clock_bench"))?,
        boot_id: identifier(|| BootId::new("boot_bench"))?,
        collector_epoch: identifier(|| CollectorEpochId::new("epoch_bench"))?,
        started_monotonic_ns: MonotonicNanos::new(seconds * SECOND),
        finished_monotonic_ns: MonotonicNanos::new(seconds * SECOND),
        captured_at: WallTime::from_unix(1_800_000_000, 0)
            .map_err(|_| workload("the wall time of the workload is not valid"))?,
    })
}

fn observation<T>(
    metric_id: MetricId,
    scope: Scope,
    reading: Reading<T>,
    unit: Unit,
    kind: MetricKind,
    seconds: u64,
) -> Result<Observation<T>, SuiteError> {
    Ok(Observation {
        metric_id,
        scope,
        reading,
        unit,
        kind,
        coverage: Coverage::Complete,
        source: Source {
            adapter_id: identifier(|| AdapterId::new("adapter_bench"))?,
            adapter_revision: "1".to_owned(),
            native_api: "bench".to_owned(),
            native_field: "bench".to_owned(),
            worker_id: identifier(|| WorkerId::new("worker_bench"))?,
        },
        sample: sample(seconds)?,
    })
}

/// The snapshots of one evaluation at `seconds`: the startup data volume
/// with 50 GiB available, and normal memory pressure with swap in use.
fn policy_snapshots(seconds: u64) -> Result<(DiskSnapshot, MemorySnapshot), SuiteError> {
    let identity = VolumeIdentity {
        volume_id: identifier(|| VolumeId::new("vol_data"))?,
        mount_id: identifier(|| MountId::new("mount_data"))?,
        mount_point: identifier(|| LosslessPath::from_bytes("/System/Volumes/Data"))?,
        device: DeviceNumber::new(16_777_234),
        filesystem_type: "apfs".to_owned(),
        volume_uuid: None,
        capacity_domain: CapacityDomainMembership::Shared {
            domain_id: identifier(|| CapacityDomainId::new("domain_disk3"))?,
            domain_kind: CapacityDomainKind::ApfsContainer,
        },
    };
    let available = observation(
        metric::DISK_AVAILABLE_BYTES,
        Scope::volume(identity.volume_id.clone()),
        Reading::Available(Bytes::new(50 << 30)),
        Unit::Byte,
        MetricKind::Gauge,
        seconds,
    )?;
    let disk = DiskSnapshot {
        rule_allowances: Vec::new(),
        volumes: vec![VolumeEvidence {
            selector: VolumeSelector::new("startup-data")
                .ok_or_else(|| workload("the volume selector is not valid"))?,
            available,
            identity,
        }],
        candidates: Vec::new(),
    };
    let host = Scope {
        kind: ScopeKind::Host,
        identity_id: identifier(|| IdentityId::new("host_bench"))?,
    };
    let memory = MemorySnapshot {
        pressure: Some(observation(
            metric::MEMORY_PRESSURE,
            host.clone(),
            Reading::Available(PressureState::Normal),
            Unit::State,
            MetricKind::State,
            seconds,
        )?),
        corroborating: vec![CorroboratingEvidence::from_observation(&observation(
            metric::MEMORY_SWAP_USED_BYTES,
            host,
            Reading::Available(Bytes::new(3 << 30)),
            Unit::Byte,
            MetricKind::Gauge,
            seconds,
        )?)],
        applications: Vec::new(),
        session_processes: Vec::new(),
        inventory: Some(InventoryEvidence {
            coverage: Coverage::Complete,
            sample: sample(seconds)?,
        }),
        application_list_may_be_stale: false,
    };
    Ok((disk, memory))
}

/// The mean time of one evaluation of the two guards, with the state of
/// each evaluation as the input of the next one. The snapshots are made
/// before the timed interval.
fn policy_evaluation(config: &SuiteConfig) -> Result<u64, SuiteError> {
    let validation = parse_and_validate(POLICY_CONFIG);
    let policy: ValidatedConfig = validation
        .config()
        .cloned()
        .ok_or_else(|| workload("the configuration of the policy suite is not valid"))?;
    let evaluations: u32 = config.evaluations.max(1);
    let snapshots: Vec<(DiskSnapshot, MemorySnapshot)> = (0..evaluations)
        .map(|index| policy_snapshots(u64::from(index) * 5 + 1))
        .collect::<Result<_, _>>()?;
    let home: LosslessPath = identifier(|| LosslessPath::from_bytes("/Users/bench"))?;
    let mut disk_state = DiskGuardState::default();
    let mut memory_state = MemoryGuardState::default();
    let started: Instant = Instant::now();
    config.pause(POLICY_EVALUATION);
    for (index, (disk, memory)) in snapshots.iter().enumerate() {
        let seconds: u64 = u64::try_from(index).unwrap_or(u64::MAX) * 5 + 1;
        let clock = EvaluationClock {
            now: MonotonicNanos::new(seconds * SECOND),
            clock_domain: identifier(|| ClockDomainId::new("clock_bench"))?,
            boot_id: identifier(|| BootId::new("boot_bench"))?,
            continuity: ContinuityGeneration::new(0),
            last_discontinuity: None,
        };
        let context = EvaluationContext {
            config: &policy,
            clock: &clock,
            grants: AssumedGrants::hypothetical_all(),
            principal: Uid::new(501),
            home_directory: Some(&home),
        };
        disk_state = evaluate_disk_guard(&context, &disk_state, disk)
            .map_err(|error| workload(format!("the disk guard refused the input: {error}")))?
            .next_state;
        memory_state = evaluate_memory_guard(&context, &memory_state, memory)
            .map_err(|error| workload(format!("the memory guard refused the input: {error}")))?
            .next_state;
    }
    Ok(nanoseconds(started.elapsed()) / u64::from(evaluations))
}

/// The number of directories that suites of this process made, for a
/// unique name.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A directory that a suite made below the parent. Drop deletes it.
struct WorkDirectory {
    path: PathBuf,
}

impl WorkDirectory {
    fn new(parent: &Path, tag: &str) -> io::Result<Self> {
        // The executor needs a path with no symbolic link, and the
        // temporary directory of macOS is below the link `/var`.
        let parent: PathBuf = fs::canonicalize(parent)?;
        let path: PathBuf = parent.join(format!(
            "svalnir-bench-{tag}-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self { path })
    }
}

impl Drop for WorkDirectory {
    fn drop(&mut self) {
        // The directory and each entry below it were made by the suite.
        let _removed: io::Result<()> = fs::remove_dir_all(&self.path);
    }
}

/// The mean time of one durable write of a cancel request to the queue of
/// a new operation journal.
fn journal_writes(config: &SuiteConfig) -> Result<u64, SuiteError> {
    let directory = WorkDirectory::new(&config.parent, "journal")?;
    let mut journal: OperationJournal = OperationJournal::open(
        &directory.path.join("operations.sqlite"),
        &JournalOptions::default(),
    )
    .map_err(|error| workload(format!("the journal did not open: {error}")))?;
    let writes: u32 = config.journal_writes.clamp(1, 256);
    let requests: Vec<QueuedRequest> = (0..writes)
        .map(|index| {
            Ok(QueuedRequest {
                request_id: identifier(|| RequestId::new(format!("request_bench_{index}")))?,
                principal: principal(ClientRole::Cli),
                body: RequestBody::Cancel {
                    operation_id: identifier(|| OperationId::new(format!("operation_{index}")))?,
                },
                enqueued_at: WallTime::from_unix(1_800_000_000, 0)
                    .map_err(|_| workload("the wall time of the workload is not valid"))?,
            })
        })
        .collect::<Result<_, SuiteError>>()?;
    let started: Instant = Instant::now();
    config.pause(JOURNAL_WRITE);
    for request in &requests {
        journal
            .enqueue_request(request)
            .map_err(|error| workload(format!("a journal write failed: {error}")))?;
    }
    Ok(nanoseconds(started.elapsed()) / u64::from(writes))
}

/// A Trash backend that moves nothing. The removal suite uses a permanent
/// class, which makes no Trash request.
#[derive(Debug)]
struct NoTrash;

impl TrashBackend for NoTrash {
    fn move_to_trash(&self, _request: &TrashRequest<'_>) -> TrashReply {
        TrashReply::Failed(TrashFailure::Unsupported)
    }
}

/// Makes `directory/tree` with `entries` entries below it: folders of up to
/// 1,000 entries, each with small regular files.
fn make_removal_tree(directory: &Path, entries: u32) -> io::Result<PathBuf> {
    let tree: PathBuf = directory.join("tree");
    fs::create_dir(&tree)?;
    let mut made: u32 = 0;
    let mut folder: u32 = 0;
    while made < entries {
        let current: PathBuf = tree.join(format!("d{folder:05}"));
        fs::create_dir(&current)?;
        made += 1;
        let mut file: u32 = 0;
        while made < entries && file < 999 {
            fs::write(current.join(format!("f{file:04}")), b"svalnir")?;
            made += 1;
            file += 1;
        }
        folder += 1;
    }
    Ok(tree)
}

fn object_of(path: &Path) -> io::Result<FileObjectEvidence> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = fs::symlink_metadata(path)?;
    let device: i32 = i32::try_from(metadata.dev()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "the device number is too large")
    })?;
    Ok(FileObjectEvidence {
        device: DeviceNumber::new(device),
        inode: InodeNumber::new(metadata.ino()),
    })
}

/// The sealed request of the step that removes `tree`, below the approved
/// root `root`, with the class `DeleteSelectedFiles`.
fn removal_envelope(
    home: &LosslessPath,
    root: &ApprovedRoot,
    tree: &Path,
    entries: u32,
) -> Result<RequestEnvelope, SuiteError> {
    // SAFETY: `geteuid` has no precondition.
    let owner: Uid = Uid::new(unsafe { libc::geteuid() });
    let charge = WorkCharge::new(Bytes::new(1 << 40), EntryCount::new(u64::from(entries) + 1));
    let operation_id: OperationId = identifier(|| OperationId::new("operation_removal"))?;
    let executor_epoch: ExecutorEpochId = identifier(|| ExecutorEpochId::new("epoch_bench"))?;
    let mut file = FileBinding {
        restore: None,
        root_id: root.root_id.clone(),
        root_path: root.path.clone(),
        root_object: root.object,
        relative_entry: identifier(|| LosslessPath::from_bytes("tree"))?,
        volume_id: root.volume_id.clone(),
        mount_id: root.mount_id.clone(),
        object_type: FileObjectType::Directory,
        owner,
        object: Some(object_of(tree)?),
        rule: None,
        layout: None,
        charge,
        tree_digest: None,
        repositories: Vec::new(),
        hard_links: svalnir_core::rule::HardLinkPolicy::Refuse,
    };
    file.tree_digest = Some(
        svalnir_agent::executor::fs::tree_digest(&file, Some(home))
            .ok_or_else(|| workload("cannot measure the removal tree"))?,
    );
    let content = EnvelopeContent {
        schema_version: PLAN_SCHEMA_VERSION,
        action_class: ActionClass::DeleteSelectedFiles,
        adapter: identifier(|| AdapterId::new("svalnir.bench"))?,
        correlation: Correlation {
            plan_id: identifier(|| PlanId::new("plan_removal"))?,
            plan_digest: ContentDigest::of_bytes(b"plan"),
            operation_id: operation_id.clone(),
            step_id: identifier(|| StepId::new("step_removal"))?,
            parent_operation_id: None,
        },
        principal: Principal {
            uid: owner,
            session: None,
            role: ClientRole::Cli,
            client_name: None,
        },
        executor: ExecutorRole::User,
        authority: AuthorityBinding {
            policy_revision: identifier(|| PolicyRevisionId::new("policy_rev_bench"))?,
            action_grants: Vec::new(),
            privilege_grant: None,
        },
        trigger: Trigger::manual(),
        target: PlanTarget {
            target_id: identifier(|| TargetId::new("target_removal"))?,
            binding: TargetBinding::File(file),
        },
        evidence: EvidenceBinding {
            clock_domain: identifier(|| ClockDomainId::new("clock_bench"))?,
            boot_id: identifier(|| BootId::new("boot_bench"))?,
            executor_epoch: executor_epoch.clone(),
            observed_at: MonotonicNanos::new(1),
            valid_until: MonotonicNanos::new(2),
        },
        limits: StepLimits {
            reservation: Reservation::Work { charge },
            deadline: MonotonicNanos::new(10),
            grace: None,
            verification_window: Nanoseconds::new(1),
            escalation: Escalation::None,
        },
        leases: vec![ResourceLease {
            lease_id: identifier(|| LeaseId::new("lease_removal"))?,
            resource: LeaseResource::CleanupRoot(root.root_id.clone()),
            owner: operation_id,
            executor_epoch,
            expires_at: MonotonicNanos::new(100),
        }],
        recording: RecordingMode::Durable,
    };
    Checked::new(content).map_err(|error| workload(format!("the request is not valid: {error:?}")))
}

/// The time of the step that removes a tree of
/// [`SuiteConfig::removal_entries`] entries. The tree, the approved root,
/// and the home directory of the executor are in a directory that the
/// suite made; the step removes only the tree.
fn executor_removal(config: &SuiteConfig) -> Result<u64, SuiteError> {
    let directory = WorkDirectory::new(&config.parent, "removal")?;
    let root_path: PathBuf = directory.path.join("root");
    let home: PathBuf = directory.path.join("home");
    fs::create_dir(&root_path)?;
    fs::create_dir(&home)?;
    let entries: u32 = config.removal_entries.max(1);
    let tree: PathBuf = make_removal_tree(&root_path, entries)?;
    let root = ApprovedRoot {
        root_id: identifier(|| RootId::new("root_bench"))?,
        path: identifier(|| LosslessPath::from_path(&root_path))?,
        object: object_of(&root_path)?,
        volume_id: identifier(|| VolumeId::new("volume_bench"))?,
        mount_id: identifier(|| MountId::new("mount_bench"))?,
    };
    let roots: ApprovedRoots = ApprovedRoots::new(vec![root.clone()])
        .map_err(|error| workload(format!("the approved root is not valid: {error:?}")))?;
    let limits: ExecutorLimits = ExecutorLimits::new(32, u64::from(entries), 48)
        .map_err(|_| workload("the executor limits are not valid"))?;
    let executor: FsExecutor = FsExecutor::new(
        &FsExecutorConfig {
            home_directory: identifier(|| LosslessPath::from_path(&home))?,
            limits,
        },
        Box::new(NoTrash),
    )
    .map_err(|error| workload(format!("the executor did not start: {error}")))?;
    let envelope: RequestEnvelope = removal_envelope(
        &identifier(|| LosslessPath::from_path(&home))?,
        &root,
        &tree,
        entries,
    )?;
    let receipt = DispatchReceipt {
        consumption: DispatchConsumption::Consumed,
        durability: Durability::Durable,
    };
    let step = AdmittedStep::new(&envelope, &receipt)
        .map_err(|error| workload(format!("the step was not admitted: {error}")))?;
    let started: Instant = Instant::now();
    config.pause(EXECUTOR_REMOVAL);
    let outcome = executor
        .execute_step(&roots, step)
        .map_err(|fault| workload(format!("the executor gave no result: {fault:?}")))?;
    let elapsed: Duration = started.elapsed();
    if outcome.result.effect != TargetEffect::Removed || tree.exists() {
        return Err(workload(format!(
            "the executor did not remove the tree: {:?}",
            outcome.result.effect
        )));
    }
    Ok(nanoseconds(elapsed))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        EXECUTOR_REMOVAL, JOURNAL_WRITE, MEASURES, POLICY_EVALUATION, SCAN_CANCEL_LATENCY,
        SCAN_PEAK_FOOTPRINT, SCAN_THROUGHPUT, SlowPath, Suite, SuiteConfig, run_suites,
    };
    use crate::budget::{Bound, Budget, Budgets, Verdict};
    use crate::fixture::FixtureSpec;

    /// A small workload, so that the tests are short.
    fn small(parent: &std::path::Path) -> SuiteConfig {
        SuiteConfig {
            runs: 2,
            scan_spec: FixtureSpec {
                files: 2_000,
                files_per_folder: 20,
                clones: 4,
                symlinks: 10,
                max_file_bytes: 4 * 1024,
                ..FixtureSpec::default()
            },
            evaluations: 50,
            journal_writes: 20,
            removal_entries: 500,
            ..SuiteConfig::standard(parent.to_path_buf())
        }
    }

    /// Budgets that a debug build meets on each host: one hour, 1 TiB, and
    /// one name for each second.
    fn generous() -> Budgets {
        Budgets {
            schema_version: 1,
            budget: MEASURES
                .iter()
                .map(|(measure, unit, bound)| Budget {
                    measure: (*measure).to_owned(),
                    unit: (*unit).to_owned(),
                    bound: *bound,
                    limit: match (*bound, *unit) {
                        (Bound::Minimum, _) => 1,
                        (Bound::Maximum, "bytes") => 1 << 40,
                        (Bound::Maximum, _) => 3_600_000_000_000,
                    },
                    regression_percent: None,
                    note: String::new(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_run_reports_each_measure_with_its_budget() {
        let parent = tempfile::tempdir().unwrap();
        let report = run_suites(&small(parent.path()), &generous()).unwrap();
        let names: Vec<&str> = report.measures.iter().map(|m| m.measure).collect();
        let mut expected: Vec<&str> = vec![
            SCAN_THROUGHPUT,
            SCAN_CANCEL_LATENCY,
            POLICY_EVALUATION,
            JOURNAL_WRITE,
            EXECUTOR_REMOVAL,
        ];
        if cfg!(target_os = "macos") {
            expected.insert(1, SCAN_PEAK_FOOTPRINT);
        }
        assert_eq!(names, expected);
        for measure in &report.measures {
            assert_eq!(measure.values.len(), 2, "{measure:?}");
            assert_eq!(measure.verdict, Verdict::WithinBudget, "{measure:?}");
            assert!(measure.limit.is_some());
        }
        assert!(report.within_budgets);
        assert_eq!(report.removal_entries, Some(500));
        // Each suite deleted its directory.
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_injected_slow_path_fails_the_budget_check() {
        let parent = tempfile::tempdir().unwrap();
        let mut budgets = generous();
        for budget in &mut budgets.budget {
            if budget.measure == JOURNAL_WRITE {
                // One second for each write; the delay of the run is above
                // it.
                budget.limit = 1_000_000_000;
            }
        }
        let config = SuiteConfig {
            suites: vec![Suite::Journal, Suite::Policy],
            journal_writes: 2,
            slow: Some(SlowPath {
                measure: JOURNAL_WRITE,
                delay: Duration::from_millis(2_500),
            }),
            runs: 1,
            ..small(parent.path())
        };
        let report = run_suites(&config, &budgets).unwrap();
        let journal = report
            .measures
            .iter()
            .find(|measure| measure.measure == JOURNAL_WRITE)
            .unwrap();
        assert_eq!(journal.verdict, Verdict::OverBudget, "{journal:?}");
        assert!(journal.worst >= 1_250_000_000);
        let policy = report
            .measures
            .iter()
            .find(|measure| measure.measure == POLICY_EVALUATION)
            .unwrap();
        assert_eq!(policy.verdict, Verdict::WithinBudget);
        assert!(!report.within_budgets);
        assert_eq!(
            report.slow_path.as_deref(),
            Some("journal.write:2500000000")
        );
    }

    #[test]
    fn the_suite_names_are_stable() {
        for suite in Suite::ALL {
            assert_eq!(Suite::parse(suite.name()), Some(suite));
        }
        assert_eq!(Suite::parse("disk"), None);
    }
}
