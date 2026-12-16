//! The stop of a leftover of a closed coding-agent session with live
//! processes: the check of the session facts immediately before the
//! signal (`docs/ACTION_CONTRACTS.md` section 8).
//!
//! Each test starts its own children: the test binary, started again as in
//! `children.rs`, with the marker `GEMINI_CLI` in its environment. The
//! executor reads the host through a source that lists only the processes
//! of the test, so the agents of the host are not in its session snapshot:
//! the parent of a child (this test process) is not in the list, so the
//! child is detached, and with no agent in the list it is a leftover. The
//! executor signals only the planned child.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::time::{Duration, Instant};

use svalnir_core::action::{
    ActionClass, Checked, ClientRole, DispatchReceipt, EnvelopeContent, Escalation, ProcessBinding,
    RequestEnvelope, Reservation, TargetBinding, TargetEffect, TargetResult, Trigger, TriggerClass,
};
use svalnir_core::authority::{ActionGrantRef, Generation};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{ActionGrantId, DecisionId, IncidentId};
use svalnir_core::observation::UnavailableReason;
use svalnir_core::policy::ProtectionFact;
use svalnir_core::process::{Pid, ProcessAssociation, ProcessIdentity, Uid};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::session::{SessionAttribution, SessionFacts, SessionMarkers};
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::super::{
    DarwinProcessControl, ExecutorConfig, ProcessExecutor, SourceClock, StepInput, StepReport,
    StepRun, code,
};
use super::children::{CHILD_TEST, ChildGuard, child_command, identity};
use super::fake::{content, context, receipt};
use crate::platform::process::{
    DarwinProcessSource, ProcessSource, QueryFailure, RawProcessInfo, RawUsage, RunningApplication,
    Timebase,
};

/// The host, with only the listed processes in the process list, a
/// different executable path for some of them, and a refused environment
/// query for others. Each other query reads the host.
#[derive(Clone, Default)]
struct ListedSource {
    pids: Vec<Pid>,
    paths: BTreeMap<Pid, LosslessPath>,
    refused_environment: BTreeSet<Pid>,
}

impl ProcessSource for ListedSource {
    fn effective_uid(&self) -> Uid {
        DarwinProcessSource::new().effective_uid()
    }

    fn list_pids(&self) -> Result<Vec<Pid>, QueryFailure> {
        Ok(self.pids.clone())
    }

    fn process_info(&self, pid: Pid) -> Result<RawProcessInfo, QueryFailure> {
        DarwinProcessSource::new().process_info(pid)
    }

    fn executable_path(&self, pid: Pid) -> Result<LosslessPath, QueryFailure> {
        match self.paths.get(&pid) {
            Some(path) => Ok(path.clone()),
            None => DarwinProcessSource::new().executable_path(pid),
        }
    }

    fn file_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        DarwinProcessSource::new().file_evidence(path)
    }

    fn usage(&self, pid: Pid) -> Result<RawUsage, QueryFailure> {
        DarwinProcessSource::new().usage(pid)
    }

    fn responsible_pid(&self, pid: Pid) -> Result<Pid, QueryFailure> {
        DarwinProcessSource::new().responsible_pid(pid)
    }

    fn application_list_current(&self) -> bool {
        DarwinProcessSource::new().application_list_current()
    }

    fn running_applications(&self) -> Result<Vec<RunningApplication>, QueryFailure> {
        Ok(Vec::new())
    }

    fn timebase(&self) -> Result<Timebase, QueryFailure> {
        DarwinProcessSource::new().timebase()
    }

    fn monotonic_now(&self) -> Result<MonotonicNanos, QueryFailure> {
        DarwinProcessSource::new().monotonic_now()
    }

    fn sleep_time(&self) -> Result<Nanoseconds, UnavailableReason> {
        DarwinProcessSource::new().sleep_time()
    }

    fn wall_now(&self) -> Result<WallTime, QueryFailure> {
        DarwinProcessSource::new().wall_now()
    }

    fn process_owner(&self, pid: Pid) -> Result<(Uid, Uid), QueryFailure> {
        DarwinProcessSource::new().process_owner(pid)
    }

    fn environment_names(
        &self,
        pid: Pid,
        names: &[&'static str],
    ) -> Result<Vec<&'static str>, QueryFailure> {
        if self.refused_environment.contains(&pid) {
            return Err(QueryFailure::PermissionDenied);
        }
        DarwinProcessSource::new().environment_names(pid, names)
    }
}

type Executor =
    ProcessExecutor<ListedSource, DarwinProcessControl, SourceClock<DarwinProcessSource>>;

fn executor(source: ListedSource) -> Executor {
    ProcessExecutor::new(
        source,
        DarwinProcessControl::new(),
        SourceClock(DarwinProcessSource::new()),
        context(),
        ExecutorConfig::default(),
    )
}

/// Starts a child with the marker of Gemini CLI, or with none.
fn spawn(marker: bool) -> ChildGuard {
    let program = std::env::current_exe().unwrap();
    let mut command: Command = child_command(&program);
    // The test process can run in a session of a coding agent: the child
    // gets only the marker of the test.
    for name in svalnir_core::session::marker_names() {
        command.env_remove(name);
    }
    if marker {
        command.env("GEMINI_CLI", "1");
    }
    ChildGuard(
        command
            .args(["--ignored", "--exact", CHILD_TEST])
            .spawn()
            .unwrap(),
    )
}

fn leftover_facts() -> SessionFacts {
    SessionFacts {
        idle: None,
        markers: SessionMarkers::from_names(["GEMINI_CLI"]),
        attribution: SessionAttribution::Detached,
        leftover: true,
    }
}

/// The envelope of the graceful step of a process target with the sealed
/// facts of a leftover, on the clock of this host.
fn envelope(planned: ProcessIdentity) -> RequestEnvelope {
    Checked::new(envelope_content(planned, leftover_facts())).unwrap()
}

fn envelope_content(mut planned: ProcessIdentity, facts: SessionFacts) -> EnvelopeContent {
    let source: DarwinProcessSource = DarwinProcessSource::new();
    let now: MonotonicNanos = source.monotonic_now().unwrap();
    let later: MonotonicNanos = now.checked_add(Nanoseconds::new(60_000_000_000)).unwrap();
    let mut content: EnvelopeContent = content(
        ActionClass::RequestApplicationExit,
        Escalation::None,
        vec![planned.clone()],
        planned.uid.get(),
    );
    content.evidence.observed_at = now;
    content.evidence.valid_until = later;
    content.limits.deadline = later;
    content.limits.verification_window = Nanoseconds::new(10_000_000_000);
    content.leases[0].expires_at = later;
    planned.association = ProcessAssociation::Unattributed;
    content.target.binding = TargetBinding::Process(ProcessBinding {
        process: planned,
        session: Some(facts),
    });
    content
}

fn idle_session_envelope(planned: ProcessIdentity) -> RequestEnvelope {
    let facts = SessionFacts {
        idle: Some(svalnir_core::session::IdleSessionEvidence {
            agent: svalnir_core::session::ProcessKey {
                pid: Pid::new(9021).unwrap(),
                start_time: svalnir_core::process::ProcessStartTime::new(1),
            },
            kind: svalnir_core::session::AgentKind::GeminiCli,
            session_digest: svalnir_core::digest::ContentDigest::of_bytes(b"session"),
            since: WallTime::from_unix(10, 0).unwrap(),
            observed_at: WallTime::from_unix(5000, 0).unwrap(),
        }),
        markers: SessionMarkers::from_names(["GEMINI_CLI"]),
        attribution: SessionAttribution::Attached,
        leftover: false,
    };
    let mut content: EnvelopeContent = envelope_content(planned, facts);
    let incident: IncidentId = IncidentId::new("incident_1").unwrap();
    content.trigger = Trigger {
        class: TriggerClass::GlobalCriticalMemory,
        incident_id: Some(incident.clone()),
        decision_id: Some(DecisionId::new("decision_1").unwrap()),
        budget_generation: Some(Generation::new(1)),
    };
    content.principal.role = ClientRole::Agent;
    content.authority.action_grants = vec![ActionGrantRef {
        grant_id: ActionGrantId::new("grant_1").unwrap(),
        generation: Generation::new(1),
    }];
    content.limits.reservation = Reservation::ApplicationSlot {
        incident_id: Some(incident),
    };
    Checked::new(content).unwrap()
}

fn run_to_end(executor: &Executor, mut run: StepRun) -> StepReport {
    let limit: Instant = Instant::now() + Duration::from_secs(30);
    loop {
        match run {
            StepRun::Finished(report) => return report,
            StepRun::Observing(observation) => {
                assert!(Instant::now() < limit, "the step did not finish");
                std::thread::sleep(Duration::from_millis(20));
                run = observation.poll(executor, None).unwrap();
            }
        }
    }
}

fn begin(executor: &Executor, envelope: &RequestEnvelope) -> StepReport {
    let receipt: DispatchReceipt = receipt();
    let input = StepInput {
        envelope,
        receipt: &receipt,
        protection: ProtectionFact::NotProtected,
        graceful: None,
        stop: None,
    };
    let run: StepRun = executor.begin(input).unwrap();
    run_to_end(executor, run)
}

fn is_running(child: &ChildGuard) -> bool {
    DarwinProcessSource::new()
        .process_info(child.pid())
        .is_ok_and(|info| !info.zombie)
}

#[test]
fn a_leftover_whose_facts_hold_gets_the_signal_and_its_exit_is_verified() {
    let mut child: ChildGuard = spawn(true);
    let planned: ProcessIdentity = identity(DarwinProcessSource::new(), child.pid());
    let source = ListedSource {
        pids: vec![child.pid()],
        ..ListedSource::default()
    };
    let executor: Executor = executor(source);
    let report: StepReport = begin(&executor, &envelope(planned));
    let result: &TargetResult = &report.members[0].result;
    assert_eq!(result.effect, TargetEffect::ExitVerified, "{result:?}");
    assert_eq!(child.0.wait().unwrap().code(), None);
}

#[test]
fn a_leftover_of_a_session_that_opened_again_gets_no_signal() {
    let child: ChildGuard = spawn(true);
    // A second child of the test that the source shows as a live agent of
    // the kind: the session of the kind can be open again.
    let agent: ChildGuard = spawn(false);
    let planned: ProcessIdentity = identity(DarwinProcessSource::new(), child.pid());
    let mut paths: BTreeMap<Pid, LosslessPath> = BTreeMap::new();
    paths.insert(
        agent.pid(),
        LosslessPath::from_bytes("/opt/homebrew/bin/gemini").unwrap(),
    );
    let source = ListedSource {
        pids: vec![child.pid(), agent.pid()],
        paths,
        ..ListedSource::default()
    };
    let executor: Executor = executor(source);
    let report: StepReport = begin(&executor, &envelope(planned));
    let result: &TargetResult = &report.members[0].result;
    assert_eq!(result.effect, TargetEffect::Skipped, "{result:?}");
    assert_eq!(
        result.failure.as_ref().map(|error| error.code.as_str()),
        Some(code::SESSION_CHANGED)
    );
    assert!(is_running(&child), "the executor signaled the child");
}

#[test]
fn a_process_of_an_idle_session_that_is_detached_now_gets_no_signal() {
    let child: ChildGuard = spawn(true);
    let planned: ProcessIdentity = identity(DarwinProcessSource::new(), child.pid());
    let source = ListedSource {
        pids: vec![child.pid()],
        ..ListedSource::default()
    };
    let executor: Executor = executor(source);
    let report: StepReport = begin(&executor, &idle_session_envelope(planned));
    let result: &TargetResult = &report.members[0].result;
    assert_eq!(result.effect, TargetEffect::Skipped, "{result:?}");
    assert_eq!(
        result.failure.as_ref().map(|error| error.code.as_str()),
        Some(code::SESSION_CHANGED)
    );
    assert!(is_running(&child), "the executor signaled the child");
}

#[test]
fn a_leftover_whose_marker_is_not_known_gets_no_signal() {
    let child: ChildGuard = spawn(true);
    let planned: ProcessIdentity = identity(DarwinProcessSource::new(), child.pid());
    let source = ListedSource {
        pids: vec![child.pid()],
        refused_environment: BTreeSet::from([child.pid()]),
        ..ListedSource::default()
    };
    let executor: Executor = executor(source);
    let report: StepReport = begin(&executor, &envelope(planned));
    let result: &TargetResult = &report.members[0].result;
    assert_eq!(result.effect, TargetEffect::Skipped, "{result:?}");
    assert_eq!(
        result.failure.as_ref().map(|error| error.code.as_str()),
        Some(code::SESSION_FACT_UNKNOWN)
    );
    assert!(is_running(&child), "the executor signaled the child");
}

#[test]
fn a_process_that_lost_its_marker_gets_no_signal() {
    // A child with no marker: the sealed markers are not those of the
    // process now.
    let child: ChildGuard = spawn(false);
    let planned: ProcessIdentity = identity(DarwinProcessSource::new(), child.pid());
    let source = ListedSource {
        pids: vec![child.pid()],
        ..ListedSource::default()
    };
    let executor: Executor = executor(source);
    let report: StepReport = begin(&executor, &envelope(planned));
    let result: &TargetResult = &report.members[0].result;
    assert_eq!(result.effect, TargetEffect::Skipped, "{result:?}");
    assert!(is_running(&child), "the executor signaled the child");
}
