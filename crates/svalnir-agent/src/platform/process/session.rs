//! The session marker of one process generation, on request.
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 11, "Coding-agent
//! sessions". A coding agent gives an environment variable to each process
//! that it starts. The collector reads the environment strings after the
//! arguments of the argument area of one process and compares the name of
//! each string with the marker names of the agent table
//! ([`svalnir_core::session::AGENT_TABLE`]) only. It keeps, returns, and logs
//! no other string and no value.
//!
//! The reading is evidence for a person before a stop. The inventory,
//! `processes top`, and the periodic sampling of the agent do not read it.
//!
//! # Identity
//!
//! The collector reads the identity evidence of the PID before and after
//! the query. When the evidence is not that of the requested generation at
//! both reads, the reading is unavailable with `identity_changed` (or
//! `resource_gone` for a process that exited), so a reused PID never gives
//! the markers of another process. A process of another user is
//! `permission_denied` with no query. A refused query and a cut buffer are
//! unavailable: "unknown", not "no marker".

use svalnir_core::id::SampleId;
use svalnir_core::observation::{
    Coverage, MetricId, MetricKind, Observation, Reading, Sample, Scope, Source, UnavailableReason,
    Unit,
};
use svalnir_core::process::{Pid, ProcessIdentity, ProcessStartTime, Uid};
use svalnir_core::session::{SessionMarkers, SessionProcess, SessionSnapshot, marker_names};
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::inventory::{ADAPTER_REVISION, CollectError, ProcessCollector};
use super::source::{ProcessSource, QueryFailure, RawProcessInfo};

/// The metric name of the session marker of a process.
pub const SESSION_MARKER_METRIC: &str = "process.session_marker";

const SESSION_MARKER_API: &str = "sysctl(CTL_KERN, KERN_PROCARGS2)";
const SESSION_MARKER_FIELD: &str = "names of the environment strings after the arguments";

/// The reason the evidence of the PID is not that of the generation, or
/// `None` when it is.
fn generation_mismatch(
    pid: Pid,
    start_time: ProcessStartTime,
    uid: Uid,
    info: Result<RawProcessInfo, QueryFailure>,
) -> Option<UnavailableReason> {
    match info {
        Ok(info) if info.zombie => Some(UnavailableReason::ResourceGone),
        Ok(info)
            if info.pid == pid && info.start_time == start_time && info.effective_uid == uid =>
        {
            None
        }
        Ok(_) => Some(UnavailableReason::IdentityChanged),
        Err(QueryFailure::Gone) => Some(UnavailableReason::ResourceGone),
        Err(failure) => Some(failure.reason()),
    }
}

/// The session markers of the process generation with `pid`, `start_time`,
/// and the owner `uid`.
///
/// A process of a user other than the effective user of `source` is
/// `permission_denied` with no query. The identity evidence is read before
/// and after the query; a different generation gives no markers.
pub fn read_session_markers<S: ProcessSource>(
    source: &S,
    pid: Pid,
    start_time: ProcessStartTime,
    uid: Uid,
) -> Reading<SessionMarkers> {
    if uid != source.effective_uid() {
        return Reading::Unavailable(UnavailableReason::PermissionDenied);
    }
    if let Some(reason) = generation_mismatch(pid, start_time, uid, source.process_info(pid)) {
        return Reading::Unavailable(reason);
    }
    let names: Vec<&'static str> = marker_names();
    let found: Result<Vec<&'static str>, QueryFailure> = source.environment_names(pid, &names);
    // The PID can name another process after the query. Then the names can
    // be of that process, so none is reported.
    if let Some(reason) = generation_mismatch(pid, start_time, uid, source.process_info(pid)) {
        return Reading::Unavailable(reason);
    }
    match found {
        Ok(found) => Reading::Available(SessionMarkers::from_names(found)),
        Err(failure) => Reading::Unavailable(failure.reason()),
    }
}

impl<S: ProcessSource> ProcessCollector<S> {
    /// Collects the session markers of one process generation.
    ///
    /// The call reads data only. A failed or refused query gives an
    /// unavailable value with its reason, never an empty one.
    ///
    /// # Errors
    ///
    /// Returns a [`CollectError`] when a clock gives no value or a fixed
    /// identity is not valid, so no sample can be recorded.
    pub fn collect_session_markers(
        &self,
        identity: &ProcessIdentity,
    ) -> Result<Observation<SessionMarkers>, CollectError> {
        let source: &S = self.source();
        let started: MonotonicNanos = source.monotonic_now().map_err(CollectError::Clock)?;
        let reading: Reading<SessionMarkers> =
            read_session_markers(source, identity.pid, identity.start_time, identity.uid);
        let finished: MonotonicNanos = source.monotonic_now().map_err(CollectError::Clock)?;
        let captured_at: WallTime = source.wall_now().map_err(CollectError::Clock)?;
        Ok(Observation {
            metric_id: MetricId::new(SESSION_MARKER_METRIC)?,
            scope: Scope::process(identity.generation_id.clone()),
            reading,
            unit: Unit::State,
            kind: MetricKind::State,
            coverage: Coverage::Complete,
            source: Source {
                adapter_id: self.adapter_id().clone(),
                adapter_revision: ADAPTER_REVISION.to_owned(),
                native_api: SESSION_MARKER_API.to_owned(),
                native_field: SESSION_MARKER_FIELD.to_owned(),
                worker_id: self.context().worker_id.clone(),
            },
            sample: Sample {
                sample_id: SampleId::new(format!("sm-{}-{}", started.get(), identity.pid.get()))?,
                clock_domain: self.clock_domain().clone(),
                boot_id: self.context().boot_id.clone(),
                collector_epoch: self.context().collector_epoch.clone(),
                started_monotonic_ns: started,
                finished_monotonic_ns: finished.max(started),
                captured_at,
            },
        })
    }
}

/// One snapshot of the processes of the effective user of `source`, with
/// the parent process ID, the start time, the executable path, and the
/// marker reading of each, for [`svalnir_core::session::attribute_sessions`].
///
/// The snapshot reads data only. A process that exited is not in it. The
/// snapshot is not complete when the process list fails, or when the
/// identity of a process of the user, or of a process whose owner is not
/// known, cannot be read.
pub fn session_snapshot<S: ProcessSource>(source: &S) -> SessionSnapshot {
    let principal: Uid = source.effective_uid();
    let Ok(pids) = source.list_pids() else {
        return SessionSnapshot {
            principal,
            processes: Vec::new(),
            launchd_markers: Reading::Unavailable(UnavailableReason::NotCollected),
            complete: false,
        };
    };
    let mut processes: Vec<SessionProcess> = Vec::new();
    let mut complete: bool = true;
    for pid in pids {
        let info: RawProcessInfo = match source.process_info(pid) {
            Ok(info) => info,
            Err(QueryFailure::Gone) => continue,
            Err(_) => {
                // The system answers the owner query also for many
                // processes whose identity query it denies.
                let other_user: bool = source
                    .process_owner(pid)
                    .is_ok_and(|(effective, _)| effective != principal);
                if !other_user {
                    complete = false;
                }
                continue;
            }
        };
        if info.zombie || info.effective_uid != principal {
            continue;
        }
        processes.push(SessionProcess {
            pid,
            start_time: Some(info.start_time),
            parent_pid: info.parent_pid,
            uid: info.effective_uid,
            executable: source.executable_path(pid).ok(),
            markers: read_session_markers(source, pid, info.start_time, info.effective_uid),
        });
    }
    SessionSnapshot {
        principal,
        processes,
        launchd_markers: launchd_domain_markers(source),
        complete,
    }
}

/// The marker reading of the environment of the launchd domain of the user:
/// the marker names that `launchd` gives to each process that it starts. A
/// failed query is unavailable, not "no marker".
pub fn launchd_domain_markers<S: ProcessSource>(source: &S) -> Reading<SessionMarkers> {
    let names: Vec<&'static str> = marker_names();
    match source.launchd_environment_names(&names) {
        Ok(present) => Reading::Available(SessionMarkers::from_names(present)),
        Err(failure) => Reading::Unavailable(failure.reason()),
    }
}
