//! A Darwin process source with a job membership that a test gives, for
//! the tests that stop a disposable child as the member of a job instance.
//! Only a test build, or a build with the feature `test-support`, has it.
//!
//! macOS has no public interface that gives the job of a process, so the
//! Darwin source has no job reading. This source reads the host for each
//! query and gives the job label of the table of the test. A test changes
//! the table to make a child leave its job.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::observation::UnavailableReason;
use svalnir_core::process::{Pid, Uid};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::{
    DarwinProcessSource, ProcessSource, QueryFailure, RawArguments, RawListeningSockets, RawPaths,
    RawProcessInfo, RawUsage, RawVnode, RunningApplication, Timebase,
};

/// The Darwin source with the job table of a test.
#[derive(Debug, Clone, Default)]
pub struct JobFixtureSource {
    host: DarwinProcessSource,
    jobs: Arc<Mutex<BTreeMap<i32, String>>>,
    /// The job of each process that the table does not name. `None`: such
    /// a process is in no job.
    every: Option<String>,
}

impl JobFixtureSource {
    /// A source in which the process `pid` is in the job `label`.
    pub fn with_job(pid: Pid, label: &str) -> Self {
        let source = Self::default();
        source.set_job(pid, Some(label));
        source
    }

    /// A source in which each running process is in the job `label`, for a
    /// test whose candidates are only its own children.
    pub fn each_process_in(label: &str) -> Self {
        Self {
            every: Some(label.to_owned()),
            ..Self::default()
        }
    }

    /// Puts the process `pid` in the job `label`, or in no job.
    pub fn set_job(&self, pid: Pid, label: Option<&str>) {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        match label {
            Some(label) => jobs.insert(pid.get(), label.to_owned()),
            None => jobs.remove(&pid.get()),
        };
    }
}

impl ProcessSource for JobFixtureSource {
    fn effective_uid(&self) -> Uid {
        self.host.effective_uid()
    }

    fn list_pids(&self) -> Result<Vec<Pid>, QueryFailure> {
        self.host.list_pids()
    }

    fn process_info(&self, pid: Pid) -> Result<RawProcessInfo, QueryFailure> {
        self.host.process_info(pid)
    }

    fn executable_path(&self, pid: Pid) -> Result<LosslessPath, QueryFailure> {
        self.host.executable_path(pid)
    }

    fn file_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        self.host.file_evidence(path)
    }

    fn link_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        self.host.link_evidence(path)
    }

    fn root_entries(&self, max: usize) -> Result<Vec<Vec<u8>>, QueryFailure> {
        self.host.root_entries(max)
    }

    fn usage(&self, pid: Pid) -> Result<RawUsage, QueryFailure> {
        self.host.usage(pid)
    }

    fn responsible_pid(&self, pid: Pid) -> Result<Pid, QueryFailure> {
        self.host.responsible_pid(pid)
    }

    fn job_label(&self, pid: Pid) -> Result<Option<String>, QueryFailure> {
        // The host reading of the process comes first, so that a process
        // that exited has no job.
        self.host.process_info(pid)?;
        Ok(self
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pid.get())
            .cloned()
            .or_else(|| self.every.clone()))
    }

    fn application_list_current(&self) -> bool {
        self.host.application_list_current()
    }

    fn running_applications(&self) -> Result<Vec<RunningApplication>, QueryFailure> {
        self.host.running_applications()
    }

    fn timebase(&self) -> Result<Timebase, QueryFailure> {
        self.host.timebase()
    }

    fn monotonic_now(&self) -> Result<MonotonicNanos, QueryFailure> {
        self.host.monotonic_now()
    }

    fn sleep_time(&self) -> Result<Nanoseconds, UnavailableReason> {
        self.host.sleep_time()
    }

    fn wall_now(&self) -> Result<WallTime, QueryFailure> {
        self.host.wall_now()
    }

    fn working_directory(&self, pid: Pid) -> Result<LosslessPath, QueryFailure> {
        self.host.working_directory(pid)
    }

    fn listening_tcp_sockets(
        &self,
        pid: Pid,
        max_descriptors: usize,
    ) -> Result<RawListeningSockets, QueryFailure> {
        self.host.listening_tcp_sockets(pid, max_descriptors)
    }

    fn process_owner(&self, pid: Pid) -> Result<(Uid, Uid), QueryFailure> {
        self.host.process_owner(pid)
    }

    fn working_directory_vnode(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        self.host.working_directory_vnode(pid)
    }

    fn open_file_paths(&self, pid: Pid, max_descriptors: usize) -> Result<RawPaths, QueryFailure> {
        self.host.open_file_paths(pid, max_descriptors)
    }

    fn mapped_file_paths(&self, pid: Pid, max_regions: usize) -> Result<RawPaths, QueryFailure> {
        self.host.mapped_file_paths(pid, max_regions)
    }

    fn text_image(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        self.host.text_image(pid)
    }

    fn arguments(&self, pid: Pid, max_bytes: usize) -> Result<RawArguments, QueryFailure> {
        self.host.arguments(pid, max_bytes)
    }

    fn apple_platform_code(&self, pid: Pid) -> Result<bool, QueryFailure> {
        self.host.apple_platform_code(pid)
    }

    fn environment_names(
        &self,
        pid: Pid,
        names: &[&'static str],
    ) -> Result<Vec<&'static str>, QueryFailure> {
        self.host.environment_names(pid, names)
    }

    fn launchd_environment_names(
        &self,
        names: &[&'static str],
    ) -> Result<Vec<&'static str>, QueryFailure> {
        self.host.launchd_environment_names(names)
    }
}
