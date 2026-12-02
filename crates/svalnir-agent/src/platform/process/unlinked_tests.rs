//! An executable whose file was removed after its process started
//! (defect D-20 of host run 5, owner decision of 2026-12-01): the use check
//! and the producer evidence compare it by its text image.
//!
//! The children are copies of this test binary in a temporary directory,
//! started again with one ignored test as their body. The source of the
//! test lists only those children, so no other process of the host is
//! examined, and no test signals a process that it did not start.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::observation::UnavailableReason;
use svalnir_core::process::{Pid, Uid};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::DarwinProcessSource;
use super::source::{
    ProcessSource, QueryFailure, RawArguments, RawPaths, RawProcessInfo, RawUsage, RawVnode,
    RunningApplication, Timebase,
};
use super::uses::{NO_CURRENT_NAME, PathUseKind, UseLimits, collect_path_uses};
use crate::rules::ProducerProcesses;
use crate::rules::xcode_evidence;

/// The variable that makes [`child_entry`] wait.
const CHILD_VARIABLE: &str = "SVALNIR_TEST_UNLINKED_CHILD";

/// The environment variable with the path of the file that a child makes
/// when its body runs.
const READY_VARIABLE: &str = "SVALNIR_TEST_UNLINKED_READY";

/// The longest wait for a child to start. A child can take seconds to
/// start on a host with a high load; a child that starts ends the wait.
const START_WAIT: Duration = Duration::from_secs(30);

/// The full name of [`child_entry`] for the test harness.
const CHILD_TEST: &str = "platform::process::unlinked_tests::child_entry";

/// The longest life of a child, so that a child that a failed test leaves
/// does not stay.
const CHILD_LIFE: Duration = Duration::from_secs(60);

/// The body of a child process. Without the variable, which only the
/// tests of this file set, it does nothing.
#[test]
#[ignore = "the entry of a child process that the tests of this file start"]
fn child_entry() {
    if std::env::var_os(CHILD_VARIABLE).is_none() {
        return;
    }
    // The child ends when its life ends or when the test process that
    // started it does not exist.
    let parent: u32 = std::os::unix::process::parent_id();
    let end: Instant = Instant::now() + CHILD_LIFE;
    if let Some(ready) = std::env::var_os(READY_VARIABLE) {
        std::fs::write(ready, b"").unwrap();
    }
    while Instant::now() < end && std::os::unix::process::parent_id() == parent {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A child that the test started. Drop stops and collects it.
struct ChildGuard(Child);

impl ChildGuard {
    fn pid(&self) -> Pid {
        Pid::new(i32::try_from(self.0.id()).unwrap()).unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // `Child::kill` addresses only the child of this value.
        if let Err(error) = self.0.kill() {
            eprintln!("the child was not killed: {error}");
        }
        if let Err(error) = self.0.wait() {
            eprintln!("the child was not collected: {error}");
        }
    }
}

/// Starts `program`, a copy of this test binary, and waits until the child
/// runs it and its body runs.
///
/// The wait for the body is necessary: the system stops a child with
/// `SIGKILL` when the last name of its executable is removed while the
/// child still starts. On a host with a high load, the start takes longer
/// than the time from the `exec` to the removal in a test.
fn start(source: DarwinProcessSource, program: &Path) -> ChildGuard {
    let ready: PathBuf = program.with_extension("ready");
    let child: Child = Command::new(program)
        .args(["--ignored", "--exact", CHILD_TEST])
        .env(CHILD_VARIABLE, "1")
        .env(READY_VARIABLE, &ready)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard: ChildGuard = ChildGuard(child);
    let limit: Instant = Instant::now() + START_WAIT;
    loop {
        let running: bool = source
            .executable_path(guard.pid())
            .is_ok_and(|path| path.to_path_buf() == program);
        if running && ready.exists() {
            return guard;
        }
        assert!(Instant::now() < limit, "the child did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The native source with a process list of the children of the test only.
struct Only {
    native: DarwinProcessSource,
    pids: Vec<Pid>,
}

impl ProcessSource for Only {
    fn effective_uid(&self) -> Uid {
        self.native.effective_uid()
    }

    fn list_pids(&self) -> Result<Vec<Pid>, QueryFailure> {
        Ok(self.pids.clone())
    }

    fn process_info(&self, pid: Pid) -> Result<RawProcessInfo, QueryFailure> {
        self.native.process_info(pid)
    }

    fn executable_path(&self, pid: Pid) -> Result<LosslessPath, QueryFailure> {
        self.native.executable_path(pid)
    }

    fn file_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        self.native.file_evidence(path)
    }

    fn link_evidence(&self, path: &LosslessPath) -> Result<FileObjectEvidence, QueryFailure> {
        self.native.link_evidence(path)
    }

    fn root_entries(&self, max: usize) -> Result<Vec<Vec<u8>>, QueryFailure> {
        self.native.root_entries(max)
    }

    fn usage(&self, pid: Pid) -> Result<RawUsage, QueryFailure> {
        self.native.usage(pid)
    }

    fn responsible_pid(&self, pid: Pid) -> Result<Pid, QueryFailure> {
        self.native.responsible_pid(pid)
    }

    fn application_list_current(&self) -> bool {
        false
    }

    fn running_applications(&self) -> Result<Vec<RunningApplication>, QueryFailure> {
        Err(QueryFailure::Unsupported)
    }

    fn timebase(&self) -> Result<Timebase, QueryFailure> {
        self.native.timebase()
    }

    fn monotonic_now(&self) -> Result<MonotonicNanos, QueryFailure> {
        self.native.monotonic_now()
    }

    fn sleep_time(&self) -> Result<Nanoseconds, UnavailableReason> {
        self.native.sleep_time()
    }

    fn wall_now(&self) -> Result<WallTime, QueryFailure> {
        self.native.wall_now()
    }

    fn process_owner(&self, pid: Pid) -> Result<(Uid, Uid), QueryFailure> {
        self.native.process_owner(pid)
    }

    fn working_directory_vnode(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        self.native.working_directory_vnode(pid)
    }

    fn open_file_paths(&self, pid: Pid, max_descriptors: usize) -> Result<RawPaths, QueryFailure> {
        self.native.open_file_paths(pid, max_descriptors)
    }

    fn mapped_file_paths(&self, pid: Pid, max_regions: usize) -> Result<RawPaths, QueryFailure> {
        self.native.mapped_file_paths(pid, max_regions)
    }

    fn text_image(&self, pid: Pid) -> Result<RawVnode, QueryFailure> {
        self.native.text_image(pid)
    }

    fn arguments(&self, pid: Pid, max_bytes: usize) -> Result<RawArguments, QueryFailure> {
        self.native.arguments(pid, max_bytes)
    }

    fn apple_platform_code(&self, pid: Pid) -> Result<bool, QueryFailure> {
        self.native.apple_platform_code(pid)
    }
}

#[test]
fn a_removed_executable_is_compared_by_the_identity_of_its_text_image() {
    let native: DarwinProcessSource = DarwinProcessSource::new();
    let directory = tempfile::tempdir().unwrap();
    let root: PathBuf = std::fs::canonicalize(directory.path()).unwrap();
    let this: PathBuf = std::env::current_exe().unwrap();
    for name in ["bin", "linked-unit", "other-unit"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    // The first copy has a second name in a unit; the second copy has no
    // other name. The second copy has the name of a producer.
    let linked: PathBuf = root.join("bin/tool");
    let link: PathBuf = root.join("linked-unit/tool-link");
    let alone: PathBuf = root.join("bin/xcodebuild");
    std::fs::copy(&this, &linked).unwrap();
    std::fs::hard_link(&linked, &link).unwrap();
    std::fs::copy(&this, &alone).unwrap();
    let first: ChildGuard = start(native, &linked);
    let second: ChildGuard = start(native, &alone);
    std::fs::remove_file(&linked).unwrap();
    std::fs::remove_file(&alone).unwrap();

    // The kernel gives no name for the executable with no other link, and
    // its text image has the device and the inode with no link.
    assert_eq!(native.executable_path(second.pid()), Err(NO_CURRENT_NAME));
    let image: RawVnode = native.text_image(second.pid()).unwrap();
    assert_eq!(image.vnode.links, 0, "{image:?}");
    assert!(
        image
            .path
            .as_ref()
            .is_some_and(|path| path.to_path_buf().ends_with("xcodebuild")),
        "{image:?}"
    );
    // With a second name left, the image has one link. The path that the
    // kernel gives for the image is no evidence of that name: on the
    // measured host it was `/tool`, a cut name. The check therefore places
    // such an image only by `lstat` of its path, so here the first child
    // gives its use through `proc_pidpath` and not through the image.
    let image: RawVnode = native.text_image(first.pid()).unwrap();
    assert_eq!(image.vnode.links, 1, "{image:?}");
    assert_eq!(
        native
            .executable_path(first.pid())
            .map(|path| path.to_path_buf()),
        Ok(link.clone())
    );

    let both: Only = Only {
        native: DarwinProcessSource::new(),
        pids: vec![first.pid(), second.pid()],
    };
    let user: Uid = native.effective_uid();
    // The unit that holds the object of the first executable through its
    // other hard link is in use; neither child is unknown.
    let in_linked = |path: &Path| path.starts_with(root.join("linked-unit"));
    let inventory = collect_path_uses(&both, user, &in_linked, UseLimits::default());
    assert_eq!(inventory.gap, None, "{inventory:?}");
    assert!(inventory.unknown.is_empty(), "{inventory:?}");
    let first_pid: Pid = first.pid();
    assert!(
        inventory
            .processes
            .iter()
            .any(|process| process.pid == first_pid
                && process
                    .uses
                    .iter()
                    .any(|found| found.kind == PathUseKind::Executable && found.path == link)),
        "{inventory:?}"
    );
    assert!(
        inventory
            .processes
            .iter()
            .all(|process| process.pid == first_pid),
        "{inventory:?}"
    );
    // The unit with no name of either object is not in use, and the
    // inventory is complete.
    let in_other = |path: &Path| path.starts_with(root.join("other-unit"));
    let inventory = collect_path_uses(&both, user, &in_other, UseLimits::default());
    assert_eq!(inventory.gap, None, "{inventory:?}");
    assert!(inventory.unknown.is_empty(), "{inventory:?}");
    assert!(inventory.processes.is_empty(), "{inventory:?}");

    // The producer evidence is complete: the second child is a producer by
    // the name of its text image, and the first child is none.
    assert_eq!(
        xcode_evidence(&both, user).producer_processes,
        ProducerProcesses::Running
    );
    let first_only: Only = Only {
        native: DarwinProcessSource::new(),
        pids: vec![first.pid()],
    };
    assert_eq!(
        xcode_evidence(&first_only, user).producer_processes,
        ProducerProcesses::NotRunning
    );
    drop((first, second));
}
