//! The plan documents of this client, in `plans/` of the state directory.
//!
//! The operation journal stores the sealed plan, which is the only record
//! that an approval binds. The plan does not have the display paths, the
//! size estimates, the entries that were left out, or the path of a cleanup
//! root. A plan document keeps those values for `clean show`, for the
//! approved roots of the executor, and for the measurements that only the
//! executing process has. A document gives no authority: the executor
//! compares each root and each entry with the identity evidence of the
//! sealed plan before it acts.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use svalnir_agent::client::GroupMembership;
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{
    ApplicationInstanceId, OperationId, PlanId, ProcessGenerationId, RootId, ScanId,
};
use svalnir_core::plan::{PlanOutcome, StopKind};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::volume::VolumeIdentity;

use super::operation_view::Measurements;
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, NextAction};

/// The version of the document format. A development build has one
/// format: a document of a different version is refused, with no
/// migration. Version 4 has the after-sample state of each capacity
/// observation (`CLN-12`).
pub(crate) const DOCUMENT_VERSION: u32 = 4;

/// The code of a stored plan or plan document of a different schema
/// version.
pub(crate) const PLAN_VERSION_NOT_SUPPORTED: &str = "plan_version_not_supported";

/// The largest document that this client reads.
const MAX_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;

/// The age after which a document is removed.
const RETENTION: Duration = Duration::from_hours(7 * 24);

/// The largest number of directory entries that one removal pass reads.
const MAX_PRUNE_ENTRIES: usize = 4096;

/// A cleanup root of a plan, with the identity evidence of the plan time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RootRecord {
    pub(crate) root_id: RootId,
    pub(crate) path: LosslessPath,
    pub(crate) object: FileObjectEvidence,
    pub(crate) volume: VolumeIdentity,
}

/// What this client keeps for one plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanDocument {
    pub(crate) schema_version: u32,
    pub(crate) plan_id: PlanId,
    /// The digest of the sealed plan. A document whose digest is not that
    /// of the plan in the journal is not used.
    pub(crate) digest: ContentDigest,
    /// The result of the plan builder: the plan, the display data, and the
    /// entries that were left out.
    pub(crate) outcome: PlanOutcome,
    /// The cleanup roots of a filesystem plan.
    pub(crate) roots: Vec<RootRecord>,
    /// The scan of a cleanup plan.
    pub(crate) scan_id: Option<ScanId>,
    /// The process or the group of a stop plan.
    pub(crate) stop_target: Option<StopKey>,
    /// The membership choice of the stop plan of a group
    /// (`--include-attributed`). `None` for another plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group_membership: Option<GroupMembership>,
    /// The operation of the plan, after its admission.
    pub(crate) operation_id: Option<OperationId>,
    /// The measurements of the operation, when this client executed it.
    pub(crate) measurements: Option<Measurements>,
}

impl PlanDocument {
    pub(crate) fn new(plan_id: PlanId, digest: ContentDigest, outcome: PlanOutcome) -> Self {
        Self {
            schema_version: DOCUMENT_VERSION,
            plan_id,
            digest,
            outcome,
            roots: Vec::new(),
            scan_id: None,
            stop_target: None,
            group_membership: None,
            operation_id: None,
            measurements: None,
        }
    }
}

/// What a stop request names: one process generation (`--target`), one
/// application or managed-job instance (`--group`), or the leftovers of
/// closed coding-agent sessions (`--session`, `--closed-sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub(crate) enum StopKey {
    /// One process generation.
    Process(ProcessGenerationId),
    /// The verified members of one application or managed-job instance.
    Group(ApplicationInstanceId),
    /// The leftovers of a closed set of sessions: its session identity, or
    /// `closed` for the leftovers of each closed session.
    Sessions(String),
    /// The hand end of one open session: its session identity
    /// `ses-KIND-PID-START`.
    EndSession(String),
}

impl StopKey {
    /// The stem of the stop record and of the lock file. The two kinds
    /// have different stems, so a process and a group never share a
    /// record. Each identity has only letters, digits, `.`, `_`, `:`, and
    /// `-`, so the stem is one file name.
    fn stem(&self) -> String {
        match self {
            Self::Process(target) => format!("stop-{target}"),
            Self::Group(instance) => format!("stop-group-{instance}"),
            Self::Sessions(selection) => format!("stop-sessions-{selection}"),
            Self::EndSession(session) => format!("stop-end-{session}"),
        }
    }
}

/// The record that binds a stop request to its plan, so that a repeated
/// `processes stop` of the same process generation or the same group makes
/// no second plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StopRecord {
    pub(crate) schema_version: u32,
    pub(crate) target: StopKey,
    pub(crate) plan_id: PlanId,
    pub(crate) kind: StopKind,
    pub(crate) grace: Option<Nanoseconds>,
    /// The time in which the exit is observed after a request.
    pub(crate) verification_window: Nanoseconds,
    /// The membership choice of a stop of a group: the bundle of the
    /// application, or also its attributed processes outside the bundle
    /// (`--include-attributed`). `None` for another subject, and for a
    /// record of a group that an earlier build wrote, which then matches
    /// no new request: a request with a different choice is a different
    /// request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) membership: Option<GroupMembership>,
}

impl StopRecord {
    pub(crate) fn new(
        target: StopKey,
        plan_id: PlanId,
        kind: StopKind,
        grace: Option<Nanoseconds>,
        verification_window: Nanoseconds,
    ) -> Self {
        Self {
            schema_version: DOCUMENT_VERSION,
            target,
            plan_id,
            kind,
            grace,
            verification_window,
            membership: None,
        }
    }

    /// The record with the membership choice of a stop of a group.
    pub(crate) fn with_membership(mut self, membership: Option<GroupMembership>) -> Self {
        self.membership = membership;
        self
    }
}

fn store_error(detail: &str) -> ErrorBody {
    ErrorBody::new(
        "plan_document_unavailable",
        ErrorFamily::Recording,
        ErrorStage::Storage,
        format!("the plan document of this client {detail}"),
    )
}

/// The refusal of a stored plan or plan document of a different schema
/// version. This build has no migration: the user makes a new plan.
pub(crate) fn plan_version_not_supported(record: &str) -> ErrorBody {
    ErrorBody::new(
        PLAN_VERSION_NOT_SUPPORTED,
        ErrorFamily::Request,
        ErrorStage::Storage,
        format!(
            "the {record} has a schema version that this build does not read, and there is no migration; make a new plan with `svalnir clean plan` or `svalnir processes stop`; the command made no change"
        ),
    )
    .with_next_action(NextAction::PrepareNewPlan)
}

/// The schema version of a document, read before the document itself.
#[derive(Deserialize)]
struct VersionProbe {
    schema_version: u32,
}

fn plan_path(environment: &Environment, plan_id: &PlanId) -> Result<PathBuf, ErrorBody> {
    Ok(environment
        .plan_directory()?
        .join(format!("plan-{plan_id}.json")))
}

fn stop_path(environment: &Environment, target: &StopKey) -> Result<PathBuf, ErrorBody> {
    Ok(environment
        .plan_directory()?
        .join(format!("{}.json", target.stem())))
}

/// Writes a document beside its final name and renames it, so a reader
/// never sees a part of it. The file is readable only by its owner.
pub(super) fn write_document<T: Serialize>(
    environment: &Environment,
    path: &Path,
    document: &T,
) -> Result<(), ErrorBody> {
    environment.create_state_directory()?;
    plan_directory(environment)?;
    write_file(path, document)
}

/// Makes the directory of the documents when it does not exist.
fn plan_directory(environment: &Environment) -> Result<PathBuf, ErrorBody> {
    let directory: PathBuf = environment.plan_directory()?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(&directory)
        .map_err(|error| store_error(&format!("cannot be written: {}", error.kind())))?;
    // The directory of the documents is a private directory of the state
    // directory, not a link to a different place.
    if !svalnir_agent::client::is_private_directory(&directory) {
        return Err(store_error(
            "has a directory that is a link, has a different owner, or is not private",
        ));
    }
    Ok(directory)
}

fn write_file<T: Serialize>(path: &Path, document: &T) -> Result<(), ErrorBody> {
    let bytes: Vec<u8> =
        serde_json::to_vec(document).map_err(|_| store_error("cannot be encoded"))?;
    let mut temporary: std::ffi::OsString = path.as_os_str().to_owned();
    temporary.push(format!(".{}.new", std::process::id()));
    let temporary: PathBuf = PathBuf::from(temporary);
    let mut options = std::fs::OpenOptions::new();
    // A file that has the temporary name is of an earlier failure.
    drop(std::fs::remove_file(&temporary));
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written: std::io::Result<()> = options.open(&temporary).and_then(|mut file| {
        file.write_all(&bytes)?;
        file.sync_all()
    });
    let renamed: std::io::Result<()> = written.and_then(|()| std::fs::rename(&temporary, path));
    renamed.map_err(|error| {
        drop(std::fs::remove_file(&temporary));
        store_error(&format!("cannot be written: {}", error.kind()))
    })
}

/// Reads a document. `Ok(None)` when the file does not exist. A document
/// of a different version is the error of `other_version`; no field of it
/// is read.
pub(super) fn read_document<T: for<'de> Deserialize<'de>>(
    path: &Path,
    other_version: impl FnOnce() -> ErrorBody,
) -> Result<Option<T>, ErrorBody> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(store_error(&format!("cannot be read: {}", error.kind())));
        }
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(store_error("is not a regular file"));
    }
    let mut bytes: Vec<u8> = Vec::new();
    file.take(MAX_DOCUMENT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| store_error(&format!("cannot be read: {}", error.kind())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DOCUMENT_BYTES {
        return Err(store_error("is too large"));
    }
    if serde_json::from_slice::<VersionProbe>(&bytes)
        .is_ok_and(|probe| probe.schema_version != DOCUMENT_VERSION)
    {
        return Err(other_version());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| store_error("is not readable by this build"))
}

/// Writes the document of a plan.
pub(crate) fn save_plan(
    environment: &Environment,
    document: &PlanDocument,
) -> Result<(), ErrorBody> {
    write_document(
        environment,
        &plan_path(environment, &document.plan_id)?,
        document,
    )
}

/// Reads the document of a plan. A document of a different plan identity
/// is not used. A document of a different version is refused.
pub(crate) fn load_plan(
    environment: &Environment,
    plan_id: &PlanId,
) -> Result<Option<PlanDocument>, ErrorBody> {
    let document: Option<PlanDocument> = read_document(&plan_path(environment, plan_id)?, || {
        plan_version_not_supported("plan document of this client")
    })?;
    Ok(document.filter(|document| &document.plan_id == plan_id))
}

/// Writes the stop record of a process generation or a group.
pub(crate) fn save_stop(environment: &Environment, record: &StopRecord) -> Result<(), ErrorBody> {
    write_document(
        environment,
        &stop_path(environment, &record.target)?,
        record,
    )
}

/// Reads the stop record of a process generation or a group.
pub(crate) fn load_stop(
    environment: &Environment,
    target: &StopKey,
) -> Result<Option<StopRecord>, ErrorBody> {
    // A record that this build cannot interpret is not "no record": an
    // earlier request possibly sent a signal, so it permits no new plan.
    let different = || {
        store_error(
            "of an earlier stop request is of a different format; this build makes no second plan for the process or group",
        )
    };
    let record: Option<StopRecord> = read_document(&stop_path(environment, target)?, different)?;
    match record {
        Some(record) if &record.target != target => Err(different()),
        other => Ok(other),
    }
}

/// An exclusive lock for the stop requests of one process generation or
/// one group. It
/// is released when the value is dropped, and when the process ends.
#[derive(Debug)]
pub(crate) struct StopLock {
    _file: std::fs::File,
}

/// The time between two tries to take a lock.
const LOCK_POLL: Duration = Duration::from_millis(50);

/// Takes the lock of the stop requests of `target`, and waits at most
/// `limit` for a different client that holds it. Two requests for one
/// process generation or one group then make one plan. A holder that does
/// not release the lock gives an error and not an endless wait.
pub(crate) fn lock_stop(
    environment: &Environment,
    target: &StopKey,
    limit: Duration,
) -> Result<StopLock, ErrorBody> {
    environment.create_state_directory()?;
    let directory: PathBuf = plan_directory(environment)?;
    let path: PathBuf = directory.join(format!("{}.lock", target.stem()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(|error| {
        store_error(&format!("has a lock that cannot be used: {}", error.kind()))
    })?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let start: std::time::Instant = std::time::Instant::now();
        loop {
            // SAFETY: the descriptor is that of `file`, which is open for
            // the whole call. `flock` reads no memory of this process.
            let locked: libc::c_int =
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if locked == 0 {
                break;
            }
            let error: std::io::Error = std::io::Error::last_os_error();
            match error.kind() {
                std::io::ErrorKind::Interrupted => {}
                std::io::ErrorKind::WouldBlock if start.elapsed() < limit => {
                    std::thread::sleep(LOCK_POLL.min(limit.saturating_sub(start.elapsed())));
                }
                std::io::ErrorKind::WouldBlock => {
                    return Err(store_error(
                        "has a lock that a different request holds; send the command again",
                    ));
                }
                _ => return Err(store_error("has a lock that cannot be taken")),
            }
        }
    }
    Ok(StopLock { _file: file })
}

/// Removes the documents that are older than the retention. The pass reads
/// a bounded number of entries and ignores each failure: a document that
/// stays is removed by a later pass.
pub(crate) fn prune(environment: &Environment) {
    let Ok(directory) = environment.plan_directory() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return;
    };
    let now: SystemTime = SystemTime::now();
    for entry in entries.take(MAX_PRUNE_ENTRIES).flatten() {
        let path: PathBuf = entry.path();
        // A lock file is never removed: a client can hold its lock, and a
        // new file with the same name would be a second lock for the same
        // process generation.
        let is_document: bool = path
            .extension()
            .is_some_and(|extension| extension == "json" || extension == "new")
            && path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| name.starts_with("plan-") || name.starts_with("stop-"));
        let is_old: bool = entry
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > RETENTION);
        if is_document && is_old {
            drop(std::fs::remove_file(path));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use svalnir_core::id::{ApplicationInstanceId, ProcessGenerationId};

    use super::{StopKey, lock_stop};
    use crate::test_support::environment;

    #[test]
    fn a_second_stop_request_does_not_wait_without_a_bound_for_the_lock() {
        let (environment, _directory) = environment();
        let target = StopKey::Process(ProcessGenerationId::new("pg-4242-1").unwrap());
        let first = lock_stop(&environment, &target, Duration::from_secs(10)).unwrap();

        let start = Instant::now();
        let refused = lock_stop(&environment, &target, Duration::from_millis(200)).unwrap_err();
        assert_eq!(&*refused.code, "plan_document_unavailable");
        assert!(refused.message.contains("send the command again"));
        assert!(start.elapsed() >= Duration::from_millis(200));
        assert!(start.elapsed() < Duration::from_secs(2));

        drop(first);
        lock_stop(&environment, &target, Duration::from_millis(200)).unwrap();
    }

    #[test]
    fn a_process_and_a_group_have_different_records() {
        let process = StopKey::Process(ProcessGenerationId::new("pg-4242-1").unwrap());
        let group = StopKey::Group(ApplicationInstanceId::new("pg-4242-1").unwrap());
        assert_ne!(process.stem(), group.stem());
        assert_eq!(group.stem(), "stop-group-pg-4242-1");
        // A lock of the process does not block a request for the group.
        let (environment, _directory) = environment();
        let _process = lock_stop(&environment, &process, Duration::from_secs(1)).unwrap();
        lock_stop(&environment, &group, Duration::from_millis(100)).unwrap();
    }

    #[test]
    fn the_stop_record_of_a_group_keeps_its_membership_choice() {
        use svalnir_agent::client::GroupMembership;
        use svalnir_core::id::PlanId;
        use svalnir_core::plan::StopKind;
        use svalnir_core::quantity::Nanoseconds;

        use super::{StopRecord, load_stop, save_stop};

        let (environment, _directory) = environment();
        let group = StopKey::Group(ApplicationInstanceId::new("app-4242-1").unwrap());
        let record = |membership: Option<GroupMembership>| {
            StopRecord::new(
                group.clone(),
                PlanId::new("plan-1").unwrap(),
                StopKind::Graceful,
                Some(Nanoseconds::new(10_000_000_000)),
                Nanoseconds::new(5_000_000_000),
            )
            .with_membership(membership)
        };
        for membership in [GroupMembership::Bundle, GroupMembership::Attributed] {
            let written: StopRecord = record(Some(membership));
            save_stop(&environment, &written).unwrap();
            let read: StopRecord = load_stop(&environment, &group).unwrap().unwrap();
            assert_eq!(read, written);
            assert_ne!(
                read,
                record(Some(match membership {
                    GroupMembership::Bundle => GroupMembership::Attributed,
                    GroupMembership::Attributed => GroupMembership::Bundle,
                }))
            );
        }
        // A record with no choice, as an earlier build wrote it, reads with
        // none, so it matches no request with a choice.
        let mut text: serde_json::Value = serde_json::to_value(record(None)).unwrap();
        assert!(text.get("membership").is_none());
        text["membership"] = serde_json::Value::String("attributed".to_owned());
        let parsed: StopRecord = serde_json::from_value(text).unwrap();
        assert_eq!(parsed.membership, Some(GroupMembership::Attributed));
    }
}
