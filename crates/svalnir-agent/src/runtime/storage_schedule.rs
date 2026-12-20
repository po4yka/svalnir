use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use svalnir_core::time::WallTime;

pub const FILE_NAME: &str = "agent-storage-schedule.json";
const TEMP_FILE_NAME: &str = "agent-storage-schedule.json.tmp";
const MAX_BYTES: usize = 16 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleStatus {
    pub scan: Option<TaskStatus>,
    pub inspection: Option<TaskStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskStatus {
    pub root: Option<String>,
    pub interval_seconds: i64,
    pub last_attempt: Option<i64>,
    pub last_success: Option<i64>,
    pub next_due: i64,
    pub running: bool,
    pub failed: bool,
    pub reason: Option<String>,
}

impl TaskStatus {
    fn valid(&self, scan: bool) -> bool {
        self.root.is_some() == scan
            && self.root.as_ref().is_none_or(|path| {
                path.starts_with("~/") && path.len() <= 1024 && !path.chars().any(char::is_control)
            })
            && (3600..=30 * 86_400).contains(&self.interval_seconds)
            && (!self.running || self.last_attempt.is_some())
            && [self.last_attempt, self.last_success, Some(self.next_due)]
                .into_iter()
                .flatten()
                .all(|seconds| WallTime::from_unix(seconds, 0).is_ok())
            && self
                .reason
                .as_ref()
                .is_none_or(|reason| reason.len() <= 512 && !reason.chars().any(char::is_control))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    status: ScheduleStatus,
}

pub fn read(state_directory: &Path) -> io::Result<Option<ScheduleStatus>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(state_directory.join(FILE_NAME))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if record.version != 1
        || record
            .status
            .scan
            .as_ref()
            .is_some_and(|task| !task.valid(true))
        || record
            .status
            .inspection
            .as_ref()
            .is_some_and(|task| !task.valid(false))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(record.status))
}

pub(super) fn write(directory: &Path, status: &ScheduleStatus) -> io::Result<()> {
    let bytes = serde_json::to_vec(&Record {
        version: 1,
        status: status.clone(),
    })
    .map_err(io::Error::other)?;
    if bytes.len() > MAX_BYTES {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let temporary = directory.join(TEMP_FILE_NAME);
    if let Err(error) = fs::remove_file(&temporary)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, directory.join(FILE_NAME))?;
    File::open(directory)?.sync_all()
}
