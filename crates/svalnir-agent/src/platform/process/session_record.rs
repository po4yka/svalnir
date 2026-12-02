//! The session record source: the record that a coding agent keeps for one
//! agent process generation (`docs/RESOURCE_MODEL.md` section 11, "Session
//! record").
//!
//! The source opens each name of the folder of the agent table below the
//! home directory with `O_NOFOLLOW`, so it follows no link, and reads the
//! file `PID.json` of that folder with the size bound
//! [`MAX_RECORD_BYTES`]. A file of another user is not evidence. The parser
//! of the core keeps four fields and no other content of the file. The
//! source writes nothing and logs nothing.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;

use svalnir_core::session::{
    AgentKind, MAX_RECORD_BYTES, ProcessKey, RecordReading, RecordUnavailable, SessionReport,
    SessionState, parse_record,
};

/// The session record of the agent process generation `agent` of `kind`,
/// read below `home`. `home` is `None` when the home directory is not known.
pub fn read_session_record(
    home: Option<&Path>,
    kind: AgentKind,
    agent: ProcessKey,
) -> RecordReading {
    let Some(source) = kind.entry().record else {
        return RecordReading::NoSource;
    };
    let Some(home) = home else {
        return RecordReading::Unavailable {
            reason: RecordUnavailable::HomeUnknown,
        };
    };
    let name: String = format!("{}.json", agent.pid.get());
    match read_file(home, source.folder, &name) {
        Ok(None) => RecordReading::Absent,
        Ok(Some(bytes)) => match parse_record(source.form, &bytes, agent) {
            Ok(record) => RecordReading::Present { record },
            Err(reason) => RecordReading::Unavailable { reason },
        },
        Err(reason) => RecordReading::Unavailable { reason },
    }
}

/// The record of the agent of each open session of `report`.
pub fn session_records(
    report: &SessionReport,
    home: Option<&Path>,
) -> BTreeMap<ProcessKey, RecordReading> {
    report
        .sessions
        .iter()
        .filter(|session| session.state == SessionState::Open)
        .filter_map(|session| {
            session
                .agent
                .map(|agent| (agent, read_session_record(home, session.kind, agent)))
        })
        .collect()
}

/// Opens `name` in the directory `parent` with no link followed.
fn open_at(
    parent: &OwnedFd,
    name: &str,
    flags: libc::c_int,
) -> Result<Option<OwnedFd>, RecordUnavailable> {
    let name: CString = CString::new(name).map_err(|_| RecordUnavailable::ReadFailed)?;
    // SAFETY: `parent` is an open descriptor for the duration of the call,
    // `name` is a NUL-terminated string that lives for the call, and the
    // returned descriptor is owned by the `OwnedFd` below.
    let descriptor: libc::c_int = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP | libc::ENOTDIR) => Err(RecordUnavailable::NotRegularFile),
            _ => Err(RecordUnavailable::ReadFailed),
        };
    }
    // SAFETY: `descriptor` is a new open descriptor that nothing else owns.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(descriptor) }))
}

/// The bytes of `folder/name` below `home`, `None` when a name is absent.
fn read_file(
    home: &Path,
    folder: &[&str],
    name: &str,
) -> Result<Option<Vec<u8>>, RecordUnavailable> {
    let home: File = File::open(home).map_err(|_| RecordUnavailable::ReadFailed)?;
    let mut directory: OwnedFd = OwnedFd::from(home);
    for part in folder {
        match open_at(&directory, part, libc::O_RDONLY | libc::O_DIRECTORY)? {
            Some(next) => directory = next,
            None => return Ok(None),
        }
    }
    let Some(descriptor) = open_at(&directory, name, libc::O_RDONLY | libc::O_NONBLOCK)? else {
        return Ok(None);
    };
    let file: File = File::from(descriptor);
    let metadata = file.metadata().map_err(|_| RecordUnavailable::ReadFailed)?;
    if !metadata.is_file() {
        return Err(RecordUnavailable::NotRegularFile);
    }
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.uid() != crate::observe::current_uid().get() {
            return Err(RecordUnavailable::OtherOwner);
        }
    }
    if metadata.len() > MAX_RECORD_BYTES {
        return Err(RecordUnavailable::TooLarge);
    }
    let mut bytes: Vec<u8> = Vec::new();
    file.take(MAX_RECORD_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| RecordUnavailable::ReadFailed)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(RecordUnavailable::TooLarge);
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use svalnir_core::process::{Pid, ProcessStartTime};
    use svalnir_core::session::{RecordReading, RecordUnavailable, SessionStatus};

    use super::*;

    /// 2026-12-01T16:33:19Z.
    const START: u64 = 1_796_142_799;

    fn agent(pid: i32, seconds: u64) -> ProcessKey {
        ProcessKey {
            pid: Pid::new(pid).unwrap_or_else(|error| panic!("{error}")),
            start_time: ProcessStartTime::new(seconds * 1_000_000 + 5),
        }
    }

    fn fixture_home() -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let folder: PathBuf = home.path().join(".claude").join("sessions");
        std::fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{error}"));
        (home, folder)
    }

    fn write(folder: &Path, pid: i32, text: &str) {
        std::fs::write(folder.join(format!("{pid}.json")), text)
            .unwrap_or_else(|error| panic!("{error}"));
    }

    const RECORD: &str = r#"{"pid":4242,"sessionId":"abc-1","cwd":"/Users/fixture/p/alpha","procStart":"Tue Dec  1 16:33:19 2026","status":"busy","statusUpdatedAt":1796142800000}"#;

    #[test]
    fn a_valid_record_of_the_generation_is_present() {
        let (home, folder) = fixture_home();
        write(&folder, 4242, RECORD);
        let reading =
            read_session_record(Some(home.path()), AgentKind::ClaudeCode, agent(4242, START));
        let record = reading.record().unwrap_or_else(|| panic!("{reading:?}"));
        assert_eq!(record.session_id, "abc-1");
        assert_eq!(record.status, SessionStatus::Busy);
    }

    #[test]
    fn a_stale_record_and_a_malformed_file_are_unavailable() {
        let (home, folder) = fixture_home();
        write(&folder, 4242, RECORD);
        // The process ID is used again by a process that started later.
        assert_eq!(
            read_session_record(
                Some(home.path()),
                AgentKind::ClaudeCode,
                agent(4242, START + 60)
            ),
            RecordReading::Unavailable {
                reason: RecordUnavailable::Stale
            }
        );
        write(&folder, 4243, "{ not json");
        assert_eq!(
            read_session_record(Some(home.path()), AgentKind::ClaudeCode, agent(4243, START)),
            RecordReading::Unavailable {
                reason: RecordUnavailable::Malformed
            }
        );
    }

    #[test]
    fn no_file_is_absent_and_a_kind_with_no_source_reads_nothing() {
        let (home, _folder) = fixture_home();
        assert_eq!(
            read_session_record(Some(home.path()), AgentKind::ClaudeCode, agent(4242, START)),
            RecordReading::Absent
        );
        let empty = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            read_session_record(
                Some(empty.path()),
                AgentKind::ClaudeCode,
                agent(4242, START)
            ),
            RecordReading::Absent
        );
        assert_eq!(
            read_session_record(Some(home.path()), AgentKind::GeminiCli, agent(4242, START)),
            RecordReading::NoSource
        );
        assert_eq!(
            read_session_record(None, AgentKind::ClaudeCode, agent(4242, START)),
            RecordReading::Unavailable {
                reason: RecordUnavailable::HomeUnknown
            }
        );
    }

    #[test]
    fn a_link_in_the_folder_or_at_the_file_is_not_followed() {
        let (home, folder) = fixture_home();
        let elsewhere = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        let target: PathBuf = elsewhere.path().join("record.json");
        std::fs::write(&target, RECORD).unwrap_or_else(|error| panic!("{error}"));
        std::os::unix::fs::symlink(&target, folder.join("4242.json"))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            read_session_record(Some(home.path()), AgentKind::ClaudeCode, agent(4242, START)),
            RecordReading::Unavailable {
                reason: RecordUnavailable::NotRegularFile
            }
        );
        // A link in the place of the folder.
        let other_home = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
        std::fs::create_dir(other_home.path().join(".claude"))
            .unwrap_or_else(|error| panic!("{error}"));
        std::os::unix::fs::symlink(&folder, other_home.path().join(".claude").join("sessions"))
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            read_session_record(
                Some(other_home.path()),
                AgentKind::ClaudeCode,
                agent(4242, START)
            ),
            RecordReading::Unavailable {
                reason: RecordUnavailable::NotRegularFile
            }
        );
    }

    #[test]
    fn a_large_file_is_not_read() {
        let (home, folder) = fixture_home();
        let large: String = " ".repeat(usize::try_from(MAX_RECORD_BYTES).unwrap_or(0) + 10);
        write(&folder, 4242, &large);
        assert_eq!(
            read_session_record(Some(home.path()), AgentKind::ClaudeCode, agent(4242, START)),
            RecordReading::Unavailable {
                reason: RecordUnavailable::TooLarge
            }
        );
    }
}
