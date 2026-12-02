//! The bound of the log file of the agent.
//!
//! The `LaunchAgent` definition names
//! [`agent_log_path`](super::launch_agent::agent_log_path) as the standard
//! error stream of the agent, so that a line before the agent opens its
//! log, for example the refusal of `HOME`, goes to that file. The service
//! manager does not rotate the file.
//!
//! When the standard error stream of the agent is that file, the agent
//! opens the log file itself ([`BoundedLog::standard_error`]), and
//! [`BoundedLog`] keeps its size bound: when a record would pass the limit,
//! the writer renames the file to `agent.log.1`
//! ([`earlier_log_path`]), which replaces an earlier one, opens a new
//! `agent.log`, and moves the standard error stream of the process to the
//! new file, so that a different write to the stream, for example a panic
//! message, also goes there. At most two files of about the limit stay.
//!
//! The writer first makes the new file at a staging name beside the log
//! (`agent.log.new`), then renames the log to `agent.log.1` and the new
//! file to `agent.log`. It renames only when the name `agent.log` is still
//! the file that it writes. When a step fails, the writer puts the names
//! back as far as it can, cuts the file that it writes to zero, and starts
//! it with one line that says so, as a writer with no path does: the bound
//! stays, and the earlier records of that file are lost. A failure to make
//! the new file changes no name, so `agent.log.1` stays as it was.
//!
//! The writer counts the bytes that it writes; a write of a different
//! source to the same stream counts when the count of the writer next
//! passes the limit and the writer reads the size of the file again. The
//! file thus stays below the limit plus one record plus those other
//! writes.
//!
//! Only the log file of the agent has a bound: a standard error stream
//! that is a different file, for example one that a person gave with
//! `2>file` in a foreground run, is never cut or renamed. A stream that is
//! not a regular file, for example a terminal, has no bound.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek as _, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// The largest size of the log file before a rename: 8 MiB.
pub const AGENT_LOG_LIMIT_BYTES: u64 = 8 * 1024 * 1024;

/// The first line of a log file after a cut: the rename failed, or the
/// writer has no path.
pub const CUT_NOTICE: &str = "svalnir-agent: the log file reached its size limit and could not be renamed; it was cut, and the earlier records are not kept\n";

/// The earlier log file beside `log`: its file name with `.1` added, for
/// example `agent.log.1`.
#[must_use]
pub fn earlier_log_path(log: &Path) -> PathBuf {
    let mut name: OsString = log
        .file_name()
        .map_or_else(OsString::new, std::ffi::OsStr::to_os_string);
    name.push(".1");
    log.with_file_name(name)
}

/// The file at `path`, opened for appends with access for this user only.
/// A symbolic link at `path` is refused, and so is a file that is not a
/// regular file.
fn open_log(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file: File = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::from(io::ErrorKind::InvalidInput))
    }
}

/// The staging name of a new log file beside `log`: its file name with
/// `.new` added.
fn staging_log_path(log: &Path) -> PathBuf {
    let mut name: OsString = log
        .file_name()
        .map_or_else(OsString::new, std::ffi::OsStr::to_os_string);
    name.push(".new");
    log.with_file_name(name)
}

/// A new empty file at `path` for appends, with access for this user
/// only. An existing name, also a symbolic link, is refused.
fn create_log(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    OpenOptions::new()
        .create_new(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// True when `file` is the file at `path`: the same device and inode. A
/// symbolic link at `path` is not followed.
fn is_file_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    match (file.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(open), Ok(at)) => open.dev() == at.dev() && open.ino() == at.ino(),
        _ => false,
    }
}

#[derive(Debug)]
struct State {
    file: File,
    /// The size of the file as this writer knows it.
    size: u64,
    /// The path of the log file, when the writer renames it at the limit.
    /// `None`: the writer cuts the file.
    path: Option<PathBuf>,
    /// True when a rename also moves the standard error stream of the
    /// process to the new file.
    redirect_standard_error: bool,
}

impl State {
    /// Makes a new file at the staging name, renames the file to its
    /// earlier name, and renames the new file to the path. `false` when the
    /// writer has no path, when the path is not the file that the writer
    /// writes, or when a step failed; the file of the writer then did not
    /// change, and the writer puts back the names that it changed.
    fn rotate(&mut self) -> bool {
        let Some(path) = self.path.clone() else {
            return false;
        };
        if !is_file_at(&self.file, &path) {
            return false;
        }
        let staging: PathBuf = staging_log_path(&path);
        let earlier: PathBuf = earlier_log_path(&path);
        // A file of an earlier rotation that stopped can have the staging
        // name. `unlink` does not follow a symbolic link.
        drop(std::fs::remove_file(&staging));
        let Ok(file) = create_log(&staging) else {
            return false;
        };
        if std::fs::rename(&path, &earlier).is_err() {
            drop(std::fs::remove_file(&staging));
            return false;
        }
        if std::fs::rename(&staging, &path).is_err() {
            // The log goes back to its name; the earlier file that the
            // first rename replaced is lost.
            drop(std::fs::rename(&earlier, &path));
            drop(std::fs::remove_file(&staging));
            return false;
        }
        if self.redirect_standard_error {
            use std::os::fd::AsRawFd as _;
            // SAFETY: `file` is an open descriptor that lives until the
            // call returns, and `STDERR_FILENO` is a valid descriptor
            // number. `dup2` replaces descriptor 2 atomically; a failure
            // leaves it as it was, and the stream then stays on the earlier
            // file, which no writer bounds: only writes of other sources,
            // for example a panic message, go there.
            let _: libc::c_int = unsafe { libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO) };
        }
        self.size = file.metadata().map_or(0, |metadata| metadata.len());
        self.file = file;
        true
    }

    /// Cuts the file to zero and writes [`CUT_NOTICE`]. A cut that fails
    /// changes nothing, and the next write that passes the limit tries it
    /// again.
    fn cut(&mut self) {
        if self.file.set_len(0).is_err() {
            return;
        }
        // The offset of a stream with no `O_APPEND` flag stays at the old
        // end after the cut; the next write would leave a hole. A stream
        // with the flag writes at the end in each case.
        self.size = 0;
        if self.file.seek(SeekFrom::Start(0)).is_ok()
            && self.file.write_all(CUT_NOTICE.as_bytes()).is_ok()
        {
            self.size = u64::try_from(CUT_NOTICE.len()).unwrap_or(u64::MAX);
        }
    }
}

/// The writer of the log of the agent, with a size bound.
#[derive(Debug, Clone)]
pub struct BoundedLog {
    /// `None`: the stream is not a regular file, and writes go to the
    /// standard error stream with no bound.
    state: Option<Arc<Mutex<State>>>,
    limit: u64,
}

impl BoundedLog {
    /// The writer of the standard error stream of this process. The
    /// stream has a bound only when it is the file at `log`, the log file
    /// of the agent ([`agent_log_path`](super::launch_agent::agent_log_path)
    /// of the checked home directory). `None`: no bound.
    ///
    /// When the stream is that file, the agent opens the file at `log`
    /// itself and renames it at the limit; when that open fails, the
    /// writer cuts the stream at the limit.
    #[must_use]
    pub fn standard_error(log: Option<&Path>, limit: u64) -> Self {
        use std::os::fd::AsFd as _;

        let stream: Option<File> = io::stderr()
            .as_fd()
            .try_clone_to_owned()
            .ok()
            .map(File::from);
        match (stream, log) {
            (Some(stream), Some(log)) if is_file_at(&stream, log) => match open_log(log) {
                Ok(file) if is_file_at(&file, log) => Self::renamed_at(file, log, limit, true),
                _ => Self::of_file(stream, limit),
            },
            _ => Self { state: None, limit },
        }
    }

    /// The writer of `file`, with a bound only when `file` is the file at
    /// `log`: the same device and inode. The writer cuts the file at the
    /// limit.
    #[must_use]
    pub fn of_file_at(file: File, log: &Path, limit: u64) -> Self {
        if is_file_at(&file, log) {
            Self::of_file(file, limit)
        } else {
            Self { state: None, limit }
        }
    }

    /// The writer of `file`, which a caller opened for appends, with a cut
    /// at the limit. A file that is not a regular file has no bound.
    #[must_use]
    pub fn of_file(file: File, limit: u64) -> Self {
        Self::with_state(file, None, limit, false)
    }

    /// The writer of `file`, the file at `log`, which a caller opened for
    /// appends: at the limit the writer renames it to [`earlier_log_path`]
    /// and opens a new file at `log`. `redirect_standard_error` also moves
    /// descriptor 2 of the process to each new file; only the agent itself
    /// sets it.
    #[must_use]
    pub fn renamed_at(file: File, log: &Path, limit: u64, redirect_standard_error: bool) -> Self {
        Self::with_state(
            file,
            Some(log.to_path_buf()),
            limit,
            redirect_standard_error,
        )
    }

    fn with_state(
        file: File,
        path: Option<PathBuf>,
        limit: u64,
        redirect_standard_error: bool,
    ) -> Self {
        match file.metadata() {
            Ok(metadata) if metadata.is_file() => Self {
                state: Some(Arc::new(Mutex::new(State {
                    size: metadata.len(),
                    file,
                    path,
                    redirect_standard_error,
                }))),
                limit,
            },
            _ => Self { state: None, limit },
        }
    }

    /// A writer for one record.
    #[must_use]
    pub fn writer(&self) -> BoundedLogWriter<'_> {
        BoundedLogWriter { log: self }
    }

    fn write_record(&self, buffer: &[u8]) -> io::Result<usize> {
        let Some(state) = &self.state else {
            return io::stderr().write(buffer);
        };
        // A panic in a different write leaves the state usable: the size
        // is only an estimate, and the next check reads the file again.
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        let length: u64 = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        if state.size.saturating_add(length) > self.limit {
            // A different writer of the same file, for example the
            // service manager, can have changed its size.
            state.size = state
                .file
                .metadata()
                .map_or(state.size, |metadata| metadata.len());
            // A rename or a cut that fails does not stop the log: the
            // record is written, and the next write that passes the limit
            // tries again.
            if state.size.saturating_add(length) > self.limit && !state.rotate() {
                state.cut();
            }
        }
        let written: usize = state.file.write(buffer)?;
        state.size = state
            .size
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }
}

/// The writer of one record of a [`BoundedLog`].
#[derive(Debug)]
pub struct BoundedLogWriter<'a> {
    log: &'a BoundedLog,
}

impl Write for BoundedLogWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.log.write_record(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &self.log.state {
            Some(state) => state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .file
                .flush(),
            None => io::stderr().flush(),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BoundedLog {
    type Writer = BoundedLogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        self.writer()
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::path::Path;

    use super::{BoundedLog, CUT_NOTICE, earlier_log_path};

    fn append(path: &Path) -> std::fs::File {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
    }

    fn size(path: &Path) -> u64 {
        std::fs::metadata(path).unwrap().len()
    }

    #[test]
    fn a_log_below_its_limit_keeps_each_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        let log = BoundedLog::of_file(append(&path), 1024);
        log.writer().write_all(b"first\n").unwrap();
        log.writer().write_all(b"second\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\nsecond\n");
    }

    #[test]
    fn the_earlier_log_is_beside_the_log_with_the_suffix() {
        assert_eq!(
            earlier_log_path(Path::new("/Users/example/Library/Logs/Svalnir/agent.log")),
            Path::new("/Users/example/Library/Logs/Svalnir/agent.log.1")
        );
    }

    #[test]
    fn two_renames_keep_one_earlier_file_and_each_file_stays_below_the_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        let earlier = earlier_log_path(&path);
        let limit: u64 = 120;
        let log = BoundedLog::renamed_at(append(&path), &path, limit, false);
        // Each record has 11 bytes: ten records fill one file.
        let mut renames: u32 = 0;
        let mut first_of_earlier: Option<String> = None;
        for index in 0..35 {
            log.writer()
                .write_all(format!("record {index:03}\n").as_bytes())
                .unwrap();
            assert!(size(&path) <= limit, "{}", size(&path));
            let head: Option<String> = std::fs::read_to_string(&earlier)
                .ok()
                .and_then(|text| text.lines().next().map(str::to_owned));
            if head != first_of_earlier {
                renames += 1;
                first_of_earlier = head;
            }
        }
        assert_eq!(renames, 3, "{first_of_earlier:?}");
        // One earlier file, with the records just before the latest
        // rename, and no other file in the directory.
        let names: Vec<String> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        let earlier_text: String = std::fs::read_to_string(&earlier).unwrap();
        assert!(earlier_text.starts_with("record 020\n"), "{earlier_text}");
        assert!(earlier_text.ends_with("record 029\n"), "{earlier_text}");
        assert!(size(&earlier) <= limit);
        let text: String = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("record 030\n"), "{text}");
        assert!(text.ends_with("record 034\n"), "{text}");
        assert!(!text.contains(CUT_NOTICE.trim_end()), "{text}");
        // The new file has access for this user only.
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&path).unwrap().permissions()
            ) & 0o777,
            0o600
        );
    }

    #[test]
    fn a_rename_that_fails_cuts_the_file_and_keeps_the_bound() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        // A directory that is not empty has the earlier name: the rename
        // of a file onto it fails.
        let earlier = earlier_log_path(&path);
        std::fs::create_dir(&earlier).unwrap();
        std::fs::write(earlier.join("kept"), b"kept").unwrap();
        let limit: u64 = 256;
        let log = BoundedLog::renamed_at(append(&path), &path, limit, false);
        for index in 0..100 {
            log.writer()
                .write_all(format!("record {index:03}\n").as_bytes())
                .unwrap();
            assert!(size(&path) <= limit, "{}", size(&path));
        }
        let text: String = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CUT_NOTICE), "{text}");
        assert!(text.ends_with("record 099\n"), "{text}");
        assert_eq!(std::fs::read(earlier.join("kept")).unwrap(), b"kept");
    }

    #[test]
    fn a_new_file_that_cannot_be_made_keeps_the_earlier_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        let earlier = earlier_log_path(&path);
        std::fs::write(&earlier, b"kept earlier\n").unwrap();
        // A directory that is not empty has the staging name: the new file
        // cannot be made there.
        let staging = super::staging_log_path(&path);
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("kept"), b"kept").unwrap();
        // Larger than the cut notice and one record.
        let limit: u64 = 256;
        let log = BoundedLog::renamed_at(append(&path), &path, limit, false);
        for index in 0..60 {
            log.writer()
                .write_all(format!("record {index:03}\n").as_bytes())
                .unwrap();
            assert!(size(&path) <= limit, "{}", size(&path));
        }
        // No name changed: the earlier file stays, and the log was cut.
        assert_eq!(std::fs::read(&earlier).unwrap(), b"kept earlier\n");
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with(CUT_NOTICE)
        );
        assert_eq!(std::fs::read(staging.join("kept")).unwrap(), b"kept");
    }

    #[test]
    fn a_replaced_log_path_is_not_renamed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        let log = BoundedLog::renamed_at(append(&path), &path, 64, false);
        log.writer().write_all(b"0123456789\n").unwrap();
        // A different file has the name now.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"other\n").unwrap();
        for _ in 0..10 {
            log.writer().write_all(b"0123456789\n").unwrap();
        }
        // The writer did not rename the other file; it cut its own file.
        assert!(!earlier_log_path(&path).exists());
        assert_eq!(std::fs::read(&path).unwrap(), b"other\n");
    }

    #[test]
    fn a_log_over_its_limit_is_cut_and_says_so() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        // A file of an earlier start that is already over the limit.
        std::fs::write(&path, vec![b'x'; 300]).unwrap();
        let limit: u64 = 256;
        let log = BoundedLog::of_file(append(&path), limit);
        for index in 0..100 {
            log.writer()
                .write_all(format!("record {index:03}\n").as_bytes())
                .unwrap();
            assert!(size(&path) <= limit, "{}", size(&path));
        }
        let text: String = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(CUT_NOTICE), "{text}");
        assert!(text.ends_with("record 099\n"), "{text}");
        assert!(!text.contains('x'), "{text}");
    }

    #[test]
    fn a_log_of_an_earlier_start_over_its_limit_is_renamed_at_the_first_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        std::fs::write(&path, vec![b'x'; 300]).unwrap();
        let log = BoundedLog::renamed_at(append(&path), &path, 256, false);
        log.writer().write_all(b"first\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\n");
        assert_eq!(size(&earlier_log_path(&path)), 300);
    }

    #[test]
    fn a_cut_of_a_stream_with_no_append_flag_leaves_no_hole() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.log");
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let log = BoundedLog::of_file(file, 200);
        for _ in 0..40 {
            log.writer().write_all(b"0123456789\n").unwrap();
        }
        let bytes: Vec<u8> = std::fs::read(&path).unwrap();
        assert!(!bytes.contains(&0), "{bytes:?}");
        assert!(bytes.starts_with(CUT_NOTICE.as_bytes()));
    }

    #[test]
    fn a_stream_that_is_not_the_log_file_of_the_agent_is_never_cut() {
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("agent.log");
        std::fs::write(&log, b"").unwrap();
        // A file that a person gave as the standard error stream.
        let other = directory.path().join("output.txt");
        std::fs::write(&other, vec![b'k'; 500]).unwrap();
        let writer = BoundedLog::of_file_at(append(&other), &log, 100);
        assert!(writer.state.is_none());
        // The writer has no cut for that file.
        assert_eq!(std::fs::metadata(&other).unwrap().len(), 500);
        // The log file of the agent has the bound.
        let bounded = BoundedLog::of_file_at(append(&log), &log, 100);
        assert!(bounded.state.is_some());
        // A log path that does not exist gives no bound.
        let absent = BoundedLog::of_file_at(append(&other), &directory.path().join("absent"), 1);
        assert!(absent.state.is_none());
    }

    #[test]
    fn a_stream_that_is_not_a_regular_file_has_no_bound() {
        let log = BoundedLog::of_file(std::fs::File::open("/dev/null").unwrap(), 1);
        assert!(log.state.is_none());
    }
}
