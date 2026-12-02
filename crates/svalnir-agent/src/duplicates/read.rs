//! The reads of a duplicate detection and of the check before a step: one
//! regular file, opened for reading only, with no symbolic link followed at
//! the last name and with no download of a dataless file.

use std::fs::{File, Metadata};
use std::io::{self, Read as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use svalnir_core::action::FileTimestamp;
use svalnir_core::digest::{ContentDigest, ContentHasher};
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber};

/// The size of one sample of the sample stage.
pub(super) const SAMPLE_BYTES: u64 = 16 * 1024;

/// The size of one read of the content stage.
const BLOCK_BYTES: usize = 1024 * 1024;

/// `SF_DATALESS` of `<sys/stat.h>`: the file is a cloud placeholder.
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

/// The measurement of one open file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    /// The device and the inode.
    pub(crate) object: FileObjectEvidence,
    /// The link count.
    pub(crate) links: u64,
    /// The logical size.
    pub(crate) size: u64,
    /// The modification time.
    pub(crate) modified: FileTimestamp,
    /// The status change time.
    pub(crate) changed: FileTimestamp,
    /// The owner.
    pub(crate) owner: u32,
    /// The allocated bytes.
    pub(crate) allocated: u64,
}

/// Why a file was not read.
#[derive(Debug)]
pub(crate) enum ReadProblem {
    /// The name does not exist.
    Absent,
    /// The name is not a regular file: a symbolic link, a directory, or a
    /// special file.
    NotRegular,
    /// The file is dataless; the read would start a download.
    Dataless,
    /// A value of the file changed during the read.
    Changed,
    /// The read was stopped.
    Stopped,
    /// A call failed.
    Failed,
}

/// The device and inode of `metadata`, when the device number fits.
pub(crate) fn object_of(metadata: &Metadata) -> Option<FileObjectEvidence> {
    Some(FileObjectEvidence {
        device: DeviceNumber::new(i32::try_from(metadata.dev()).ok()?),
        inode: InodeNumber::new(metadata.ino()),
    })
}

/// The modification time of `metadata`.
pub(crate) fn modified_of(metadata: &Metadata) -> FileTimestamp {
    FileTimestamp {
        seconds: metadata.mtime(),
        nanoseconds: u32::try_from(metadata.mtime_nsec()).unwrap_or(0),
    }
}

/// The status change time of `metadata`.
pub(crate) fn changed_of(metadata: &Metadata) -> FileTimestamp {
    FileTimestamp {
        seconds: metadata.ctime(),
        nanoseconds: u32::try_from(metadata.ctime_nsec()).unwrap_or(0),
    }
}

/// Whether `metadata` is of a dataless file.
#[cfg(target_os = "macos")]
pub(crate) fn is_dataless(metadata: &Metadata) -> bool {
    use std::os::macos::fs::MetadataExt as _;
    metadata.st_flags() & SF_DATALESS != 0
}

/// This system has no dataless files.
#[cfg(not(target_os = "macos"))]
pub(crate) const fn is_dataless(_metadata: &Metadata) -> bool {
    false
}

/// The stamp of `metadata`, for a regular file only.
fn stamp_of(metadata: &Metadata) -> Result<Stamp, ReadProblem> {
    if !metadata.file_type().is_file() {
        return Err(ReadProblem::NotRegular);
    }
    if is_dataless(metadata) {
        return Err(ReadProblem::Dataless);
    }
    Ok(Stamp {
        object: object_of(metadata).ok_or(ReadProblem::NotRegular)?,
        links: metadata.nlink(),
        size: metadata.size(),
        modified: modified_of(metadata),
        changed: changed_of(metadata),
        owner: metadata.uid(),
        allocated: metadata.blocks().saturating_mul(512),
    })
}

/// The stamp of the name `path`, read with `lstat`.
pub(crate) fn stamp_at(path: &Path) -> Result<Stamp, ReadProblem> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => stamp_of(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(ReadProblem::Absent),
        Err(_) => Err(ReadProblem::Failed),
    }
}

/// An open regular file and its stamp at the open.
pub(crate) struct OpenFile {
    file: File,
    /// The stamp at the open.
    pub(crate) stamp: Stamp,
}

impl std::fmt::Debug for OpenFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenFile")
            .field("stamp", &self.stamp)
            .finish_non_exhaustive()
    }
}

/// Opens `path` for reading only. The last name is not followed when it is
/// a symbolic link, and the open does not wait for a special file. The file
/// must be a regular file that is not dataless.
pub(crate) fn open(path: &Path) -> Result<OpenFile, ReadProblem> {
    let file: File = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(ReadProblem::Absent),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(ReadProblem::NotRegular);
        }
        Err(_) => return Err(ReadProblem::Failed),
    };
    let metadata: Metadata = file.metadata().map_err(|_| ReadProblem::Failed)?;
    let stamp: Stamp = stamp_of(&metadata)?;
    Ok(OpenFile { file, stamp })
}

impl OpenFile {
    /// The stamp of the open file now.
    pub(crate) fn stamp_now(&self) -> Result<Stamp, ReadProblem> {
        stamp_of(&self.file.metadata().map_err(|_| ReadProblem::Failed)?)
    }

    /// Fills `buffer` from `offset`. A short file is a change.
    fn read_at(&self, buffer: &mut [u8], offset: u64) -> Result<(), ReadProblem> {
        self.file.read_exact_at(buffer, offset).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                ReadProblem::Changed
            } else {
                ReadProblem::Failed
            }
        })
    }

    /// The digest of the samples of the file: its full content when the
    /// file has at most three samples of bytes, else the start, the middle,
    /// and the end. Returns the digest and the number of bytes read.
    pub(crate) fn sample_digest(&self) -> Result<(ContentDigest, u64, bool), ReadProblem> {
        let size: u64 = self.stamp.size;
        if size <= 3 * SAMPLE_BYTES {
            let (digest, read) = self.content_digest(&|| false)?;
            return Ok((digest, read, true));
        }
        let mut hasher: ContentHasher = ContentHasher::new();
        let mut buffer: Vec<u8> = vec![0; usize::try_from(SAMPLE_BYTES).unwrap_or(16 * 1024)];
        for offset in [0, size / 2 - SAMPLE_BYTES / 2, size - SAMPLE_BYTES] {
            self.read_at(&mut buffer, offset)?;
            hasher.update(&buffer);
        }
        let digest: ContentDigest = hasher.finish();
        Ok((digest, 3 * SAMPLE_BYTES, false))
    }

    /// The SHA-256 of the full content, read in blocks; `stop` is read
    /// before each block. The file must end at its stamp size. Returns the
    /// digest and the number of bytes read.
    pub(crate) fn content_digest(
        &self,
        stop: &dyn Fn() -> bool,
    ) -> Result<(ContentDigest, u64), ReadProblem> {
        let mut hasher: ContentHasher = ContentHasher::new();
        let mut buffer: Vec<u8> = vec![0; BLOCK_BYTES];
        let mut total: u64 = 0;
        let mut reader: &File = &self.file;
        loop {
            if stop() {
                return Err(ReadProblem::Stopped);
            }
            let count: usize = match reader.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.raw_os_error() == Some(libc::EDEADLK) => {
                    return Err(ReadProblem::Dataless);
                }
                Err(_) => return Err(ReadProblem::Failed),
            };
            if count == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            if total > self.stamp.size {
                return Err(ReadProblem::Changed);
            }
            hasher.update(&buffer[..count]);
        }
        if total != self.stamp.size {
            return Err(ReadProblem::Changed);
        }
        Ok((hasher.finish(), total))
    }
}

/// The guard that stops a download of a dataless file on this thread.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn materialization_off() -> crate::scan::MaterializationOff {
    crate::scan::MaterializationOff::for_this_thread()
}

/// This build has no such guard.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) const fn materialization_off() {}
